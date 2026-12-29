use crate::binary_utils::{
    ZIP_LOCAL_SIG, ZIP_CENTRAL_COMPRESSED_SIZE, ZIP_CENTRAL_COMPRESSION_METHOD, ZIP_CENTRAL_CRC32,
    ZIP_CENTRAL_EXTERNAL_ATTRIBUTES, ZIP_CENTRAL_FLAGS_OFFSET, ZIP_CENTRAL_RECORD_NAME_INDEX,
    ZIP_CENTRAL_UNCOMPRESSED_SIZE, ZIP_CENTRAL_VERSION_NEEDED, ZIP_WRAP_PREFIX_SIZE,
    ZIP_WRAP_TRAILER_SIZE, checked_add, crc32_parallel, is_text_direction_control,
    read_le16 as read_binary_le16, read_le32 as read_binary_le32, read_zip_central_directory,
    read_zip_central_record_header, sanitize_for_display, validate_zip_comment_length,
};
use crate::types::{ArchiveMetadata, EXTENSION_LIST, FileType, VerifiedStoredSpan};
use crc32fast::Hasher;
use flate2::{Decompress, FlushDecompress, Status};
use std::cmp::Reverse;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread;

pub type ArchiveResult<T> = Result<T, String>;

const LOCAL_RECORD_MIN_SIZE: usize = 30;
const LOCAL_RECORD_NAME_INDEX: usize = LOCAL_RECORD_MIN_SIZE;
// Every valid UTF-8 character encodes to at least as many UTF-8 bytes as
// UTF-16 code units (1->1, 2->1, 3->1, 4->2), so a 255-byte UTF-8 component
// cap satisfies both Linux's 255-byte NAME_MAX and Windows NTFS/exFAT/FAT32's
// 255-UTF-16-code-unit component limit.
const MAX_PATH_COMPONENT_BYTES: usize = 255;
// Reserve 256 bytes below Linux's 4096-byte PATH_MAX for the extraction
// directory prefix so Info-ZIP unzip never truncates long relative paths.
const MAX_ENTRY_PATH_BYTES: usize = 3840;
const MAX_SUPPORTED_ZIP_VERSION_NEEDED: u8 = 20; // ZIP 2.0 (Stored 1.0, DEFLATE/folders 2.0)
const MAX_TOTAL_UNCOMPRESSED_SIZE: u64 = 2 * 1024 * 1024 * 1024;
// Bounds the memory for collision checking, whatever the archive size.
const MAX_TOTAL_NORMALIZED_PATH_BYTES: usize = 1024 * 1024;

const DATA_DESCRIPTOR_SIG: u32 = 0x0807_4b50;

const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_EXTENDED_LANGUAGE: u16 = 0x0008;
const EXTRA_NTFS: u16 = 0x000a;
const EXTRA_PKWARE_UNIX: u16 = 0x000d;
const EXTRA_EXTENDED_TIMESTAMP: u16 = 0x5455;
const EXTRA_INFOZIP_UNIX: u16 = 0x5855;
const EXTRA_LIBARCHIVE_XL: u16 = 0x6c78;
const EXTRA_INFOZIP_UNICODE_PATH: u16 = 0x7075;
const EXTRA_ASI_UNIX: u16 = 0x756e;
const EXTRA_INFOZIP_UNIX2: u16 = 0x7855;
const EXTRA_INFOZIP_UNIX3: u16 = 0x7875;
const EXTRA_JAR_MARKER: u16 = 0xcafe;

const fn is_allowed_zip_extra_field(field_id: u16) -> bool {
    matches!(
        field_id,
        EXTRA_NTFS
            | EXTRA_EXTENDED_TIMESTAMP
            | EXTRA_INFOZIP_UNIX
            | EXTRA_INFOZIP_UNIX2
            | EXTRA_INFOZIP_UNIX3
            | EXTRA_JAR_MARKER
    )
}

fn read_le16(data: &[u8], offset: usize) -> ArchiveResult<u16> {
    read_binary_le16(data, offset).map_err(|_| "Archive File Error: Truncated ZIP record.".to_string())
}

fn read_le32(data: &[u8], offset: usize) -> ArchiveResult<u32> {
    read_binary_le32(data, offset).map_err(|_| "Archive File Error: Truncated ZIP record.".to_string())
}

fn read_zip_name(data: &[u8], start: usize, length: usize) -> ArchiveResult<&[u8]> {
    let end = checked_add(start, length, "Archive File Error: ZIP filename length overflow.")?;
    data.get(start..end)
        .ok_or_else(|| "Archive File Error: ZIP filename exceeds archive bounds.".to_string())
}

fn has_windows_reserved_segment_name(segment: &[u8]) -> bool {
    if segment.len() < 3 {
        return false;
    }
    if !matches!(segment[0].to_ascii_lowercase(), b'a' | b'c' | b'l' | b'n' | b'p') {
        return false;
    }
    let stem_end = segment
        .iter()
        .position(|byte| *byte == b'.')
        .unwrap_or(segment.len());
    let mut stem = &segment[..stem_end];
    // Win32 path normalization drops spaces before the first '.' when matching
    // device names, so "nul .txt" and "com1   .exe" still open \\.\NUL / \\.\COM1.
    while let [rest @ .., b' '] = stem {
        stem = rest;
    }
    if stem.len() < 3 {
        return false;
    }
    let equals_ascii = |expected: &[u8]| stem.eq_ignore_ascii_case(expected);

    if equals_ascii(b"con")
        || equals_ascii(b"prn")
        || equals_ascii(b"aux")
        || equals_ascii(b"nul")
        || equals_ascii(b"conin$")
        || equals_ascii(b"conout$")
        || equals_ascii(b"clock$")
    {
        return true;
    }

    if stem.len() < 4 {
        return false;
    }
    let prefix = [
        stem[0].to_ascii_lowercase(),
        stem[1].to_ascii_lowercase(),
        stem[2].to_ascii_lowercase(),
    ];
    if &prefix != b"com" && &prefix != b"lpt" {
        return false;
    }
    // Windows also reserves COM/LPT followed by superscript 1-3 (UTF-8 encoded).
    matches!(
        &stem[3..],
        [b'1'..=b'9'] | [0xC2, 0xB9] | [0xC2, 0xB2] | [0xC2, 0xB3]
    )
}

/// Windows NTFS generates 8.3 short aliases (`<stem>~<digits>[.<ext>]`) for
/// long filenames on volumes with 8.3 naming enabled (default on system
/// drives). Rejecting 8.3-shaped names prevents a second archive entry from
/// silently overwriting a long-named sibling on Windows while staying distinct
/// on Linux.
fn has_windows_short_name_syntax(segment: &[u8]) -> bool {
    let dot_pos = segment.iter().position(|&byte| byte == b'.');
    let mut stem = match dot_pos {
        Some(pos) => {
            let ext = &segment[pos + 1..];
            if ext.contains(&b'.') || ext.len() > 3 {
                return false;
            }
            &segment[..pos]
        }
        None => segment,
    };
    while let [rest @ .., b' '] = stem {
        stem = rest;
    }
    if stem.len() < 3 || stem.len() > 8 {
        return false;
    }
    let Some(tilde_pos) = stem.iter().rposition(|&byte| byte == b'~') else {
        return false;
    };
    if tilde_pos == 0 || tilde_pos + 1 >= stem.len() {
        return false;
    }
    stem[tilde_pos + 1..].iter().all(u8::is_ascii_digit)
}

#[inline]
const fn is_windows_invalid_path_byte(byte: u8) -> bool {
    matches!(byte, b'<' | b'>' | b':' | b'"' | b'|' | b'?' | b'*')
}

struct EntryNameScan {
    has_control: bool,
    is_unsafe: bool,
    is_ascii: bool,
}

fn scan_entry_path(bytes: &[u8]) -> EntryNameScan {
    let mut result = EntryNameScan {
        has_control: false,
        is_unsafe: false,
        is_ascii: true,
    };
    if bytes.is_empty() {
        result.is_unsafe = true;
        return result;
    }
    let normalized_length = bytes.len() - usize::from(bytes.ends_with(b"/"));
    if bytes[0] == b'/' || normalized_length == 0 || normalized_length > MAX_ENTRY_PATH_BYTES {
        result.is_unsafe = true;
    }

    let mut segment_start = 0usize;
    let mut segment_has_invalid = false;
    for index in 0..=bytes.len() {
        if index < bytes.len() {
            let b = bytes[index];
            if b < 0x20 || b == 0x7f {
                result.has_control = true;
                return result;
            }
            if b >= 0x80 {
                result.is_ascii = false;
                continue;
            }
            if b != b'/' {
                if b == b'\\' || is_windows_invalid_path_byte(b) {
                    segment_has_invalid = true;
                }
                continue;
            }
        }

        if !result.is_unsafe {
            let segment = &bytes[segment_start..index];
            let trailing_directory_separator = index == bytes.len() && segment.is_empty();
            if !trailing_directory_separator
                && (segment.is_empty()
                    || segment_has_invalid
                    || segment.len() > MAX_PATH_COMPONENT_BYTES
                    || segment == b"."
                    || segment == b".."
                    || matches!(segment.last(), Some(b'.' | b' '))
                    || has_windows_reserved_segment_name(segment)
                    || has_windows_short_name_syntax(segment))
            {
                result.is_unsafe = true;
            }
        }
        segment_start = index + 1;
        segment_has_invalid = false;
    }

    result
}

fn display_zip_name(entry_name: &[u8]) -> String {
    sanitize_for_display(&String::from_utf8_lossy(entry_name))
}

fn validate_entry_name(
    entry_name: &[u8],
    location: &str,
    entry_number: usize,
) -> ArchiveResult<bool> {
    let scan = scan_entry_path(entry_name);
    if scan.has_control {
        return Err(format!(
            "Archive File Error: {location} entry {entry_number} contains unsupported control characters."
        ));
    }
    if scan.is_unsafe {
        let display_name = display_zip_name(entry_name);
        return Err(format!(
            "Archive Security Error: Unsafe {location} archive entry path detected: \"{display_name}\"."
        ));
    }
    Ok(scan.is_ascii)
}

#[derive(Debug, Clone, Copy)]
struct LocalEntrySpan {
    begin: usize,
    end: usize,
}

// A local entry's compressed payload, recorded during the metadata/overlap pass
// and inflated only after every span has been checked for overlap. Decompressing
// eagerly would let nested, overlapping local headers inflate the same bytes many
// times before the archive is rejected (empty DEFLATE blocks evade the output
// cap), so verification is deferred until overlaps are ruled out. The payload is
// stored as an offset range to avoid borrowing the archive buffer.
#[derive(Debug, Clone, Copy)]
struct PendingPayload {
    compression_method: u16,
    compressed_begin: usize,
    compressed_end: usize,
    uncompressed_size: u32,
    crc32: u32,
    entry_number: usize,
}

#[derive(Debug, Clone, Copy)]
struct CentralEntryMetadata<'a> {
    entry_number: usize,
    version_needed: u16,
    flags: u16,
    compression_method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    external_attributes: u32,
    local_header_offset: usize,
    name: &'a [u8],
    extra: &'a [u8],
    record_size: usize,
}

/// Simple uppercase mappings for the BMP (generated from Unicode 15.1 data):
/// code points `first..=last`, every `stride`-th one, map to `cp + delta`.
/// Regenerate or verify with `src/tools/generate_upcase_table.py --format rust`
/// (in the C++ tree); do not edit by hand.
struct UpcaseRange {
    first: u16,
    last: u16,
    delta: i32,
    stride: u8,
}

const BMP_UPCASE_RANGES: &[UpcaseRange] = &[
    UpcaseRange { first: 0x00B5, last: 0x00B5, delta: 743, stride: 1 },
    UpcaseRange { first: 0x00E0, last: 0x00F6, delta: -32, stride: 1 },
    UpcaseRange { first: 0x00F8, last: 0x00FE, delta: -32, stride: 1 },
    UpcaseRange { first: 0x00FF, last: 0x00FF, delta: 121, stride: 1 },
    UpcaseRange { first: 0x0101, last: 0x012F, delta: -1, stride: 2 },
    UpcaseRange { first: 0x0131, last: 0x0131, delta: -232, stride: 1 },
    UpcaseRange { first: 0x0133, last: 0x0137, delta: -1, stride: 2 },
    UpcaseRange { first: 0x013A, last: 0x0148, delta: -1, stride: 2 },
    UpcaseRange { first: 0x014B, last: 0x0177, delta: -1, stride: 2 },
    UpcaseRange { first: 0x017A, last: 0x017E, delta: -1, stride: 2 },
    UpcaseRange { first: 0x017F, last: 0x017F, delta: -300, stride: 1 },
    UpcaseRange { first: 0x0180, last: 0x0180, delta: 195, stride: 1 },
    UpcaseRange { first: 0x0183, last: 0x0185, delta: -1, stride: 2 },
    UpcaseRange { first: 0x0188, last: 0x0188, delta: -1, stride: 1 },
    UpcaseRange { first: 0x018C, last: 0x018C, delta: -1, stride: 1 },
    UpcaseRange { first: 0x0192, last: 0x0192, delta: -1, stride: 1 },
    UpcaseRange { first: 0x0195, last: 0x0195, delta: 97, stride: 1 },
    UpcaseRange { first: 0x0199, last: 0x0199, delta: -1, stride: 1 },
    UpcaseRange { first: 0x019A, last: 0x019A, delta: 163, stride: 1 },
    UpcaseRange { first: 0x019E, last: 0x019E, delta: 130, stride: 1 },
    UpcaseRange { first: 0x01A1, last: 0x01A5, delta: -1, stride: 2 },
    UpcaseRange { first: 0x01A8, last: 0x01A8, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01AD, last: 0x01AD, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01B0, last: 0x01B0, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01B4, last: 0x01B6, delta: -1, stride: 2 },
    UpcaseRange { first: 0x01B9, last: 0x01B9, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01BD, last: 0x01BD, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01BF, last: 0x01BF, delta: 56, stride: 1 },
    UpcaseRange { first: 0x01C5, last: 0x01C5, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01C6, last: 0x01C6, delta: -2, stride: 1 },
    UpcaseRange { first: 0x01C8, last: 0x01C8, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01C9, last: 0x01C9, delta: -2, stride: 1 },
    UpcaseRange { first: 0x01CB, last: 0x01CB, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01CC, last: 0x01CC, delta: -2, stride: 1 },
    UpcaseRange { first: 0x01CE, last: 0x01DC, delta: -1, stride: 2 },
    UpcaseRange { first: 0x01DD, last: 0x01DD, delta: -79, stride: 1 },
    UpcaseRange { first: 0x01DF, last: 0x01EF, delta: -1, stride: 2 },
    UpcaseRange { first: 0x01F2, last: 0x01F2, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01F3, last: 0x01F3, delta: -2, stride: 1 },
    UpcaseRange { first: 0x01F5, last: 0x01F5, delta: -1, stride: 1 },
    UpcaseRange { first: 0x01F9, last: 0x021F, delta: -1, stride: 2 },
    UpcaseRange { first: 0x0223, last: 0x0233, delta: -1, stride: 2 },
    UpcaseRange { first: 0x023C, last: 0x023C, delta: -1, stride: 1 },
    UpcaseRange { first: 0x023F, last: 0x0240, delta: 10815, stride: 1 },
    UpcaseRange { first: 0x0242, last: 0x0242, delta: -1, stride: 1 },
    UpcaseRange { first: 0x0247, last: 0x024F, delta: -1, stride: 2 },
    UpcaseRange { first: 0x0250, last: 0x0250, delta: 10783, stride: 1 },
    UpcaseRange { first: 0x0251, last: 0x0251, delta: 10780, stride: 1 },
    UpcaseRange { first: 0x0252, last: 0x0252, delta: 10782, stride: 1 },
    UpcaseRange { first: 0x0253, last: 0x0253, delta: -210, stride: 1 },
    UpcaseRange { first: 0x0254, last: 0x0254, delta: -206, stride: 1 },
    UpcaseRange { first: 0x0256, last: 0x0257, delta: -205, stride: 1 },
    UpcaseRange { first: 0x0259, last: 0x0259, delta: -202, stride: 1 },
    UpcaseRange { first: 0x025B, last: 0x025B, delta: -203, stride: 1 },
    UpcaseRange { first: 0x025C, last: 0x025C, delta: 42319, stride: 1 },
    UpcaseRange { first: 0x0260, last: 0x0260, delta: -205, stride: 1 },
    UpcaseRange { first: 0x0261, last: 0x0261, delta: 42315, stride: 1 },
    UpcaseRange { first: 0x0263, last: 0x0263, delta: -207, stride: 1 },
    UpcaseRange { first: 0x0265, last: 0x0265, delta: 42280, stride: 1 },
    UpcaseRange { first: 0x0266, last: 0x0266, delta: 42308, stride: 1 },
    UpcaseRange { first: 0x0268, last: 0x0268, delta: -209, stride: 1 },
    UpcaseRange { first: 0x0269, last: 0x0269, delta: -211, stride: 1 },
    UpcaseRange { first: 0x026A, last: 0x026A, delta: 42308, stride: 1 },
    UpcaseRange { first: 0x026B, last: 0x026B, delta: 10743, stride: 1 },
    UpcaseRange { first: 0x026C, last: 0x026C, delta: 42305, stride: 1 },
    UpcaseRange { first: 0x026F, last: 0x026F, delta: -211, stride: 1 },
    UpcaseRange { first: 0x0271, last: 0x0271, delta: 10749, stride: 1 },
    UpcaseRange { first: 0x0272, last: 0x0272, delta: -213, stride: 1 },
    UpcaseRange { first: 0x0275, last: 0x0275, delta: -214, stride: 1 },
    UpcaseRange { first: 0x027D, last: 0x027D, delta: 10727, stride: 1 },
    UpcaseRange { first: 0x0280, last: 0x0280, delta: -218, stride: 1 },
    UpcaseRange { first: 0x0282, last: 0x0282, delta: 42307, stride: 1 },
    UpcaseRange { first: 0x0283, last: 0x0283, delta: -218, stride: 1 },
    UpcaseRange { first: 0x0287, last: 0x0287, delta: 42282, stride: 1 },
    UpcaseRange { first: 0x0288, last: 0x0288, delta: -218, stride: 1 },
    UpcaseRange { first: 0x0289, last: 0x0289, delta: -69, stride: 1 },
    UpcaseRange { first: 0x028A, last: 0x028B, delta: -217, stride: 1 },
    UpcaseRange { first: 0x028C, last: 0x028C, delta: -71, stride: 1 },
    UpcaseRange { first: 0x0292, last: 0x0292, delta: -219, stride: 1 },
    UpcaseRange { first: 0x029D, last: 0x029D, delta: 42261, stride: 1 },
    UpcaseRange { first: 0x029E, last: 0x029E, delta: 42258, stride: 1 },
    UpcaseRange { first: 0x0345, last: 0x0345, delta: 84, stride: 1 },
    UpcaseRange { first: 0x0371, last: 0x0373, delta: -1, stride: 2 },
    UpcaseRange { first: 0x0377, last: 0x0377, delta: -1, stride: 1 },
    UpcaseRange { first: 0x037B, last: 0x037D, delta: 130, stride: 1 },
    UpcaseRange { first: 0x03AC, last: 0x03AC, delta: -38, stride: 1 },
    UpcaseRange { first: 0x03AD, last: 0x03AF, delta: -37, stride: 1 },
    UpcaseRange { first: 0x03B1, last: 0x03C1, delta: -32, stride: 1 },
    UpcaseRange { first: 0x03C2, last: 0x03C2, delta: -31, stride: 1 },
    UpcaseRange { first: 0x03C3, last: 0x03CB, delta: -32, stride: 1 },
    UpcaseRange { first: 0x03CC, last: 0x03CC, delta: -64, stride: 1 },
    UpcaseRange { first: 0x03CD, last: 0x03CE, delta: -63, stride: 1 },
    UpcaseRange { first: 0x03D0, last: 0x03D0, delta: -62, stride: 1 },
    UpcaseRange { first: 0x03D1, last: 0x03D1, delta: -57, stride: 1 },
    UpcaseRange { first: 0x03D5, last: 0x03D5, delta: -47, stride: 1 },
    UpcaseRange { first: 0x03D6, last: 0x03D6, delta: -54, stride: 1 },
    UpcaseRange { first: 0x03D7, last: 0x03D7, delta: -8, stride: 1 },
    UpcaseRange { first: 0x03D9, last: 0x03EF, delta: -1, stride: 2 },
    UpcaseRange { first: 0x03F0, last: 0x03F0, delta: -86, stride: 1 },
    UpcaseRange { first: 0x03F1, last: 0x03F1, delta: -80, stride: 1 },
    UpcaseRange { first: 0x03F2, last: 0x03F2, delta: 7, stride: 1 },
    UpcaseRange { first: 0x03F3, last: 0x03F3, delta: -116, stride: 1 },
    UpcaseRange { first: 0x03F5, last: 0x03F5, delta: -96, stride: 1 },
    UpcaseRange { first: 0x03F8, last: 0x03F8, delta: -1, stride: 1 },
    UpcaseRange { first: 0x03FB, last: 0x03FB, delta: -1, stride: 1 },
    UpcaseRange { first: 0x0430, last: 0x044F, delta: -32, stride: 1 },
    UpcaseRange { first: 0x0450, last: 0x045F, delta: -80, stride: 1 },
    UpcaseRange { first: 0x0461, last: 0x0481, delta: -1, stride: 2 },
    UpcaseRange { first: 0x048B, last: 0x04BF, delta: -1, stride: 2 },
    UpcaseRange { first: 0x04C2, last: 0x04CE, delta: -1, stride: 2 },
    UpcaseRange { first: 0x04CF, last: 0x04CF, delta: -15, stride: 1 },
    UpcaseRange { first: 0x04D1, last: 0x052F, delta: -1, stride: 2 },
    UpcaseRange { first: 0x0561, last: 0x0586, delta: -48, stride: 1 },
    UpcaseRange { first: 0x10D0, last: 0x10FA, delta: 3008, stride: 1 },
    UpcaseRange { first: 0x10FD, last: 0x10FF, delta: 3008, stride: 1 },
    UpcaseRange { first: 0x13F8, last: 0x13FD, delta: -8, stride: 1 },
    UpcaseRange { first: 0x1C80, last: 0x1C80, delta: -6254, stride: 1 },
    UpcaseRange { first: 0x1C81, last: 0x1C81, delta: -6253, stride: 1 },
    UpcaseRange { first: 0x1C82, last: 0x1C82, delta: -6244, stride: 1 },
    UpcaseRange { first: 0x1C83, last: 0x1C84, delta: -6242, stride: 1 },
    UpcaseRange { first: 0x1C85, last: 0x1C85, delta: -6243, stride: 1 },
    UpcaseRange { first: 0x1C86, last: 0x1C86, delta: -6236, stride: 1 },
    UpcaseRange { first: 0x1C87, last: 0x1C87, delta: -6181, stride: 1 },
    UpcaseRange { first: 0x1C88, last: 0x1C88, delta: 35266, stride: 1 },
    UpcaseRange { first: 0x1D79, last: 0x1D79, delta: 35332, stride: 1 },
    UpcaseRange { first: 0x1D7D, last: 0x1D7D, delta: 3814, stride: 1 },
    UpcaseRange { first: 0x1D8E, last: 0x1D8E, delta: 35384, stride: 1 },
    UpcaseRange { first: 0x1E01, last: 0x1E95, delta: -1, stride: 2 },
    UpcaseRange { first: 0x1E9B, last: 0x1E9B, delta: -59, stride: 1 },
    UpcaseRange { first: 0x1EA1, last: 0x1EFF, delta: -1, stride: 2 },
    UpcaseRange { first: 0x1F00, last: 0x1F07, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1F10, last: 0x1F15, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1F20, last: 0x1F27, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1F30, last: 0x1F37, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1F40, last: 0x1F45, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1F51, last: 0x1F57, delta: 8, stride: 2 },
    UpcaseRange { first: 0x1F60, last: 0x1F67, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1F70, last: 0x1F71, delta: 74, stride: 1 },
    UpcaseRange { first: 0x1F72, last: 0x1F75, delta: 86, stride: 1 },
    UpcaseRange { first: 0x1F76, last: 0x1F77, delta: 100, stride: 1 },
    UpcaseRange { first: 0x1F78, last: 0x1F79, delta: 128, stride: 1 },
    UpcaseRange { first: 0x1F7A, last: 0x1F7B, delta: 112, stride: 1 },
    UpcaseRange { first: 0x1F7C, last: 0x1F7D, delta: 126, stride: 1 },
    UpcaseRange { first: 0x1F80, last: 0x1F87, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1F90, last: 0x1F97, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1FA0, last: 0x1FA7, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1FB0, last: 0x1FB1, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1FB3, last: 0x1FB3, delta: 9, stride: 1 },
    UpcaseRange { first: 0x1FBE, last: 0x1FBE, delta: -7205, stride: 1 },
    UpcaseRange { first: 0x1FC3, last: 0x1FC3, delta: 9, stride: 1 },
    UpcaseRange { first: 0x1FD0, last: 0x1FD1, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1FE0, last: 0x1FE1, delta: 8, stride: 1 },
    UpcaseRange { first: 0x1FE5, last: 0x1FE5, delta: 7, stride: 1 },
    UpcaseRange { first: 0x1FF3, last: 0x1FF3, delta: 9, stride: 1 },
    UpcaseRange { first: 0x214E, last: 0x214E, delta: -28, stride: 1 },
    UpcaseRange { first: 0x2170, last: 0x217F, delta: -16, stride: 1 },
    UpcaseRange { first: 0x2184, last: 0x2184, delta: -1, stride: 1 },
    UpcaseRange { first: 0x24D0, last: 0x24E9, delta: -26, stride: 1 },
    UpcaseRange { first: 0x2C30, last: 0x2C5F, delta: -48, stride: 1 },
    UpcaseRange { first: 0x2C61, last: 0x2C61, delta: -1, stride: 1 },
    UpcaseRange { first: 0x2C65, last: 0x2C65, delta: -10795, stride: 1 },
    UpcaseRange { first: 0x2C66, last: 0x2C66, delta: -10792, stride: 1 },
    UpcaseRange { first: 0x2C68, last: 0x2C6C, delta: -1, stride: 2 },
    UpcaseRange { first: 0x2C73, last: 0x2C73, delta: -1, stride: 1 },
    UpcaseRange { first: 0x2C76, last: 0x2C76, delta: -1, stride: 1 },
    UpcaseRange { first: 0x2C81, last: 0x2CE3, delta: -1, stride: 2 },
    UpcaseRange { first: 0x2CEC, last: 0x2CEE, delta: -1, stride: 2 },
    UpcaseRange { first: 0x2CF3, last: 0x2CF3, delta: -1, stride: 1 },
    UpcaseRange { first: 0x2D00, last: 0x2D25, delta: -7264, stride: 1 },
    UpcaseRange { first: 0x2D27, last: 0x2D27, delta: -7264, stride: 1 },
    UpcaseRange { first: 0x2D2D, last: 0x2D2D, delta: -7264, stride: 1 },
    UpcaseRange { first: 0xA641, last: 0xA66D, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA681, last: 0xA69B, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA723, last: 0xA72F, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA733, last: 0xA76F, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA77A, last: 0xA77C, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA77F, last: 0xA787, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA78C, last: 0xA78C, delta: -1, stride: 1 },
    UpcaseRange { first: 0xA791, last: 0xA793, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA794, last: 0xA794, delta: 48, stride: 1 },
    UpcaseRange { first: 0xA797, last: 0xA7A9, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA7B5, last: 0xA7C3, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA7C8, last: 0xA7CA, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA7D1, last: 0xA7D1, delta: -1, stride: 1 },
    UpcaseRange { first: 0xA7D7, last: 0xA7D9, delta: -1, stride: 2 },
    UpcaseRange { first: 0xA7F6, last: 0xA7F6, delta: -1, stride: 1 },
    UpcaseRange { first: 0xAB53, last: 0xAB53, delta: -928, stride: 1 },
    UpcaseRange { first: 0xAB70, last: 0xABBF, delta: -38864, stride: 1 },
    UpcaseRange { first: 0xFF41, last: 0xFF5A, delta: -32, stride: 1 },
];

/// Folds a code point for the case-insensitive collision check. Each UTF-16 code
/// unit is upcased on its own, like the NTFS/exFAT comparison, so supplementary
/// characters pass through unchanged. This uses Unicode simple-uppercase, which
/// was verified on Windows (`RtlUpcaseUnicodeChar` over the whole BMP) to be a
/// strict superset of the NTFS upcase table: every pair NTFS treats as equal is
/// folded here too, so no colliding pair is ever accepted. It folds slightly
/// more than NTFS (e.g. U+00B5, the Dz/Lj/Nj titlecase digraphs, final sigma,
/// some Greek symbol variants), which can only reject a name NTFS keeps distinct,
/// never admit a collision. Matching NTFS exactly is deliberately not attempted.
fn upcase_for_windows_filename(ch: char) -> char {
    let cp = u32::from(ch);
    if ch.is_ascii() {
        return ch.to_ascii_uppercase();
    }
    if cp > 0xFFFF {
        return ch;
    }
    let index = BMP_UPCASE_RANGES.partition_point(|range| u32::from(range.first) <= cp);
    let Some(range) = index.checked_sub(1).map(|i| &BMP_UPCASE_RANGES[i]) else {
        return ch;
    };
    if cp > u32::from(range.last) || (cp - u32::from(range.first)) % u32::from(range.stride) != 0 {
        return ch;
    }
    char::from_u32(cp.wrapping_add_signed(range.delta)).unwrap_or(ch)
}

/// Validate the encoding while building the Windows collision key.
fn fold_name_for_collision_check(
    name: &[u8],
    out: &mut Vec<u8>,
    is_ascii: bool,
    flags: u16,
    entry_number: usize,
) -> ArchiveResult<()> {
    const GENERAL_PURPOSE_UTF8: u16 = 1 << 11;
    out.clear();
    out.try_reserve(name.len()).map_err(|_| {
        "Archive Security Error: Unable to allocate archive path validation state.".to_string()
    })?;
    if is_ascii {
        out.extend(name.iter().map(u8::to_ascii_uppercase));
        return Ok(());
    }
    if flags & GENERAL_PURPOSE_UTF8 == 0 {
        return Err(format!(
            "Archive File Error: Entry {entry_number} has a non-ASCII name without the ZIP UTF-8 flag. \
             Legacy filename encodings are not supported; re-create the archive with UTF-8 filenames."
        ));
    }
    let text = std::str::from_utf8(name).map_err(|_| {
        format!("Archive File Error: Entry {entry_number} name is not valid UTF-8.")
    })?;
    let mut buffer = [0u8; 4];
    for ch in text.chars() {
        if ('\u{80}'..='\u{9F}').contains(&ch) || is_text_direction_control(ch) {
            return Err(format!(
                "Archive File Error: Entry {entry_number} contains unsupported control characters."
            ));
        }
        out.extend_from_slice(upcase_for_windows_filename(ch).encode_utf8(&mut buffer).as_bytes());
    }
    Ok(())
}

#[derive(Debug)]
struct PathKey<'a> {
    path: Vec<u8>,
    name: &'a [u8],
    entry_number: usize,
}

/// Finds names that collide on a case-insensitive filesystem. Separators are
/// stored as NUL, which no name contains, so a path sorts directly before the
/// paths below it and only neighbours need comparing.
#[derive(Debug)]
struct PathCollisionCheck<'a> {
    keys: Vec<PathKey<'a>>,
    total_path_bytes: usize,
}

impl<'a> PathCollisionCheck<'a> {
    fn with_entry_capacity(entry_count: usize) -> ArchiveResult<Self> {
        let mut keys = Vec::new();
        keys.try_reserve_exact(entry_count).map_err(|_| {
            "Archive Security Error: Unable to allocate archive path validation state.".to_string()
        })?;
        Ok(Self {
            keys,
            total_path_bytes: 0,
        })
    }

    fn insert(&mut self, name: &'a [u8], entry_number: usize, folded: &[u8]) -> ArchiveResult<()> {
        // Folding can change the UTF-8 length, so charge the folded key.
        if folded.len() > MAX_TOTAL_NORMALIZED_PATH_BYTES - self.total_path_bytes {
            return Err(
                "Archive Security Error: Total archive path length exceeds the 1 MiB safety limit."
                    .to_string(),
            );
        }
        self.total_path_bytes += folded.len();
        let mut path = Vec::new();
        path.try_reserve_exact(folded.len()).map_err(|_| {
            "Archive Security Error: Unable to grow archive path validation state.".to_string()
        })?;
        path.extend(folded.iter().map(|&byte| if byte == b'/' { 0 } else { byte }));
        self.keys.push(PathKey {
            path,
            name,
            entry_number,
        });
        Ok(())
    }

    fn check(&mut self) -> ArchiveResult<()> {
        let compare = |a: &PathKey<'_>, b: &PathKey<'_>| {
            (&a.path, a.entry_number).cmp(&(&b.path, b.entry_number))
        };
        if !self.keys.is_sorted_by(|a, b| compare(a, b).is_le()) {
            self.keys.sort_unstable_by(compare);
        }
        for pair in self.keys.windows(2) {
            let [previous, key] = pair else { continue };
            let Some(below) = key.path.strip_prefix(previous.path.as_slice()) else {
                continue;
            };
            if below.is_empty() {
                return Err(format!(
                    "Archive Security Error: Duplicate or case-conflicting archive entry path detected: \"{}\".",
                    display_zip_name(key.name)
                ));
            }
            if below[0] == 0 && !previous.name.ends_with(b"/") {
                return Err(format!(
                    "Archive Security Error: Archive entry {} conflicts with an existing file path.",
                    key.entry_number
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct ArchiveEntryTracking<'a> {
    total_declared_uncompressed: u64,
    paths: PathCollisionCheck<'a>,
    folded: Vec<u8>, // reused buffer for the normalized key
    local_spans: Vec<LocalEntrySpan>,
    pending_payloads: Vec<PendingPayload>,
}

impl ArchiveEntryTracking<'_> {
    fn new(total_records: u16) -> ArchiveResult<Self> {
        let capacity = usize::from(total_records);
        let mut local_spans = Vec::new();
        local_spans.try_reserve_exact(capacity).map_err(|_| {
            "Archive Security Error: Unable to allocate local-entry validation state.".to_string()
        })?;
        let mut pending_payloads = Vec::new();
        pending_payloads.try_reserve_exact(capacity).map_err(|_| {
            "Archive Security Error: Unable to allocate payload validation state.".to_string()
        })?;
        Ok(Self {
            total_declared_uncompressed: 0,
            paths: PathCollisionCheck::with_entry_capacity(capacity)?,
            folded: Vec::new(),
            local_spans,
            pending_payloads,
        })
    }
}

fn validate_zip_extra_fields(
    extra: &[u8],
    location: &str,
    entry_number: usize,
) -> ArchiveResult<()> {
    let mut cursor = 0usize;
    while cursor < extra.len() {
        if extra.len() - cursor < 4 {
            return Err(format!(
                "Archive File Error: Malformed {location} extra field on entry {entry_number}."
            ));
        }

        let field_id = read_le16(extra, cursor)?;
        let field_size = usize::from(read_le16(extra, cursor + 2)?);
        cursor += 4;
        if field_size > extra.len() - cursor {
            return Err(format!(
                "Archive File Error: Malformed {location} extra field on entry {entry_number}."
            ));
        }

        if field_id == EXTRA_ZIP64 {
            return Err(format!(
                "Archive File Error: ZIP64 extra field is not supported on entry {entry_number}."
            ));
        }
        if field_id == EXTRA_INFOZIP_UNICODE_PATH || field_id == EXTRA_EXTENDED_LANGUAGE {
            return Err(format!(
                "Archive Security Error: Path-override extra field 0x{field_id:04x} is not supported on entry {entry_number}."
            ));
        }

        // Extractors can obtain replacement file types from these fields.
        if field_id == EXTRA_ASI_UNIX
            || field_id == EXTRA_LIBARCHIVE_XL
            || field_id == EXTRA_PKWARE_UNIX
        {
            return Err(format!(
                "Archive Security Error: File-type override extra field 0x{field_id:04x} is not supported in {location} on entry {entry_number}."
            ));
        }
        if !is_allowed_zip_extra_field(field_id) {
            return Err(format!(
                "Archive Security Error: Unsupported ZIP extra field 0x{field_id:04x} in {location} on entry {entry_number}."
            ));
        }
        cursor += field_size;
    }
    Ok(())
}

fn validate_entry_attributes(entry: &CentralEntryMetadata<'_>) -> ArchiveResult<()> {
    const GENERAL_PURPOSE_ENCRYPTED: u16 = 1 << 0;
    const GENERAL_PURPOSE_STRONG_ENCRYPTION: u16 = 1 << 6;
    const UNIX_FILE_TYPE_MASK: u32 = 0o170000;
    const UNIX_REGULAR_FILE: u32 = 0o100000;
    const UNIX_DIRECTORY: u32 = 0o040000;
    const UNIX_SYMLINK: u32 = 0o120000;

    if entry.flags & (GENERAL_PURPOSE_ENCRYPTED | GENERAL_PURPOSE_STRONG_ENCRYPTION) != 0 {
        return Err(format!(
            "Archive Security Error: Encrypted archive entry {} is not supported.",
            entry.entry_number
        ));
    }
    // Only DEFLATE defines compression options in bits 1 and 2.
    const COMMON_FLAGS: u16 = (1 << 3) | (1 << 11); // descriptor, UTF-8
    const DEFLATE_OPTIONS: u16 = (1 << 1) | (1 << 2);
    let supported = COMMON_FLAGS | if entry.compression_method == 8 { DEFLATE_OPTIONS } else { 0 };
    if entry.flags & !supported != 0 {
        return Err(format!(
            "Archive File Error: Unsupported ZIP flags on entry {}.",
            entry.entry_number
        ));
    }
    // libarchive (and so Windows tar) extracts an entry with the DOS directory
    // attribute as a directory, whatever its name. Require it to agree with the
    // trailing slash, so the slash alone decides an entry's type everywhere. A
    // directory without the attribute is fine: extractors honor the slash, and
    // Java's jar tool writes directories with zero attributes.
    const DOS_DIRECTORY_ATTRIBUTE: u32 = 0x10;
    if entry.external_attributes & DOS_DIRECTORY_ATTRIBUTE != 0 && !entry.name.ends_with(b"/") {
        return Err(format!(
            "Archive File Error: Directory metadata does not match archive entry path {}.",
            entry.entry_number
        ));
    }
    // Info-ZIP unzip skips an entry with the DOS volume-label attribute from a
    // DOS, OS/2 or NTFS host (and still exits 0), so the launcher would find the
    // file missing on Linux. No archiver sets it on real content; refuse it for
    // every host.
    const DOS_VOLUME_LABEL_ATTRIBUTE: u32 = 0x08;
    if entry.external_attributes & DOS_VOLUME_LABEL_ATTRIBUTE != 0 {
        return Err(format!(
            "Archive File Error: Archive entry {} is marked as a volume label.",
            entry.entry_number
        ));
    }
    // Extractors honor UNIX type bits even for foreign creator hosts.
    let mode_type = (entry.external_attributes >> 16) & UNIX_FILE_TYPE_MASK;
    if mode_type == 0 {
        return Ok(());
    }
    if mode_type == UNIX_SYMLINK {
        let display_name = display_zip_name(entry.name);
        return Err(format!(
            "Archive Security Error: Symlink archive entry {} is not supported: \"{}\".",
            entry.entry_number, display_name
        ));
    }
    if mode_type != UNIX_REGULAR_FILE && mode_type != UNIX_DIRECTORY {
        let display_name = display_zip_name(entry.name);
        return Err(format!(
            "Archive Security Error: Special archive entry {} is not supported: \"{}\".",
            entry.entry_number, display_name
        ));
    }
    if mode_type == UNIX_DIRECTORY && !entry.name.ends_with(b"/") {
        return Err(format!(
            "Archive File Error: Directory metadata does not match archive entry path {}.",
            entry.entry_number
        ));
    }
    if mode_type == UNIX_REGULAR_FILE && entry.name.ends_with(b"/") {
        return Err(format!(
            "Archive File Error: File metadata does not match archive entry path {}.",
            entry.entry_number
        ));
    }
    Ok(())
}

fn validate_entry_size_metadata(
    entry: &CentralEntryMetadata<'_>,
    total_uncompressed: &mut u64,
) -> ArchiveResult<()> {
    if entry.compressed_size == u32::MAX || entry.uncompressed_size == u32::MAX {
        return Err(format!(
            "Archive File Error: ZIP64 size metadata is not supported for entry {}.",
            entry.entry_number
        ));
    }
    if entry.name.ends_with(b"/") {
        if entry.uncompressed_size != 0 {
            return Err(format!(
                "Archive File Error: Directory entry {} has non-zero uncompressed size.",
                entry.entry_number
            ));
        }
        return Ok(());
    }

    let entry_size = u64::from(entry.uncompressed_size);
    if entry_size > MAX_TOTAL_UNCOMPRESSED_SIZE
        || *total_uncompressed > MAX_TOTAL_UNCOMPRESSED_SIZE - entry_size
    {
        return Err(
            "Archive Security Error: Total uncompressed archive size exceeds the safety limit."
                .to_string(),
        );
    }
    *total_uncompressed += entry_size;
    Ok(())
}

fn validate_compression_method(method: u16, entry_number: usize) -> ArchiveResult<()> {
    if !matches!(method, 0 | 8) {
        return Err(format!(
            "Archive File Error: Unsupported ZIP compression method {method} on entry {entry_number}."
        ));
    }
    Ok(())
}

fn validate_version_needed(version_needed: u16, entry_number: usize) -> ArchiveResult<()> {
    let spec_version = (version_needed & 0xFF) as u8;
    if spec_version > MAX_SUPPORTED_ZIP_VERSION_NEEDED {
        return Err(format!(
            "Archive File Error: Unsupported ZIP version needed to extract ({}.{}) on entry {entry_number}. \
             Only ZIP versions up to 2.0 are supported.",
            spec_version / 10,
            spec_version % 10
        ));
    }
    Ok(())
}

fn payload_crc32(payload: &[u8]) -> u32 {
    let mut hasher = Hasher::new();
    hasher.update(payload);
    hasher.finalize()
}

// One thread's raw-DEFLATE inflater and output buffer, shared by every entry it
// verifies. Set up on first use, so a stored-only archive allocates neither, and
// reset between entries instead of allocating a fresh inflater and 64 KiB
// buffer for each of possibly tens of thousands of entries.
#[derive(Default)]
struct PayloadInflater {
    state: Option<(Decompress, Vec<u8>)>,
}

impl PayloadInflater {
    // 256 KiB quarters zlib's 32 KiB sliding-window copy overhead compared to
    // 64 KiB while staying L2-resident per worker.
    const OUTPUT_BUFFER_SIZE: usize = 256 * 1024;

    // An inflater ready for a new entry (zero totals, empty window) and its
    // output buffer.
    fn start(&mut self) -> (&mut Decompress, &mut [u8]) {
        let (decompressor, output) = self.state.get_or_insert_with(|| {
            (Decompress::new(false), vec![0; Self::OUTPUT_BUFFER_SIZE])
        });
        decompressor.reset(false);
        (decompressor, output)
    }
}

fn verify_deflated_payload(
    inflater: &mut PayloadInflater,
    compressed: &[u8],
    expected_uncompressed_size: u32,
    expected_crc32: u32,
    entry_number: usize,
) -> ArchiveResult<()> {
    let (decompressor, output) = inflater.start();
    let mut input_offset = 0usize;
    let mut output_size = 0u64;
    let mut hasher = Hasher::new();

    loop {
        let input_before = decompressor.total_in();
        let output_before = decompressor.total_out();
        // When the entire declared entry fits strictly inside output, Finish
        // skips updating the 32 KiB sliding window on single-call completion
        // while still leaving room to catch over-sized output.
        let flush = if output_size == 0
            && (expected_uncompressed_size as usize) < output.len()
            && input_offset == 0
        {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };
        let status = decompressor
            .decompress(&compressed[input_offset..], output, flush)
            .map_err(|error| {
                format!(
                    "Archive File Error: Corrupt DEFLATE stream on entry {entry_number}: {error}."
                )
            })?;

        let consumed = usize::try_from(decompressor.total_in() - input_before).map_err(|_| {
            format!("Archive File Error: DEFLATE input counter overflow on entry {entry_number}.")
        })?;
        let produced = usize::try_from(decompressor.total_out() - output_before).map_err(|_| {
            format!("Archive File Error: DEFLATE output counter overflow on entry {entry_number}.")
        })?;
        input_offset = checked_add(
            input_offset,
            consumed,
            "Archive File Error: DEFLATE input offset overflow.",
        )?;

        if produced as u64 > u64::from(expected_uncompressed_size) - output_size {
            return Err(format!(
                "Archive Security Error: Actual output for entry {entry_number} exceeds its permitted size."
            ));
        }
        hasher.update(&output[..produced]);
        output_size += produced as u64;

        if status == Status::StreamEnd {
            break;
        }
        if consumed == 0 && produced == 0 {
            return Err(if input_offset == compressed.len() {
                format!("Archive File Error: Truncated DEFLATE stream on entry {entry_number}.")
            } else {
                format!("Archive File Error: Invalid DEFLATE stream on entry {entry_number}.")
            });
        }
    }

    if input_offset != compressed.len() || decompressor.total_in() != compressed.len() as u64 {
        return Err(format!(
            "Archive File Error: DEFLATE stream on entry {entry_number} has trailing compressed bytes."
        ));
    }
    if output_size != u64::from(expected_uncompressed_size)
        || decompressor.total_out() != output_size
    {
        return Err(format!(
            "Archive File Error: Actual uncompressed size differs from metadata on entry {entry_number}."
        ));
    }
    if hasher.finalize() != expected_crc32 {
        return Err(format!(
            "Archive File Error: CRC-32 verification failed on entry {entry_number}."
        ));
    }
    Ok(())
}

// The declared sizes were totalled against MAX_TOTAL_UNCOMPRESSED_SIZE before
// anything is inflated, and no entry may produce more than it declares, so the
// actual total needs no separate limit.
fn verify_entry_payload(
    inflater: &mut PayloadInflater,
    archive_data: &[u8],
    payload: &PendingPayload,
    allow_parallel_crc: bool,
) -> ArchiveResult<()> {
    let entry_number = payload.entry_number;
    let compressed = archive_data
        .get(payload.compressed_begin..payload.compressed_end)
        .ok_or_else(|| {
            "Archive File Error: Compressed payload exceeds archive bounds.".to_string()
        })?;

    if payload.compression_method == 8 {
        return verify_deflated_payload(
            inflater,
            compressed,
            payload.uncompressed_size,
            payload.crc32,
            entry_number,
        );
    }

    if compressed.len() as u64 != u64::from(payload.uncompressed_size) {
        return Err(format!(
            "Archive File Error: Stored payload size differs from metadata on entry {entry_number}."
        ));
    }
    let actual_crc = if allow_parallel_crc {
        crc32_parallel(compressed)
    } else {
        payload_crc32(compressed)
    };
    if actual_crc != payload.crc32 {
        return Err(format!(
            "Archive File Error: CRC-32 verification failed on entry {entry_number}."
        ));
    }
    Ok(())
}

fn descriptor32_matches(
    archive_data: &[u8],
    offset: usize,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
) -> bool {
    read_binary_le32(archive_data, offset).ok() == Some(crc32)
        && read_binary_le32(archive_data, offset + 4).ok() == Some(compressed_size)
        && read_binary_le32(archive_data, offset + 8).ok() == Some(uncompressed_size)
}

fn read_data_descriptor_length(
    archive_data: &[u8],
    descriptor_start: usize,
    central_start: usize,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    entry_number: usize,
) -> ArchiveResult<usize> {
    const WITHOUT_SIGNATURE_SIZE: usize = 12;
    const WITH_SIGNATURE_SIZE: usize = 16;

    if descriptor_start > central_start {
        return Err(format!(
            "Archive File Error: Compressed data for entry {entry_number} extends past the central directory."
        ));
    }
    let available = central_start - descriptor_start;
    if available >= WITH_SIGNATURE_SIZE
        && read_binary_le32(archive_data, descriptor_start).ok() == Some(DATA_DESCRIPTOR_SIG)
        && descriptor32_matches(
            archive_data,
            descriptor_start + 4,
            crc32,
            compressed_size,
            uncompressed_size,
        )
    {
        return Ok(WITH_SIGNATURE_SIZE);
    }
    if available >= WITHOUT_SIGNATURE_SIZE
        && descriptor32_matches(
            archive_data,
            descriptor_start,
            crc32,
            compressed_size,
            uncompressed_size,
        )
    {
        return Ok(WITHOUT_SIGNATURE_SIZE);
    }
    Err(format!(
        "Archive File Error: Data descriptor for entry {entry_number} is missing or inconsistent."
    ))
}

fn validate_local_entry_payload(
    archive_data: &[u8],
    local_header_start: usize,
    local_record_end: usize,
    central_start: usize,
    entry: &CentralEntryMetadata<'_>,
    local_spans: &mut Vec<LocalEntrySpan>,
    pending_payloads: &mut Vec<PendingPayload>,
) -> ArchiveResult<()> {
    const GENERAL_PURPOSE_DATA_DESCRIPTOR: u16 = 1 << 3;

    let local_version_needed = read_le16(archive_data, local_header_start + 4)?;
    if local_version_needed != entry.version_needed {
        return Err(format!(
            "Archive File Error: Local and central ZIP extraction versions differ for entry {}.",
            entry.entry_number
        ));
    }
    let local_flags = read_le16(archive_data, local_header_start + 6)?;
    if local_flags != entry.flags {
        return Err(format!(
            "Archive File Error: Local and central ZIP flags differ for entry {}.",
            entry.entry_number
        ));
    }
    let local_method = read_le16(archive_data, local_header_start + 8)?;
    if local_method != entry.compression_method {
        return Err(format!(
            "Archive File Error: Local and central compression methods differ for entry {}.",
            entry.entry_number
        ));
    }

    let has_data_descriptor = entry.flags & GENERAL_PURPOSE_DATA_DESCRIPTOR != 0;
    let local_crc32 = read_le32(archive_data, local_header_start + 14)?;
    let local_compressed_size =
        read_le32(archive_data, local_header_start + 18)?;
    let local_uncompressed_size =
        read_le32(archive_data, local_header_start + 22)?;
    let local_metadata_matches = local_crc32 == entry.crc32
        && local_compressed_size == entry.compressed_size
        && local_uncompressed_size == entry.uncompressed_size;
    // Stored streams lack the DEFLATE end marker used by streaming readers.
    let placeholders = (local_crc32 == 0 || local_crc32 == entry.crc32)
        && (local_compressed_size == 0 || local_compressed_size == entry.compressed_size)
        && (local_uncompressed_size == 0 || local_uncompressed_size == entry.uncompressed_size);
    if has_data_descriptor && !local_metadata_matches && placeholders && entry.compression_method == 0 {
        return Err(format!(
            "Archive File Error: Streamed Stored entry {} has placeholder CRC or sizes. For reader compatibility, write the archive to a seekable file or use DEFLATE.",
            entry.entry_number
        ));
    }
    if !(local_metadata_matches || has_data_descriptor && placeholders) {
        return Err(format!(
            "Archive File Error: Local and central CRC/size metadata differ for entry {}.",
            entry.entry_number
        ));
    }

    let compressed_end = checked_add(
        local_record_end,
        entry.compressed_size as usize,
        "Archive File Error: Local compressed data size overflow.",
    )?;
    if compressed_end > central_start {
        return Err(format!(
            "Archive File Error: Compressed data for entry {} extends into the central directory.",
            entry.entry_number
        ));
    }
    // Bounds-check the payload range now; it is inflated later, after overlaps
    // have been rejected (see verify_pending_payloads).
    if archive_data.get(local_record_end..compressed_end).is_none() {
        return Err("Archive File Error: Compressed payload exceeds archive bounds.".to_string());
    }

    let mut local_payload_end = compressed_end;
    if has_data_descriptor {
        let descriptor_length = read_data_descriptor_length(
            archive_data,
            compressed_end,
            central_start,
            entry.crc32,
            entry.compressed_size,
            entry.uncompressed_size,
            entry.entry_number,
        )?;
        // read_data_descriptor_length already guarantees descriptor_length <= central_start - compressed_end.
        debug_assert!(descriptor_length <= central_start - compressed_end);
        local_payload_end = compressed_end + descriptor_length;
    }

    local_spans.try_reserve(1).map_err(|_| {
        "Archive Security Error: Unable to grow local-entry validation state.".to_string()
    })?;
    local_spans.push(LocalEntrySpan {
        begin: local_header_start,
        end: local_payload_end,
    });
    pending_payloads.try_reserve(1).map_err(|_| {
        "Archive Security Error: Unable to grow payload validation state.".to_string()
    })?;
    pending_payloads.push(PendingPayload {
        compression_method: entry.compression_method,
        compressed_begin: local_record_end,
        compressed_end,
        uncompressed_size: entry.uncompressed_size,
        crc32: entry.crc32,
        entry_number: entry.entry_number,
    });
    Ok(())
}

fn validate_local_entry_for_central_entry(
    archive_data: &[u8],
    central_start: usize,
    entry: &CentralEntryMetadata<'_>,
    tracking: &mut ArchiveEntryTracking,
) -> ArchiveResult<()> {
    let local_header_start = checked_add(
        ZIP_WRAP_PREFIX_SIZE,
        entry.local_header_offset,
        "Archive File Error: Local file header offset overflow.",
    )?;
    if local_header_start >= central_start {
        return Err(
            "Archive File Error: Local file header points inside the central directory."
                .to_string(),
        );
    }
    if LOCAL_RECORD_MIN_SIZE > archive_data.len() - local_header_start {
        return Err("Archive File Error: Truncated local file header.".to_string());
    }
    if archive_data.get(local_header_start..local_header_start + ZIP_LOCAL_SIG.len())
        != Some(ZIP_LOCAL_SIG.as_slice())
    {
        return Err(format!(
            "Archive File Error: Invalid local file header signature for entry {}.",
            entry.entry_number
        ));
    }

    let local_name_length = usize::from(read_le16(archive_data, local_header_start + 26)?);
    let local_extra_length = usize::from(read_le16(archive_data, local_header_start + 28)?);
    let local_name_start = checked_add(
        local_header_start,
        LOCAL_RECORD_NAME_INDEX,
        "Archive File Error: Local filename offset overflow.",
    )?;
    let local_extra_start = checked_add(
        local_name_start,
        local_name_length,
        "Archive File Error: Local filename length overflow.",
    )?;
    let local_record_end = checked_add(
        local_extra_start,
        local_extra_length,
        "Archive File Error: Local header extra-field length overflow.",
    )?;
    debug_assert!(central_start <= archive_data.len());
    if local_record_end > central_start {
        return Err(
            "Archive File Error: Local file header extends into the central directory.".to_string(),
        );
    }

    let local_name = read_zip_name(archive_data, local_name_start, local_name_length)?;
    // The central name has already passed validate_entry_name, so a local name
    // equal to it needs no second pass; a different one is still checked
    // first, so an unsafe local name is reported as such.
    let names_differ = local_name != entry.name;
    if names_differ {
        let _ = validate_entry_name(local_name, "local", entry.entry_number)?;
    }
    let local_extra = archive_data
        .get(local_extra_start..local_record_end)
        .ok_or_else(|| {
            "Archive File Error: Local extra field exceeds archive bounds.".to_string()
        })?;
    validate_zip_extra_fields(local_extra, "local-header", entry.entry_number)?;
    if names_differ {
        return Err(format!(
            "Archive Security Error: Local and central directory names differ for entry {}.",
            entry.entry_number
        ));
    }

    validate_local_entry_payload(
        archive_data,
        local_header_start,
        local_record_end,
        central_start,
        entry,
        &mut tracking.local_spans,
        &mut tracking.pending_payloads,
    )
}

fn validate_local_entry_spans(
    local_spans: &mut [LocalEntrySpan],
    central_start: usize,
) -> ArchiveResult<()> {
    if !local_spans.is_sorted_by_key(|span| span.begin) {
        local_spans.sort_unstable_by_key(|span| span.begin);
    }
    let mut has_gap = local_spans.is_empty()
        || local_spans.first().is_none_or(|span| span.begin != ZIP_WRAP_PREFIX_SIZE)
        || local_spans.last().is_none_or(|span| span.end != central_start);
    for spans in local_spans.windows(2) {
        if spans[1].begin < spans[0].end {
            return Err("Archive File Error: Local ZIP entry payloads overlap.".to_string());
        }
        if spans[1].begin != spans[0].end {
            has_gap = true;
        }
    }
    if has_gap {
        return Err(
            "Archive File Error: Archive contains unreferenced data outside local ZIP entries."
                .to_string(),
        );
    }
    Ok(())
}

// The bytes read or produced when verifying an entry, whichever is more: empty
// DEFLATE blocks can make a long stream out of no output.
fn verification_cost(payload: &PendingPayload) -> u64 {
    let compressed_size = payload.compressed_end - payload.compressed_begin;
    (compressed_size as u64).max(u64::from(payload.uncompressed_size))
}

// Bound a batch to 256 KiB and leave multiple claims per worker.
fn verification_plan(entries: &[PendingPayload]) -> (usize, usize) {
    const MAX_THREADS: usize = 16;
    const MIN_COST_PER_THREAD: u64 = 1024 * 1024;
    const BATCH: usize = 64;
    let mut total = 0;
    let mut largest = 0;
    let mut largest_stored = 0;
    let mut stored_only = true;
    for entry in entries {
        let cost = verification_cost(entry);
        total += cost;
        largest = largest.max(cost);
        if entry.compression_method == 0 {
            largest_stored = largest_stored.max(cost);
        }
        stored_only &= entry.compression_method == 0;
    }
    // Split one dominant Stored CRC instead of leaving most workers idle.
    let split_stored = largest_stored >= crate::binary_utils::PARALLEL_CRC_THRESHOLD as u64
        && total - largest_stored <= MIN_COST_PER_THREAD;
    if split_stored || total < MIN_COST_PER_THREAD
        || entries.len() <= 1
        || (stored_only && largest <= 4096 && total <= 8 * MIN_COST_PER_THREAD)
    {
        return (1, 1);
    }
    let available = thread::available_parallelism().map_or(1, usize::from);
    let threads = (1 + (total / MIN_COST_PER_THREAD) as usize)
        .min(MAX_THREADS)
        .min(available)
        .min(entries.len());
    let small = largest <= 4096
        && entries.len() >= 2 * threads * BATCH
        && largest <= 4 * total / entries.len() as u64;
    (threads, if small { BATCH } else { 1 })
}

// After overlap checks, batch small entries in directory order. Schedule
// uneven or large entries individually, largest first for load balancing.
fn verify_pending_payloads(
    archive_data: &[u8],
    pending_payloads: &[PendingPayload],
) -> ArchiveResult<()> {
    let (thread_count, batch) = verification_plan(pending_payloads);
    if thread_count <= 1 {
        let mut inflater = PayloadInflater::default();
        return pending_payloads
            .iter()
            .try_for_each(|payload| verify_entry_payload(&mut inflater, archive_data, payload, true));
    }

    let order = (batch == 1).then(|| {
        let mut order: Vec<usize> = (0..pending_payloads.len()).collect();
        order.sort_by_key(|&index| Reverse(verification_cost(&pending_payloads[index])));
        order
    });

    let next = AtomicUsize::new(0);
    let first_failed = AtomicUsize::new(pending_payloads.len());
    let failure: Mutex<Option<(usize, String)>> = Mutex::new(None);
    let verify_entries = || {
        let mut inflater = PayloadInflater::default();
        loop {
            let start = next.fetch_add(batch, Ordering::Relaxed);
            if start >= pending_payloads.len() {
                break;
            }
            for i in start..(start + batch).min(pending_payloads.len()) {
                let index = order.as_ref().map_or(i, |indices| indices[i]);
                if index > first_failed.load(Ordering::Relaxed) {
                    continue; // An earlier entry's error is the one to report.
                }
                if let Err(error) =
                    verify_entry_payload(&mut inflater, archive_data, &pending_payloads[index], false)
                {
                    let mut failure = failure.lock().unwrap_or_else(PoisonError::into_inner);
                    if failure.as_ref().is_none_or(|(failed, _)| index < *failed) {
                        *failure = Some((index, error));
                        first_failed.store(index, Ordering::Relaxed);
                    }
                }
            }
        }
    };
    crate::parallel::run_workers(thread_count, verify_entries);

    match failure.into_inner().unwrap_or_else(PoisonError::into_inner) {
        Some((_, error)) => Err(error),
        None => Ok(()),
    }
}

fn read_central_entry_metadata<'a>(
    archive_data: &'a [u8],
    cursor: usize,
    central_end: usize,
    entry_number: usize,
) -> ArchiveResult<CentralEntryMetadata<'a>> {
    let header = read_zip_central_record_header(
        archive_data,
        cursor,
        central_end,
        entry_number,
        "Archive File Error",
    )?;

    let version_needed = read_le16(archive_data, cursor + ZIP_CENTRAL_VERSION_NEEDED)?;
    let flags = read_le16(archive_data, cursor + ZIP_CENTRAL_FLAGS_OFFSET)?;
    let compression_method = read_le16(archive_data, cursor + ZIP_CENTRAL_COMPRESSION_METHOD)?;
    let crc32 = read_le32(archive_data, cursor + ZIP_CENTRAL_CRC32)?;
    let compressed_size = read_le32(archive_data, cursor + ZIP_CENTRAL_COMPRESSED_SIZE)?;
    let uncompressed_size = read_le32(archive_data, cursor + ZIP_CENTRAL_UNCOMPRESSED_SIZE)?;
    let external_attributes = read_le32(archive_data, cursor + ZIP_CENTRAL_EXTERNAL_ATTRIBUTES)?;

    // read_zip_central_record_header already validated cursor + record_size <= central_end <= archive_data.len().
    let name_start = cursor + ZIP_CENTRAL_RECORD_NAME_INDEX;
    let extra_start = name_start + header.name_length;
    let name = &archive_data[name_start..extra_start];
    let extra = &archive_data[extra_start..extra_start + header.extra_length];

    Ok(CentralEntryMetadata {
        entry_number,
        version_needed,
        flags,
        compression_method,
        crc32,
        compressed_size,
        uncompressed_size,
        external_attributes,
        local_header_offset: header.local_header_offset,
        name,
        extra,
        record_size: header.record_size,
    })
}

// Info-ZIP's unzip strips a trailing ";<digits>" version suffix from the final
// path component unless -V is given, so "main.py;1" lands on disk as "main.py".
// That rewrite makes the extracted name differ from the validated central name:
// a sibling "main.py" is silently overwritten, and the launcher's target no
// longer matches what was extracted. We pass -V in the extraction script, but
// also reject such names here so the archive is well defined under any unzip.
fn ends_with_info_zip_version_suffix(name: &[u8]) -> bool {
    let basename = match name.iter().rposition(|&byte| byte == b'/') {
        Some(slash) => &name[slash + 1..],
        None => name,
    };
    // A suffix exists only when the basename ends with ';' followed by at least
    // one digit (the ';' must immediately precede the trailing digit run).
    let digits = basename
        .iter()
        .rev()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    digits > 0 && basename.len() > digits && basename[basename.len() - digits - 1] == b';'
}

fn validate_central_entry_metadata<'a>(
    entry: &CentralEntryMetadata<'a>,
    tracking: &mut ArchiveEntryTracking<'a>,
) -> ArchiveResult<()> {
    if entry.local_header_offset == u32::MAX as usize {
        return Err(format!(
            "Archive File Error: ZIP64 local-header offset is not supported on entry {}.",
            entry.entry_number
        ));
    }

    let is_ascii = validate_entry_name(entry.name, "central-directory", entry.entry_number)?;
    fold_name_for_collision_check(
        entry.name.strip_suffix(b"/").unwrap_or(entry.name),
        &mut tracking.folded,
        is_ascii,
        entry.flags,
        entry.entry_number,
    )?;
    if ends_with_info_zip_version_suffix(entry.name) {
        return Err(format!(
            "Archive Security Error: Archive entry {} name carries an Info-ZIP version suffix \
             that would be stripped on extraction: \"{}\".",
            entry.entry_number,
            display_zip_name(entry.name)
        ));
    }
    validate_zip_extra_fields(entry.extra, "central-directory", entry.entry_number)?;
    validate_version_needed(entry.version_needed, entry.entry_number)?;
    validate_compression_method(entry.compression_method, entry.entry_number)?;
    validate_entry_attributes(entry)?;
    validate_entry_size_metadata(entry, &mut tracking.total_declared_uncompressed)?;
    tracking.paths.insert(entry.name, entry.entry_number, &tracking.folded)
}

#[derive(Debug)]
struct ValidatedArchiveSummary<'a> {
    first_referenced_filename: &'a [u8],
    first_referenced_local_offset: usize,
    has_jar_manifest_file: bool,
    verified_stored_spans: Vec<VerifiedStoredSpan>,
}

fn validate_and_summarize_archive(
    archive_data: &[u8],
) -> ArchiveResult<ValidatedArchiveSummary<'_>> {
    let central = read_zip_central_directory(
        archive_data,
        ZIP_WRAP_PREFIX_SIZE,
        archive_data.len().saturating_sub(ZIP_WRAP_TRAILER_SIZE),
        "Archive File Error",
    )?;
    validate_zip_comment_length(
        central.eocd_comment_length,
        "Archive File Error",
        "ZIP comment length overflow.",
    )?;
    let mut tracking = ArchiveEntryTracking::new(central.total_records)?;
    let mut summary = ValidatedArchiveSummary {
        first_referenced_filename: &[],
        first_referenced_local_offset: usize::MAX,
        has_jar_manifest_file: false,
        verified_stored_spans: Vec::new(),
    };

    let mut cursor = central.start;
    for record_index in 0..central.total_records {
        let entry = read_central_entry_metadata(
            archive_data,
            cursor,
            central.eocd_index,
            usize::from(record_index) + 1,
        )?;
        validate_central_entry_metadata(&entry, &mut tracking)?;
        validate_local_entry_for_central_entry(archive_data, central.start, &entry, &mut tracking)?;

        if entry.local_header_offset < summary.first_referenced_local_offset {
            summary.first_referenced_local_offset = entry.local_header_offset;
            summary.first_referenced_filename = entry.name;
        }
        if entry.name == b"META-INF/MANIFEST.MF" {
            summary.has_jar_manifest_file = true;
        }

        cursor = checked_add(
            cursor,
            entry.record_size,
            "Archive File Error: Central directory cursor overflow.",
        )?;
    }

    if cursor != central.eocd_index {
        return Err(
            "Archive File Error: Central directory size does not match parsed records.".to_string(),
        );
    }
    // Reject overlapping or non-contiguous local spans before inflating anything,
    // so nested overlapping entries cannot force repeated decompression and
    // unreferenced local headers cannot hide outside the Central Directory.
    tracking.paths.check()?;
    validate_local_entry_spans(&mut tracking.local_spans, central.start)?;
    verify_pending_payloads(
        archive_data,
        &tracking.pending_payloads,
    )?;
    if summary.first_referenced_filename.is_empty() {
        return Err("Archive File Error: No referenced local ZIP entry was found.".to_string());
    }
    const STORED_CRC_SPLICE_THRESHOLD: usize = 1024 * 1024;
    for payload in &tracking.pending_payloads {
        let len = payload.compressed_end - payload.compressed_begin;
        if payload.compression_method == 0 && len >= STORED_CRC_SPLICE_THRESHOLD {
            summary.verified_stored_spans.push(VerifiedStoredSpan {
                begin: payload.compressed_begin,
                length: len,
                crc32: payload.crc32,
            });
        }
    }
    if summary.verified_stored_spans.len() > 1 {
        summary.verified_stored_spans.sort_unstable_by_key(|span| span.begin);
    }
    Ok(summary)
}

fn classify_zip_filename(filename: &[u8]) -> ArchiveResult<FileType> {
    const FIRST_FILENAME_MIN_LENGTH: usize = 4;
    // The extraction script names this entry directly. Windows CMD decodes the
    // script in the console's OEM code page, and Info-ZIP may re-encode UTF-8
    // names outside a UTF-8 locale, so only ASCII is reproduced reliably.
    if !filename.is_ascii() {
        return Err(
            "File Error:\n\nThe first file within the archive is launched by the extraction script,\n\
             so its path must contain ASCII characters only. Rename it and try again."
                .to_string(),
        );
    }
    if filename.len() < FIRST_FILENAME_MIN_LENGTH {
        return Err(
            "File Error:\n\nName length of first file within archive is too short.\nIncrease length (minimum 4 characters). Make sure it has a valid extension."
                .to_string(),
        );
    }

    let is_folder = filename.ends_with(b"/");
    if is_folder {
        // No folder name can end in '.': scan_entry_path refuses such segments.
        return Ok(FileType::Folder);
    }

    // Parent-directory dots and a lone leading dot on a dotfile (for example
    // .bashrc or pkg.v1/.py) do not supply an extension, matching Path::extension().
    let basename = filename
        .rsplit(|byte| *byte == b'/')
        .next()
        .unwrap_or(filename);
    let Some(dot_position) = basename
        .iter()
        .rposition(|byte| *byte == b'.')
        .filter(|&pos| pos > 0)
    else {
        return Ok(FileType::LinuxExecutable);
    };
    let extension = &basename[dot_position + 1..];
    let known = EXTENSION_LIST.iter().find(|ext| extension.eq_ignore_ascii_case(ext.as_bytes()));
    Ok(match known.copied() {
        Some("pdf") => FileType::Pdf,
        Some("py") => FileType::Python,
        Some("js") => FileType::Javascript,
        Some("ps1") => FileType::Powershell,
        Some("sh") => FileType::BashShell,
        Some("exe") => FileType::WindowsExecutable,
        Some(_) => FileType::VideoAudio,
        None => FileType::UnknownFileType,
    })
}

fn copy_zip_filename(filename: &[u8]) -> ArchiveResult<Vec<u8>> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(filename.len()).map_err(|_| {
        "Archive Security Error: Unable to allocate ZIP filename metadata.".to_string()
    })?;
    copy.extend_from_slice(filename);
    Ok(copy)
}

/// Validate ZIP entries with a 1 MiB aggregate path-byte limit (excluding trailing directory slashes).
pub fn analyze_archive(archive_data: &[u8], is_zip_file: bool) -> ArchiveResult<ArchiveMetadata> {
    let summary = validate_and_summarize_archive(archive_data)?;
    let file_type = if is_zip_file {
        classify_zip_filename(summary.first_referenced_filename)?
    } else {
        if !summary.has_jar_manifest_file {
            return Err(
                "File Type Error: Archive does not appear to be a valid JAR file.".to_string(),
            );
        }
        FileType::Jar
    };

    Ok(ArchiveMetadata {
        file_type,
        first_filename: copy_zip_filename(summary.first_referenced_filename)?,
        verified_stored_spans: summary.verified_stored_spans,
    })
}

pub fn validate_archive_entry_paths(archive_data: &[u8]) -> ArchiveResult<()> {
    validate_and_summarize_archive(archive_data).map(|_| ())
}

#[cfg(test)]
mod review_tests;
