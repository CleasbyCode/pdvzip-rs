use crate::binary_utils::{
    ZIP_CENTRAL_COMPRESSED_SIZE, ZIP_CENTRAL_COMPRESSION_METHOD, ZIP_CENTRAL_CRC32,
    ZIP_CENTRAL_EXTERNAL_ATTRIBUTES, ZIP_CENTRAL_FLAGS_OFFSET, ZIP_CENTRAL_RECORD_NAME_INDEX,
    ZIP_CENTRAL_UNCOMPRESSED_SIZE, ZIP_CENTRAL_VERSION_NEEDED, ZIP_WRAP_PREFIX_SIZE,
    ZIP_WRAP_TRAILER_SIZE, checked_add, read_le16 as read_binary_le16,
    read_le32 as read_binary_le32, read_zip_central_directory, read_zip_central_record_header,
    sanitize_for_display, validate_zip_comment_length,
};
use crate::types::{ArchiveMetadata, EXTENSION_LIST, FileType};
use crc32fast::Hasher;
use flate2::{Decompress, FlushDecompress, Status};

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
// The byte-per-node path trie is deliberately capped independently of archive
// size. This bounds its worst-case allocation even when an archive contains
// many long, non-sharing names.
const MAX_TOTAL_NORMALIZED_PATH_BYTES: usize = 1024 * 1024;
const MAX_PATH_NODES: usize = MAX_TOTAL_NORMALIZED_PATH_BYTES + 1;

const ZIP_LOCAL_SIG: [u8; 4] = *b"PK\x03\x04";
const DATA_DESCRIPTOR_SIG: u32 = 0x0807_4b50;

const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_EXTENDED_LANGUAGE: u16 = 0x0008;
const EXTRA_INFOZIP_UNICODE_PATH: u16 = 0x7075;
const EXTRA_ASI_UNIX: u16 = 0x756e;
const EXTRA_LIBARCHIVE_XL: u16 = 0x6c78;

fn read_le16(data: &[u8], offset: usize, context: &str) -> ArchiveResult<u16> {
    read_binary_le16(data, offset).map_err(|_| format!("{context}: Truncated ZIP record."))
}

fn read_le32(data: &[u8], offset: usize, context: &str) -> ArchiveResult<u32> {
    read_binary_le32(data, offset).map_err(|_| format!("{context}: Truncated ZIP record."))
}

fn checked_slice<'a>(
    data: &'a [u8],
    start: usize,
    length: usize,
    overflow_error: &str,
    bounds_error: &str,
) -> ArchiveResult<&'a [u8]> {
    let end = checked_add(start, length, overflow_error)?;
    data.get(start..end).ok_or_else(|| bounds_error.to_string())
}

fn read_zip_name(data: &[u8], start: usize, length: usize) -> ArchiveResult<&[u8]> {
    checked_slice(
        data,
        start,
        length,
        "Archive File Error: ZIP filename length overflow.",
        "Archive File Error: ZIP filename exceeds archive bounds.",
    )
}

fn to_lower_ascii(byte: u8) -> u8 {
    if byte.is_ascii_uppercase() {
        byte + (b'a' - b'A')
    } else {
        byte
    }
}

fn has_windows_reserved_segment_name(segment: &[u8]) -> bool {
    if segment.len() < 3 {
        return false;
    }
    if !matches!(to_lower_ascii(segment[0]), b'a' | b'c' | b'l' | b'n' | b'p') {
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
    let equals_ascii = |expected: &[u8]| {
        stem.len() == expected.len()
            && stem
                .iter()
                .zip(expected)
                .all(|(actual, wanted)| to_lower_ascii(*actual) == *wanted)
    };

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
        to_lower_ascii(stem[0]),
        to_lower_ascii(stem[1]),
        to_lower_ascii(stem[2]),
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
                    || has_windows_reserved_segment_name(segment))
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

/// Non-ASCII names must be flagged UTF-8 and well formed. Unflagged names use a
/// legacy code page that extractors decode differently (Info-ZIP converts DOS
/// CP437 names; Windows uses the OEM code page), so they are not portable.
fn validate_entry_name_encoding(name: &[u8], flags: u16, entry_number: usize) -> ArchiveResult<()> {
    const GENERAL_PURPOSE_UTF8: u16 = 1 << 11;
    if name.is_ascii() {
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
    if text.chars().any(|ch| ('\u{80}'..='\u{9F}').contains(&ch)) {
        return Err(format!(
            "Archive File Error: Entry {entry_number} contains unsupported control characters."
        ));
    }
    Ok(())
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

/// Fold a validated entry name into the key used for collision checks.
fn fold_name_for_collision_check(name: &[u8], out: &mut Vec<u8>, is_ascii: bool) -> ArchiveResult<()> {
    out.clear();
    out.try_reserve(name.len()).map_err(|_| {
        "Archive Security Error: Unable to allocate archive path validation state.".to_string()
    })?;
    if is_ascii {
        out.extend(name.iter().map(u8::to_ascii_uppercase));
        return Ok(());
    }
    let text = std::str::from_utf8(name)
        .map_err(|_| "Archive File Error: Entry name is not valid UTF-8.".to_string())?;
    let mut buffer = [0u8; 4];
    for ch in text.chars() {
        out.extend_from_slice(upcase_for_windows_filename(ch).encode_utf8(&mut buffer).as_bytes());
    }
    Ok(())
}

const NO_PATH_NODE: u32 = u32::MAX;

#[derive(Debug)]
struct PathNode {
    first_child: u32,
    next_sibling: u32,
    label: u8,
    has_explicit_entry: bool,
    is_file: bool,
    is_directory: bool,
}

impl Default for PathNode {
    fn default() -> Self {
        Self {
            first_child: NO_PATH_NODE,
            next_sibling: NO_PATH_NODE,
            label: 0,
            has_explicit_entry: false,
            is_file: false,
            is_directory: false,
        }
    }
}

#[derive(Debug)]
struct PortablePathTrie {
    nodes: Vec<PathNode>,
    total_normalized_path_bytes: usize,
    folded: Vec<u8>, // reused buffer for the normalized key
}

impl PortablePathTrie {
    fn with_entry_capacity(entry_count: usize) -> ArchiveResult<Self> {
        let initial_capacity = entry_count
            .min(MAX_TOTAL_NORMALIZED_PATH_BYTES)
            .checked_add(1)
            .ok_or_else(|| "Archive Security Error: Path-trie capacity overflow.".to_string())?;
        let mut nodes = Vec::new();
        nodes.try_reserve_exact(initial_capacity).map_err(|_| {
            "Archive Security Error: Unable to allocate archive path validation state.".to_string()
        })?;
        nodes.push(PathNode::default());
        Ok(Self {
            nodes,
            total_normalized_path_bytes: 0,
            folded: Vec::new(),
        })
    }

    fn find_or_add_child(&mut self, parent: usize, label: u8) -> ArchiveResult<usize> {
        let mut child = self.nodes[parent].first_child;
        while child != NO_PATH_NODE {
            let index = child as usize;
            if self.nodes[index].label == label {
                return Ok(index);
            }
            child = self.nodes[index].next_sibling;
        }

        let index = self.nodes.len();
        let encoded_index = u32::try_from(index).map_err(|_| {
            "Archive Security Error: Archive path validation state exceeds its safety limit."
                .to_string()
        })?;
        let next_sibling = self.nodes[parent].first_child;
        if self.nodes.len() == self.nodes.capacity() {
            if index >= MAX_PATH_NODES {
                return Err(
                    "Archive Security Error: Archive path trie exceeds its safety limit."
                        .to_string(),
                );
            }
            // Cap geometric growth explicitly, including the final allocation.
            let growth = self
                .nodes
                .capacity()
                .min(MAX_PATH_NODES - self.nodes.capacity());
            self.nodes.try_reserve_exact(growth).map_err(|_| {
                "Archive Security Error: Unable to grow archive path validation state.".to_string()
            })?;
        }
        self.nodes.push(PathNode {
            next_sibling,
            label,
            ..PathNode::default()
        });
        self.nodes[parent].first_child = encoded_index;
        Ok(index)
    }

    /// `entry_name` must already have passed `validate_entry_name_encoding`.
    fn insert(&mut self, entry_name: &[u8], entry_number: usize, is_ascii: bool) -> ArchiveResult<()> {
        let is_directory_entry = entry_name.ends_with(b"/");
        let name_size = entry_name.len() - usize::from(is_directory_entry);
        if name_size == 0 {
            return Err(format!(
                "Archive Security Error: Empty normalized path for archive entry {entry_number}."
            ));
        }
        // Compare names the way case-insensitive Windows filesystems do. Folding
        // can change the UTF-8 length, so charge the folded key. '/' is ASCII and
        // never appears inside a multi-byte sequence, so it survives unchanged.
        let mut folded = std::mem::take(&mut self.folded);
        let result = fold_name_for_collision_check(&entry_name[..name_size], &mut folded, is_ascii)
            .and_then(|()| self.insert_folded(&folded, entry_name, is_directory_entry, entry_number));
        self.folded = folded;
        result
    }

    fn insert_folded(
        &mut self,
        folded: &[u8],
        entry_name: &[u8],
        is_directory_entry: bool,
        entry_number: usize,
    ) -> ArchiveResult<()> {
        let key_size = folded.len();
        let new_total = self
            .total_normalized_path_bytes
            .checked_add(key_size)
            .ok_or_else(|| {
                "Archive Security Error: Aggregate normalized archive path size overflow."
                    .to_string()
            })?;
        if new_total > MAX_TOTAL_NORMALIZED_PATH_BYTES {
            return Err(
                "Archive Security Error: Total archive path length exceeds the 1 MiB safety limit."
                    .to_string(),
            );
        }
        self.total_normalized_path_bytes = new_total;

        let mut node = 0usize;
        for byte in folded {
            if *byte == b'/' {
                if self.nodes[node].is_file {
                    return Err(format!(
                        "Archive Security Error: Archive entry {entry_number} conflicts with an existing file path."
                    ));
                }
                self.nodes[node].is_directory = true;
            }
            node = self.find_or_add_child(node, *byte)?;
        }

        if self.nodes[node].has_explicit_entry {
            let display_name = display_zip_name(entry_name);
            return Err(format!(
                "Archive Security Error: Duplicate or case-conflicting archive entry path detected: \"{display_name}\"."
            ));
        }

        if is_directory_entry {
            if self.nodes[node].is_file {
                return Err(format!(
                    "Archive Security Error: Directory entry {entry_number} conflicts with an existing file path."
                ));
            }
            self.nodes[node].is_directory = true;
        } else {
            if self.nodes[node].is_directory {
                return Err(format!(
                    "Archive Security Error: File entry {entry_number} conflicts with an existing directory path."
                ));
            }
            self.nodes[node].is_file = true;
        }
        self.nodes[node].has_explicit_entry = true;
        Ok(())
    }
}

#[derive(Debug)]
struct ArchiveEntryTracking {
    total_declared_uncompressed: u64,
    total_verified_uncompressed: u64,
    paths: PortablePathTrie,
    local_spans: Vec<LocalEntrySpan>,
    pending_payloads: Vec<PendingPayload>,
}

impl ArchiveEntryTracking {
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
            total_verified_uncompressed: 0,
            paths: PortablePathTrie::with_entry_capacity(capacity)?,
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

        let field_id = read_le16(extra, cursor, "Archive File Error")?;
        let field_size = usize::from(read_le16(extra, cursor + 2, "Archive File Error")?);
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
        if field_id == EXTRA_ASI_UNIX || field_id == EXTRA_LIBARCHIVE_XL {
            return Err(format!(
                "Archive Security Error: File-type override extra field 0x{field_id:04x} is not supported in {location} on entry {entry_number}."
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

// One raw-DEFLATE inflater and output buffer shared by every entry of an
// archive. Set up on first use, so a stored-only archive allocates neither, and
// reset between entries instead of allocating a fresh inflater and 64 KiB
// buffer for each of possibly tens of thousands of entries.
#[derive(Default)]
struct PayloadInflater {
    state: Option<(Decompress, Vec<u8>)>,
}

impl PayloadInflater {
    const OUTPUT_BUFFER_SIZE: usize = 64 * 1024;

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
    output_limit: u64,
    entry_number: usize,
) -> ArchiveResult<u64> {
    let (decompressor, output) = inflater.start();
    let mut input_offset = 0usize;
    let mut output_size = 0u64;
    let mut hasher = Hasher::new();

    loop {
        let input_before = decompressor.total_in();
        let output_before = decompressor.total_out();
        let status = decompressor
            .decompress(
                &compressed[input_offset..],
                output,
                FlushDecompress::None,
            )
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

        if output_size > output_limit || produced as u64 > output_limit - output_size {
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
    Ok(output_size)
}

fn verify_entry_payload(
    inflater: &mut PayloadInflater,
    compression_method: u16,
    compressed: &[u8],
    expected_uncompressed_size: u32,
    expected_crc32: u32,
    total_verified_uncompressed: u64,
    entry_number: usize,
) -> ArchiveResult<u64> {
    if total_verified_uncompressed > MAX_TOTAL_UNCOMPRESSED_SIZE {
        return Err(
            "Archive Security Error: Actual uncompressed archive size exceeds the safety limit."
                .to_string(),
        );
    }
    let remaining_output = MAX_TOTAL_UNCOMPRESSED_SIZE - total_verified_uncompressed;
    let output_limit = u64::from(expected_uncompressed_size).min(remaining_output);

    if compression_method == 8 {
        return verify_deflated_payload(
            inflater,
            compressed,
            expected_uncompressed_size,
            expected_crc32,
            output_limit,
            entry_number,
        );
    }

    if compressed.len() as u64 != u64::from(expected_uncompressed_size)
        || compressed.len() as u64 > output_limit
    {
        return Err(format!(
            "Archive File Error: Stored payload size differs from metadata on entry {entry_number}."
        ));
    }
    if payload_crc32(compressed) != expected_crc32 {
        return Err(format!(
            "Archive File Error: CRC-32 verification failed on entry {entry_number}."
        ));
    }
    Ok(compressed.len() as u64)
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

    let local_version_needed = read_le16(archive_data, local_header_start + 4, "Archive File Error")?;
    if local_version_needed != entry.version_needed {
        return Err(format!(
            "Archive File Error: Local and central ZIP extraction versions differ for entry {}.",
            entry.entry_number
        ));
    }
    let local_flags = read_le16(archive_data, local_header_start + 6, "Archive File Error")?;
    if local_flags != entry.flags {
        return Err(format!(
            "Archive File Error: Local and central ZIP flags differ for entry {}.",
            entry.entry_number
        ));
    }
    let local_method = read_le16(archive_data, local_header_start + 8, "Archive File Error")?;
    if local_method != entry.compression_method {
        return Err(format!(
            "Archive File Error: Local and central compression methods differ for entry {}.",
            entry.entry_number
        ));
    }

    let has_data_descriptor = entry.flags & GENERAL_PURPOSE_DATA_DESCRIPTOR != 0;
    let local_crc32 = read_le32(archive_data, local_header_start + 14, "Archive File Error")?;
    let local_compressed_size =
        read_le32(archive_data, local_header_start + 18, "Archive File Error")?;
    let local_uncompressed_size =
        read_le32(archive_data, local_header_start + 22, "Archive File Error")?;
    let local_metadata_matches = local_crc32 == entry.crc32
        && local_compressed_size == entry.compressed_size
        && local_uncompressed_size == entry.uncompressed_size;
    let descriptor_metadata_compatible = (local_crc32 == 0 || local_crc32 == entry.crc32)
        && (local_compressed_size == 0 || local_compressed_size == entry.compressed_size)
        && (local_uncompressed_size == 0 || local_uncompressed_size == entry.uncompressed_size);
    if (!has_data_descriptor && !local_metadata_matches)
        || (has_data_descriptor && !descriptor_metadata_compatible)
    {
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
        local_payload_end = checked_add(
            compressed_end,
            descriptor_length,
            "Archive File Error: Local data descriptor size overflow.",
        )?;
        if local_payload_end > central_start {
            return Err(format!(
                "Archive File Error: Data descriptor for entry {} extends into the central directory.",
                entry.entry_number
            ));
        }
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
    if local_header_start > archive_data.len()
        || LOCAL_RECORD_MIN_SIZE > archive_data.len() - local_header_start
    {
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

    let local_name_length = usize::from(read_le16(
        archive_data,
        local_header_start + 26,
        "Archive File Error",
    )?);
    let local_extra_length = usize::from(read_le16(
        archive_data,
        local_header_start + 28,
        "Archive File Error",
    )?);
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

// Inflate and verify every recorded payload. Called only after overlaps have
// been ruled out, so each compressed span is processed at most once.
fn verify_pending_payloads(
    archive_data: &[u8],
    pending_payloads: &[PendingPayload],
    total_verified_uncompressed: &mut u64,
) -> ArchiveResult<()> {
    let mut inflater = PayloadInflater::default();
    for payload in pending_payloads {
        let compressed = archive_data
            .get(payload.compressed_begin..payload.compressed_end)
            .ok_or_else(|| {
                "Archive File Error: Compressed payload exceeds archive bounds.".to_string()
            })?;
        let verified_size = verify_entry_payload(
            &mut inflater,
            payload.compression_method,
            compressed,
            payload.uncompressed_size,
            payload.crc32,
            *total_verified_uncompressed,
            payload.entry_number,
        )?;
        if verified_size > MAX_TOTAL_UNCOMPRESSED_SIZE - *total_verified_uncompressed {
            return Err(
                "Archive Security Error: Actual uncompressed archive size exceeds the safety limit."
                    .to_string(),
            );
        }
        *total_verified_uncompressed += verified_size;
    }
    Ok(())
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

    let version_needed = read_le16(archive_data, cursor + ZIP_CENTRAL_VERSION_NEEDED, "Archive File Error")?;
    let flags = read_le16(archive_data, cursor + ZIP_CENTRAL_FLAGS_OFFSET, "Archive File Error")?;
    let compression_method = read_le16(archive_data, cursor + ZIP_CENTRAL_COMPRESSION_METHOD, "Archive File Error")?;
    let crc32 = read_le32(archive_data, cursor + ZIP_CENTRAL_CRC32, "Archive File Error")?;
    let compressed_size = read_le32(archive_data, cursor + ZIP_CENTRAL_COMPRESSED_SIZE, "Archive File Error")?;
    let uncompressed_size = read_le32(archive_data, cursor + ZIP_CENTRAL_UNCOMPRESSED_SIZE, "Archive File Error")?;
    let external_attributes = read_le32(archive_data, cursor + ZIP_CENTRAL_EXTERNAL_ATTRIBUTES, "Archive File Error")?;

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

fn validate_central_entry_metadata(
    entry: &CentralEntryMetadata<'_>,
    tracking: &mut ArchiveEntryTracking,
) -> ArchiveResult<()> {
    if entry.local_header_offset == u32::MAX as usize {
        return Err(format!(
            "Archive File Error: ZIP64 local-header offset is not supported on entry {}.",
            entry.entry_number
        ));
    }

    let is_ascii = validate_entry_name(entry.name, "central-directory", entry.entry_number)?;
    if !is_ascii {
        validate_entry_name_encoding(entry.name, entry.flags, entry.entry_number)?;
    }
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
    tracking.paths.insert(entry.name, entry.entry_number, is_ascii)
}

#[derive(Debug)]
struct ValidatedArchiveSummary<'a> {
    first_referenced_filename: &'a [u8],
    first_referenced_local_offset: usize,
    has_jar_manifest_file: bool,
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
    };

    let mut cursor = central.start;
    for record_index in 0..central.total_records {
        let entry = read_central_entry_metadata(
            archive_data,
            cursor,
            central.end,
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

    if cursor != central.end {
        return Err(
            "Archive File Error: Central directory size does not match parsed records.".to_string(),
        );
    }
    // Reject overlapping or non-contiguous local spans before inflating anything,
    // so nested overlapping entries cannot force repeated decompression and
    // unreferenced local headers cannot hide outside the Central Directory.
    validate_local_entry_spans(&mut tracking.local_spans, central.start)?;
    verify_pending_payloads(
        archive_data,
        &tracking.pending_payloads,
        &mut tracking.total_verified_uncompressed,
    )?;
    if tracking.total_verified_uncompressed != tracking.total_declared_uncompressed {
        return Err(
            "Archive File Error: Verified archive size differs from declared metadata.".to_string(),
        );
    }
    if summary.first_referenced_filename.is_empty() {
        return Err("Archive File Error: No referenced local ZIP entry was found.".to_string());
    }
    Ok(summary)
}

fn file_type_from_extension_index(index: usize) -> FileType {
    if index <= FileType::VideoAudio as usize {
        return FileType::VideoAudio;
    }
    match index {
        30 => FileType::Pdf,
        31 => FileType::Python,
        32 => FileType::Javascript,
        33 => FileType::Powershell,
        34 => FileType::BashShell,
        35 => FileType::WindowsExecutable,
        _ => FileType::UnknownFileType,
    }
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
        // No folder name can end in '.': is_unsafe_entry_path refuses such segments.
        return Ok(FileType::Folder);
    }

    // Parent-directory dots do not supply the final component's extension.
    let basename = filename
        .rsplit(|byte| *byte == b'/')
        .next()
        .unwrap_or(filename);
    let Some(dot_position) = basename.iter().rposition(|byte| *byte == b'.') else {
        return Ok(FileType::LinuxExecutable);
    };
    let extension = &basename[dot_position + 1..];
    for (index, known_extension) in EXTENSION_LIST.iter().enumerate() {
        if extension.eq_ignore_ascii_case(known_extension.as_bytes()) {
            return Ok(file_type_from_extension_index(index));
        }
    }
    Ok(FileType::UnknownFileType)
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
    })
}

pub fn validate_archive_entry_paths(archive_data: &[u8]) -> ArchiveResult<()> {
    validate_and_summarize_archive(archive_data).map(|_| ())
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn path_trie_growth_stays_within_node_budget() {
        let mut trie = PortablePathTrie::with_entry_capacity(17).unwrap();
        for i in 0..16 {
            let name = format!("{i:02}{}", "a".repeat(65533));
            trie.insert(name.as_bytes(), i + 1, true).unwrap();
            assert!(trie.nodes.capacity() <= MAX_PATH_NODES);
        }
        trie.insert(b"zzzzzzzzzzzzzzzz", 17, true).unwrap();
        assert_eq!(
            trie.total_normalized_path_bytes,
            MAX_TOTAL_NORMALIZED_PATH_BYTES
        );
        assert!(trie.nodes.capacity() <= MAX_PATH_NODES);
        assert!(trie.insert(b"next", 18, true).unwrap_err().contains("1 MiB"));
    }

    fn wrap_raw_zip(zip: &[u8]) -> Vec<u8> {
        let mut wrapped = Vec::with_capacity(zip.len() + 12);
        wrapped.extend_from_slice(&(zip.len() as u32).to_be_bytes());
        wrapped.extend_from_slice(b"IDAT");
        wrapped.extend_from_slice(zip);
        wrapped.extend_from_slice(&[0; 4]);
        wrapped
    }

    fn make_local_record(name: &[u8], payload: &[u8]) -> (Vec<u8>, u32) {
        let crc = crc32fast::hash(payload);
        let mut local = Vec::new();
        local.extend_from_slice(b"PK\x03\x04");
        for value in [20u16, 0, 0, 0, 0] {
            local.extend_from_slice(&value.to_le_bytes());
        }
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        local.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name);
        local.extend_from_slice(payload);
        (local, crc)
    }

    fn make_central_record(name: &[u8], payload_len: usize, crc: u32, local_offset: u32) -> Vec<u8> {
        let mut central = Vec::new();
        central.extend_from_slice(b"PK\x01\x02");
        for value in [0x0314u16, 20, 0, 0, 0, 0] {
            central.extend_from_slice(&value.to_le_bytes());
        }
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload_len as u32).to_le_bytes());
        central.extend_from_slice(&(payload_len as u32).to_le_bytes());
        for value in [name.len() as u16, 0, 0, 0, 0] {
            central.extend_from_slice(&value.to_le_bytes());
        }
        central.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name);
        central
    }

    fn make_eocd(count: u16, central_size: u32, central_offset: u32) -> Vec<u8> {
        let mut eocd = Vec::new();
        eocd.extend_from_slice(b"PK\x05\x06");
        for value in [0u16, 0, count, count] {
            eocd.extend_from_slice(&value.to_le_bytes());
        }
        eocd.extend_from_slice(&central_size.to_le_bytes());
        eocd.extend_from_slice(&central_offset.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd
    }

    #[test]
    fn unreferenced_local_data_and_gaps_are_rejected() {
        let (hidden_local, _) = make_local_record(b"../evil.txt", b"hidden");
        let (real_local, real_crc) = make_local_record(b"main.py", b"print(1)");
        let (second_local, second_crc) = make_local_record(b"data.txt", b"ok");

        // Leading unreferenced local header before the referenced entry.
        let mut zip = Vec::new();
        zip.extend_from_slice(&hidden_local);
        let real_offset = zip.len() as u32;
        zip.extend_from_slice(&real_local);
        let central_offset = zip.len() as u32;
        let central = make_central_record(b"main.py", 8, real_crc, real_offset);
        let eocd = make_eocd(1, central.len() as u32, central_offset);
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&eocd);
        let err = analyze_archive(&wrap_raw_zip(&zip), true).unwrap_err();
        assert!(err.contains("unreferenced data outside local ZIP entries"), "{err}");

        // Gap between two referenced entries.
        let mut zip = Vec::new();
        zip.extend_from_slice(&real_local);
        zip.extend_from_slice(b"GAP!");
        let second_offset = zip.len() as u32;
        zip.extend_from_slice(&second_local);
        let central_offset = zip.len() as u32;
        let mut central = make_central_record(b"main.py", 8, real_crc, 0);
        central.extend_from_slice(&make_central_record(b"data.txt", 2, second_crc, second_offset));
        let eocd = make_eocd(2, central.len() as u32, central_offset);
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&eocd);
        let err = analyze_archive(&wrap_raw_zip(&zip), true).unwrap_err();
        assert!(err.contains("unreferenced data outside local ZIP entries"), "{err}");

        // Trailing gap before central directory.
        let mut zip = Vec::new();
        zip.extend_from_slice(&real_local);
        zip.extend_from_slice(b"TAIL");
        let central_offset = zip.len() as u32;
        let central = make_central_record(b"main.py", 8, real_crc, 0);
        let eocd = make_eocd(1, central.len() as u32, central_offset);
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&eocd);
        let err = analyze_archive(&wrap_raw_zip(&zip), true).unwrap_err();
        assert!(err.contains("unreferenced data outside local ZIP entries"), "{err}");

        // Local header variable fields crossing into central directory.
        let mut crossed_local = real_local.clone();
        // Inflate local extra_length so local_record_end > central_start.
        crossed_local[28..30].copy_from_slice(&32u16.to_le_bytes());
        let mut zip = Vec::new();
        zip.extend_from_slice(&crossed_local);
        let central_offset = zip.len() as u32;
        let central = make_central_record(b"main.py", 8, real_crc, 0);
        let eocd = make_eocd(1, central.len() as u32, central_offset);
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&eocd);
        let err = analyze_archive(&wrap_raw_zip(&zip), true).unwrap_err();
        assert!(err.contains("Local file header extends into the central directory"), "{err}");
    }
}
