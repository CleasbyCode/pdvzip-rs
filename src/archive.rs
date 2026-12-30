use crate::binary_utils::{
    ZIP_CENTRAL_COMPRESSED_SIZE, ZIP_CENTRAL_COMPRESSION_METHOD, ZIP_CENTRAL_CRC32,
    ZIP_CENTRAL_EXTERNAL_ATTRIBUTES, ZIP_CENTRAL_FLAGS_OFFSET, ZIP_CENTRAL_RECORD_NAME_INDEX,
    ZIP_CENTRAL_UNCOMPRESSED_SIZE, ZIP_CENTRAL_VERSION_NEEDED, ZIP_LOCAL_SIG,
    ZIP_WRAP_PREFIX_SIZE, ZIP_WRAP_TRAILER_SIZE, checked_add, crc32_parallel,
    is_text_direction_control, read_le16 as bin_le16, read_le32 as bin_le32,
    read_zip_central_directory, read_zip_central_record_header, sanitize_for_display,
    validate_zip_comment_length,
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
const MAX_PATH_COMPONENT_BYTES: usize = 255;
const MAX_ENTRY_PATH_BYTES: usize = 3840;
const MAX_SUPPORTED_ZIP_VERSION_NEEDED: u8 = 20;
const MAX_TOTAL_UNCOMPRESSED_SIZE: u64 = 2 * 1024 * 1024 * 1024;
const MAX_TOTAL_NORMALIZED_PATH_BYTES: usize = 1024 * 1024;
const DATA_DESCRIPTOR_SIG: u32 = 0x0807_4b50;

fn try_vec<T>(capacity: usize, err: &str) -> ArchiveResult<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(capacity).map_err(|_| err.to_string())?;
    Ok(v)
}

fn read_le16(data: &[u8], offset: usize) -> ArchiveResult<u16> {
    bin_le16(data, offset).map_err(|_| "Archive File Error: Truncated ZIP record.".into())
}

fn read_le32(data: &[u8], offset: usize) -> ArchiveResult<u32> {
    bin_le32(data, offset).map_err(|_| "Archive File Error: Truncated ZIP record.".into())
}

fn read_zip_name(data: &[u8], start: usize, length: usize) -> ArchiveResult<&[u8]> {
    let end = checked_add(start, length, "Archive File Error: ZIP filename length overflow.")?;
    data.get(start..end)
        .ok_or_else(|| "Archive File Error: ZIP filename exceeds archive bounds.".into())
}

fn has_windows_reserved_segment_name(segment: &[u8]) -> bool {
    if segment.len() < 3
        || !matches!(segment[0].to_ascii_lowercase(), b'a' | b'c' | b'l' | b'n' | b'p')
    {
        return false;
    }
    let stem_end = segment.iter().position(|&b| b == b'.').unwrap_or(segment.len());
    let mut stem = &segment[..stem_end];
    while let [rest @ .., b' '] = stem {
        stem = rest;
    }
    if stem.len() < 3 {
        return false;
    }
    if [b"con".as_slice(), b"prn", b"aux", b"nul", b"conin$", b"conout$", b"clock$"]
        .iter()
        .any(|r| stem.eq_ignore_ascii_case(r))
    {
        return true;
    }
    stem.len() >= 4
        && (stem[..3].eq_ignore_ascii_case(b"com") || stem[..3].eq_ignore_ascii_case(b"lpt"))
        && matches!(&stem[3..], [b'1'..=b'9'] | [0xC2, 0xB9] | [0xC2, 0xB2] | [0xC2, 0xB3])
}

fn has_windows_short_name_syntax(segment: &[u8]) -> bool {
    let mut stem = match segment.iter().position(|&b| b == b'.') {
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
    if !(3..=8).contains(&stem.len()) {
        return false;
    }
    let Some(tilde) = stem.iter().rposition(|&b| b == b'~') else {
        return false;
    };
    tilde > 0 && tilde + 1 < stem.len() && stem[tilde + 1..].iter().all(u8::is_ascii_digit)
}

fn scan_entry_path(bytes: &[u8]) -> (bool, bool, bool) {
    let (mut has_control, mut is_unsafe, mut is_ascii) = (false, false, true);
    let norm_len = bytes.len().saturating_sub(usize::from(bytes.ends_with(b"/")));
    if bytes.is_empty() || bytes[0] == b'/' || norm_len == 0 || norm_len > MAX_ENTRY_PATH_BYTES {
        is_unsafe = true;
    }

    let mut seg_start = 0usize;
    let mut seg_invalid = false;
    for i in 0..=bytes.len() {
        if let Some(&b) = bytes.get(i) {
            if b < 0x20 || b == 0x7f {
                has_control = true;
                return (has_control, is_unsafe, is_ascii);
            }
            if b >= 0x80 {
                is_ascii = false;
                continue;
            }
            if b != b'/' {
                if matches!(b, b'\\' | b'<' | b'>' | b':' | b'"' | b'|' | b'?' | b'*') {
                    seg_invalid = true;
                }
                continue;
            }
        }
        if !is_unsafe {
            let seg = &bytes[seg_start..i];
            if !(i == bytes.len() && seg.is_empty())
                && (seg.is_empty()
                    || seg_invalid
                    || seg.len() > MAX_PATH_COMPONENT_BYTES
                    || seg == b"."
                    || seg == b".."
                    || matches!(seg.last(), Some(b'.' | b' '))
                    || has_windows_reserved_segment_name(seg)
                    || has_windows_short_name_syntax(seg))
            {
                is_unsafe = true;
            }
        }
        seg_start = i + 1;
        seg_invalid = false;
    }
    (has_control, is_unsafe, is_ascii)
}

fn display_zip_name(entry_name: &[u8]) -> String {
    sanitize_for_display(&String::from_utf8_lossy(entry_name))
}

fn validate_entry_name(entry_name: &[u8], location: &str, entry_number: usize) -> ArchiveResult<bool> {
    let (has_control, is_unsafe, is_ascii) = scan_entry_path(entry_name);
    if has_control {
        return Err(format!(
            "Archive File Error: {location} entry {entry_number} contains unsupported control characters."
        ));
    }
    if is_unsafe {
        return Err(format!(
            "Archive Security Error: Unsafe {location} archive entry path detected: \"{}\".",
            display_zip_name(entry_name)
        ));
    }
    Ok(is_ascii)
}

#[derive(Debug, Clone, Copy)]
struct LocalEntrySpan {
    begin: usize,
    end: usize,
}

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

fn upcase_for_windows_filename(ch: char) -> char {
    let cp = u32::from(ch);
    if ch.is_ascii() {
        return ch.to_ascii_uppercase();
    }
    if cp > 0xFFFF {
        return ch;
    }
    let idx = BMP_UPCASE_RANGES.partition_point(|r| u32::from(r.first) <= cp);
    let Some(range) = idx.checked_sub(1).map(|i| &BMP_UPCASE_RANGES[i]) else {
        return ch;
    };
    if cp > u32::from(range.last) || (cp - u32::from(range.first)) % u32::from(range.stride) != 0 {
        return ch;
    }
    char::from_u32(cp.wrapping_add_signed(range.delta)).unwrap_or(ch)
}

fn fold_name_for_collision_check(
    name: &[u8],
    out: &mut Vec<u8>,
    is_ascii: bool,
    flags: u16,
    entry_number: usize,
) -> ArchiveResult<()> {
    out.clear();
    out.try_reserve(name.len()).map_err(|_| {
        "Archive Security Error: Unable to allocate archive path validation state.".to_string()
    })?;
    if is_ascii {
        out.extend(name.iter().map(u8::to_ascii_uppercase));
        return Ok(());
    }
    if flags & (1 << 11) == 0 {
        return Err(format!(
            "Archive File Error: Entry {entry_number} has a non-ASCII name without the ZIP UTF-8 flag. \
             Legacy filename encodings are not supported; re-create the archive with UTF-8 filenames."
        ));
    }
    let text = std::str::from_utf8(name)
        .map_err(|_| format!("Archive File Error: Entry {entry_number} name is not valid UTF-8."))?;
    let mut buf = [0u8; 4];
    for ch in text.chars() {
        if ('\u{80}'..='\u{9F}').contains(&ch) || is_text_direction_control(ch) {
            return Err(format!(
                "Archive File Error: Entry {entry_number} contains unsupported control characters."
            ));
        }
        out.extend_from_slice(upcase_for_windows_filename(ch).encode_utf8(&mut buf).as_bytes());
    }
    Ok(())
}

#[derive(Debug)]
struct PathKey<'a> {
    path: Vec<u8>,
    name: &'a [u8],
    entry_number: usize,
}

#[derive(Debug)]
struct PathCollisionCheck<'a> {
    keys: Vec<PathKey<'a>>,
    total_path_bytes: usize,
}

impl<'a> PathCollisionCheck<'a> {
    fn with_entry_capacity(entry_count: usize) -> ArchiveResult<Self> {
        Ok(Self {
            keys: try_vec(
                entry_count,
                "Archive Security Error: Unable to allocate archive path validation state.",
            )?,
            total_path_bytes: 0,
        })
    }

    fn insert(&mut self, name: &'a [u8], entry_number: usize, folded: &[u8]) -> ArchiveResult<()> {
        if folded.len() > MAX_TOTAL_NORMALIZED_PATH_BYTES - self.total_path_bytes {
            return Err(
                "Archive Security Error: Total archive path length exceeds the 1 MiB safety limit."
                    .into(),
            );
        }
        self.total_path_bytes += folded.len();
        let mut path = try_vec(
            folded.len(),
            "Archive Security Error: Unable to grow archive path validation state.",
        )?;
        path.extend(folded.iter().map(|&b| if b == b'/' { 0 } else { b }));
        self.keys.push(PathKey { path, name, entry_number });
        Ok(())
    }

    fn check(&mut self) -> ArchiveResult<()> {
        let cmp = |a: &PathKey<'_>, b: &PathKey<'_>| (&a.path, a.entry_number).cmp(&(&b.path, b.entry_number));
        if !self.keys.is_sorted_by(|a, b| cmp(a, b).is_le()) {
            self.keys.sort_unstable_by(cmp);
        }
        for pair in self.keys.windows(2) {
            let [prev, key] = pair else { continue };
            let Some(below) = key.path.strip_prefix(prev.path.as_slice()) else { continue };
            if below.is_empty() {
                return Err(format!(
                    "Archive Security Error: Duplicate or case-conflicting archive entry path detected: \"{}\".",
                    display_zip_name(key.name)
                ));
            }
            if below[0] == 0 && !prev.name.ends_with(b"/") {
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
    folded: Vec<u8>,
    local_spans: Vec<LocalEntrySpan>,
    pending_payloads: Vec<PendingPayload>,
}

impl ArchiveEntryTracking<'_> {
    fn new(total_records: u16) -> ArchiveResult<Self> {
        let cap = usize::from(total_records);
        Ok(Self {
            total_declared_uncompressed: 0,
            paths: PathCollisionCheck::with_entry_capacity(cap)?,
            folded: Vec::new(),
            local_spans: try_vec(cap, "Archive Security Error: Unable to allocate local-entry validation state.")?,
            pending_payloads: try_vec(cap, "Archive Security Error: Unable to allocate payload validation state.")?,
        })
    }
}

fn validate_zip_extra_fields(extra: &[u8], location: &str, entry_number: usize) -> ArchiveResult<()> {
    let mut cursor = 0usize;
    while cursor < extra.len() {
        if extra.len() - cursor < 4 {
            return Err(format!(
                "Archive File Error: Malformed {location} extra field on entry {entry_number}."
            ));
        }
        let id = read_le16(extra, cursor)?;
        let size = usize::from(read_le16(extra, cursor + 2)?);
        cursor += 4;
        if size > extra.len() - cursor {
            return Err(format!(
                "Archive File Error: Malformed {location} extra field on entry {entry_number}."
            ));
        }
        match id {
            0x000a | 0x5455 | 0x5855 | 0x7855 | 0x7875 | 0xcafe => {}
            0x0001 => {
                return Err(format!(
                    "Archive File Error: ZIP64 extra field is not supported on entry {entry_number}."
                ));
            }
            0x7075 | 0x0008 => {
                return Err(format!(
                    "Archive Security Error: Path-override extra field 0x{id:04x} is not supported on entry {entry_number}."
                ));
            }
            0x756e | 0x6c78 | 0x000d => {
                return Err(format!(
                    "Archive Security Error: File-type override extra field 0x{id:04x} is not supported in {location} on entry {entry_number}."
                ));
            }
            _ => {
                return Err(format!(
                    "Archive Security Error: Unsupported ZIP extra field 0x{id:04x} in {location} on entry {entry_number}."
                ));
            }
        }
        cursor += size;
    }
    Ok(())
}

fn validate_entry_attributes(entry: &CentralEntryMetadata<'_>) -> ArchiveResult<()> {
    let n = entry.entry_number;
    if entry.flags & ((1 << 0) | (1 << 6)) != 0 {
        return Err(format!("Archive Security Error: Encrypted archive entry {n} is not supported."));
    }
    let supported = (1 << 3) | (1 << 11) | if entry.compression_method == 8 { (1 << 1) | (1 << 2) } else { 0 };
    if entry.flags & !supported != 0 {
        return Err(format!("Archive File Error: Unsupported ZIP flags on entry {n}."));
    }
    let is_dir = entry.name.ends_with(b"/");
    if entry.external_attributes & 0x10 != 0 && !is_dir {
        return Err(format!("Archive File Error: Directory metadata does not match archive entry path {n}."));
    }
    if entry.external_attributes & 0x08 != 0 {
        return Err(format!("Archive File Error: Archive entry {n} is marked as a volume label."));
    }
    match (entry.external_attributes >> 16) & 0o170000 {
        0 => Ok(()),
        0o120000 => Err(format!(
            "Archive Security Error: Symlink archive entry {n} is not supported: \"{}\".",
            display_zip_name(entry.name)
        )),
        0o040000 if !is_dir => Err(format!(
            "Archive File Error: Directory metadata does not match archive entry path {n}."
        )),
        0o100000 if is_dir => Err(format!(
            "Archive File Error: File metadata does not match archive entry path {n}."
        )),
        0o040000 | 0o100000 => Ok(()),
        _ => Err(format!(
            "Archive Security Error: Special archive entry {n} is not supported: \"{}\".",
            display_zip_name(entry.name)
        )),
    }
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
    let size = u64::from(entry.uncompressed_size);
    if size > MAX_TOTAL_UNCOMPRESSED_SIZE || *total_uncompressed > MAX_TOTAL_UNCOMPRESSED_SIZE - size {
        return Err("Archive Security Error: Total uncompressed archive size exceeds the safety limit.".into());
    }
    *total_uncompressed += size;
    Ok(())
}

// Per-worker raw-DEFLATE inflater and 256 KiB output buffer, allocated lazily.
#[derive(Default)]
struct PayloadInflater {
    state: Option<(Decompress, Vec<u8>)>,
}

impl PayloadInflater {
    const OUTPUT_BUFFER_SIZE: usize = 256 * 1024;

    fn start(&mut self) -> (&mut Decompress, &mut [u8]) {
        let (decompressor, output) = self
            .state
            .get_or_insert_with(|| (Decompress::new(false), vec![0; Self::OUTPUT_BUFFER_SIZE]));
        decompressor.reset(false);
        (decompressor, output)
    }
}

fn verify_deflated_payload(
    inflater: &mut PayloadInflater,
    compressed: &[u8],
    expected_size: u32,
    expected_crc32: u32,
    entry_number: usize,
) -> ArchiveResult<()> {
    let (decompressor, output) = inflater.start();
    let mut input_offset = 0usize;
    let mut output_size = 0u64;
    let mut hasher = Hasher::new();

    loop {
        let in_before = decompressor.total_in();
        let out_before = decompressor.total_out();
        let flush = if output_size == 0
            && (expected_size as usize) < output.len()
            && input_offset == 0
        {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };
        let status = decompressor
            .decompress(&compressed[input_offset..], output, flush)
            .map_err(|e| format!("Archive File Error: Corrupt DEFLATE stream on entry {entry_number}: {e}."))?;

        let consumed = usize::try_from(decompressor.total_in() - in_before).map_err(|_| {
            format!("Archive File Error: DEFLATE input counter overflow on entry {entry_number}.")
        })?;
        let produced = usize::try_from(decompressor.total_out() - out_before).map_err(|_| {
            format!("Archive File Error: DEFLATE output counter overflow on entry {entry_number}.")
        })?;
        input_offset = checked_add(input_offset, consumed, "Archive File Error: DEFLATE input offset overflow.")?;

        if produced as u64 > u64::from(expected_size) - output_size {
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
            let kind = if input_offset == compressed.len() { "Truncated" } else { "Invalid" };
            return Err(format!("Archive File Error: {kind} DEFLATE stream on entry {entry_number}."));
        }
    }

    if input_offset != compressed.len() || decompressor.total_in() != compressed.len() as u64 {
        return Err(format!(
            "Archive File Error: DEFLATE stream on entry {entry_number} has trailing compressed bytes."
        ));
    }
    if output_size != u64::from(expected_size) || decompressor.total_out() != output_size {
        return Err(format!(
            "Archive File Error: Actual uncompressed size differs from metadata on entry {entry_number}."
        ));
    }
    if hasher.finalize() != expected_crc32 {
        return Err(format!("Archive File Error: CRC-32 verification failed on entry {entry_number}."));
    }
    Ok(())
}

fn verify_entry_payload(
    inflater: &mut PayloadInflater,
    archive_data: &[u8],
    payload: &PendingPayload,
    allow_parallel_crc: bool,
) -> ArchiveResult<()> {
    let n = payload.entry_number;
    let compressed = archive_data
        .get(payload.compressed_begin..payload.compressed_end)
        .ok_or_else(|| "Archive File Error: Compressed payload exceeds archive bounds.".to_string())?;
    if payload.compression_method == 8 {
        return verify_deflated_payload(inflater, compressed, payload.uncompressed_size, payload.crc32, n);
    }
    if compressed.len() as u64 != u64::from(payload.uncompressed_size) {
        return Err(format!("Archive File Error: Stored payload size differs from metadata on entry {n}."));
    }
    let crc = if allow_parallel_crc { crc32_parallel(compressed) } else { crc32fast::hash(compressed) };
    if crc != payload.crc32 {
        return Err(format!("Archive File Error: CRC-32 verification failed on entry {n}."));
    }
    Ok(())
}

fn descriptor32_matches(data: &[u8], off: usize, crc: u32, comp: u32, uncomp: u32) -> bool {
    bin_le32(data, off).ok() == Some(crc)
        && bin_le32(data, off + 4).ok() == Some(comp)
        && bin_le32(data, off + 8).ok() == Some(uncomp)
}

fn read_data_descriptor_length(
    data: &[u8],
    start: usize,
    central_start: usize,
    crc: u32,
    comp: u32,
    uncomp: u32,
    entry_number: usize,
) -> ArchiveResult<usize> {
    if start > central_start {
        return Err(format!(
            "Archive File Error: Compressed data for entry {entry_number} extends past the central directory."
        ));
    }
    let avail = central_start - start;
    if avail >= 16
        && bin_le32(data, start).ok() == Some(DATA_DESCRIPTOR_SIG)
        && descriptor32_matches(data, start + 4, crc, comp, uncomp)
    {
        return Ok(16);
    }
    if avail >= 12 && descriptor32_matches(data, start, crc, comp, uncomp) {
        return Ok(12);
    }
    Err(format!("Archive File Error: Data descriptor for entry {entry_number} is missing or inconsistent."))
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
    let n = entry.entry_number;
    if read_le16(archive_data, local_header_start + 4)? != entry.version_needed {
        return Err(format!("Archive File Error: Local and central ZIP extraction versions differ for entry {n}."));
    }
    if read_le16(archive_data, local_header_start + 6)? != entry.flags {
        return Err(format!("Archive File Error: Local and central ZIP flags differ for entry {n}."));
    }
    if read_le16(archive_data, local_header_start + 8)? != entry.compression_method {
        return Err(format!("Archive File Error: Local and central compression methods differ for entry {n}."));
    }

    let has_dd = entry.flags & (1 << 3) != 0;
    let l_crc = read_le32(archive_data, local_header_start + 14)?;
    let l_comp = read_le32(archive_data, local_header_start + 18)?;
    let l_uncomp = read_le32(archive_data, local_header_start + 22)?;
    let exact = l_crc == entry.crc32 && l_comp == entry.compressed_size && l_uncomp == entry.uncompressed_size;
    let placeholders = (l_crc == 0 || l_crc == entry.crc32)
        && (l_comp == 0 || l_comp == entry.compressed_size)
        && (l_uncomp == 0 || l_uncomp == entry.uncompressed_size);
    if has_dd && !exact && placeholders && entry.compression_method == 0 {
        return Err(format!(
            "Archive File Error: Streamed Stored entry {n} has placeholder CRC or sizes. For reader compatibility, write the archive to a seekable file or use DEFLATE."
        ));
    }
    if !(exact || (has_dd && placeholders)) {
        return Err(format!("Archive File Error: Local and central CRC/size metadata differ for entry {n}."));
    }

    let compressed_end = checked_add(
        local_record_end,
        entry.compressed_size as usize,
        "Archive File Error: Local compressed data size overflow.",
    )?;
    if compressed_end > central_start {
        return Err(format!(
            "Archive File Error: Compressed data for entry {n} extends into the central directory."
        ));
    }
    if archive_data.get(local_record_end..compressed_end).is_none() {
        return Err("Archive File Error: Compressed payload exceeds archive bounds.".into());
    }

    let mut end = compressed_end;
    if has_dd {
        end += read_data_descriptor_length(
            archive_data,
            compressed_end,
            central_start,
            entry.crc32,
            entry.compressed_size,
            entry.uncompressed_size,
            n,
        )?;
    }

    local_spans.try_reserve(1).map_err(|_| {
        "Archive Security Error: Unable to grow local-entry validation state.".to_string()
    })?;
    local_spans.push(LocalEntrySpan { begin: local_header_start, end });
    pending_payloads.try_reserve(1).map_err(|_| {
        "Archive Security Error: Unable to grow payload validation state.".to_string()
    })?;
    pending_payloads.push(PendingPayload {
        compression_method: entry.compression_method,
        compressed_begin: local_record_end,
        compressed_end,
        uncompressed_size: entry.uncompressed_size,
        crc32: entry.crc32,
        entry_number: n,
    });
    Ok(())
}

fn validate_local_entry_for_central_entry(
    archive_data: &[u8],
    central_start: usize,
    entry: &CentralEntryMetadata<'_>,
    tracking: &mut ArchiveEntryTracking,
) -> ArchiveResult<()> {
    let start = checked_add(
        ZIP_WRAP_PREFIX_SIZE,
        entry.local_header_offset,
        "Archive File Error: Local file header offset overflow.",
    )?;
    if start >= central_start {
        return Err("Archive File Error: Local file header points inside the central directory.".into());
    }
    if LOCAL_RECORD_MIN_SIZE > archive_data.len() - start {
        return Err("Archive File Error: Truncated local file header.".into());
    }
    if archive_data.get(start..start + ZIP_LOCAL_SIG.len()) != Some(ZIP_LOCAL_SIG.as_slice()) {
        return Err(format!(
            "Archive File Error: Invalid local file header signature for entry {}.",
            entry.entry_number
        ));
    }

    let name_len = usize::from(read_le16(archive_data, start + 26)?);
    let extra_len = usize::from(read_le16(archive_data, start + 28)?);
    let name_start = checked_add(start, LOCAL_RECORD_MIN_SIZE, "Archive File Error: Local filename offset overflow.")?;
    let extra_start = checked_add(name_start, name_len, "Archive File Error: Local filename length overflow.")?;
    let record_end = checked_add(extra_start, extra_len, "Archive File Error: Local header extra-field length overflow.")?;
    if record_end > central_start {
        return Err("Archive File Error: Local file header extends into the central directory.".into());
    }

    let local_name = read_zip_name(archive_data, name_start, name_len)?;
    let names_differ = local_name != entry.name;
    if names_differ {
        let _ = validate_entry_name(local_name, "local", entry.entry_number)?;
    }
    let local_extra = archive_data
        .get(extra_start..record_end)
        .ok_or_else(|| "Archive File Error: Local extra field exceeds archive bounds.".to_string())?;
    validate_zip_extra_fields(local_extra, "local-header", entry.entry_number)?;
    if names_differ {
        return Err(format!(
            "Archive Security Error: Local and central directory names differ for entry {}.",
            entry.entry_number
        ));
    }

    validate_local_entry_payload(
        archive_data,
        start,
        record_end,
        central_start,
        entry,
        &mut tracking.local_spans,
        &mut tracking.pending_payloads,
    )
}

fn validate_local_entry_spans(spans: &mut [LocalEntrySpan], central_start: usize) -> ArchiveResult<()> {
    if !spans.is_sorted_by_key(|s| s.begin) {
        spans.sort_unstable_by_key(|s| s.begin);
    }
    let mut has_gap = spans.first().is_none_or(|s| s.begin != ZIP_WRAP_PREFIX_SIZE)
        || spans.last().is_none_or(|s| s.end != central_start);
    for pair in spans.windows(2) {
        if pair[1].begin < pair[0].end {
            return Err("Archive File Error: Local ZIP entry payloads overlap.".into());
        }
        has_gap |= pair[1].begin != pair[0].end;
    }
    if has_gap {
        return Err("Archive File Error: Archive contains unreferenced data outside local ZIP entries.".into());
    }
    Ok(())
}

fn verification_cost(p: &PendingPayload) -> u64 {
    ((p.compressed_end - p.compressed_begin) as u64).max(u64::from(p.uncompressed_size))
}

fn verification_plan(entries: &[PendingPayload]) -> (usize, usize) {
    const MIN_COST_PER_THREAD: u64 = 1024 * 1024;
    const BATCH: usize = 64;
    let (mut total, mut largest, mut largest_stored, mut stored_only) = (0u64, 0u64, 0u64, true);
    for e in entries {
        let cost = verification_cost(e);
        total += cost;
        largest = largest.max(cost);
        if e.compression_method == 0 {
            largest_stored = largest_stored.max(cost);
        } else {
            stored_only = false;
        }
    }
    let split_stored = largest_stored >= crate::binary_utils::PARALLEL_CRC_THRESHOLD as u64
        && total - largest_stored <= MIN_COST_PER_THREAD;
    if split_stored
        || total < MIN_COST_PER_THREAD
        || entries.len() <= 1
        || (stored_only && largest <= 4096 && total <= 8 * MIN_COST_PER_THREAD)
    {
        return (1, 1);
    }
    let threads = (1 + (total / MIN_COST_PER_THREAD) as usize)
        .min(16)
        .min(thread::available_parallelism().map_or(1, usize::from))
        .min(entries.len());
    let small = largest <= 4096
        && entries.len() >= 2 * threads * BATCH
        && largest <= 4 * total / entries.len() as u64;
    (threads, if small { BATCH } else { 1 })
}

fn verify_pending_payloads(archive_data: &[u8], payloads: &[PendingPayload]) -> ArchiveResult<()> {
    let (threads, batch) = verification_plan(payloads);
    if threads <= 1 {
        let mut inflater = PayloadInflater::default();
        return payloads
            .iter()
            .try_for_each(|p| verify_entry_payload(&mut inflater, archive_data, p, true));
    }

    let order = (batch == 1).then(|| {
        let mut order: Vec<usize> = (0..payloads.len()).collect();
        order.sort_by_key(|&i| Reverse(verification_cost(&payloads[i])));
        order
    });

    let next = AtomicUsize::new(0);
    let first_failed = AtomicUsize::new(payloads.len());
    let failure: Mutex<Option<(usize, String)>> = Mutex::new(None);

    crate::parallel::run_workers(threads, || {
        let mut inflater = PayloadInflater::default();
        loop {
            let start = next.fetch_add(batch, Ordering::Relaxed);
            if start >= payloads.len() {
                break;
            }
            for i in start..(start + batch).min(payloads.len()) {
                let idx = order.as_ref().map_or(i, |o| o[i]);
                if idx > first_failed.load(Ordering::Relaxed) {
                    continue;
                }
                if let Err(err) = verify_entry_payload(&mut inflater, archive_data, &payloads[idx], false) {
                    let mut guard = failure.lock().unwrap_or_else(PoisonError::into_inner);
                    if guard.as_ref().is_none_or(|(failed, _)| idx < *failed) {
                        *guard = Some((idx, err));
                        first_failed.store(idx, Ordering::Relaxed);
                    }
                }
            }
        }
    });

    match failure.into_inner().unwrap_or_else(PoisonError::into_inner) {
        Some((_, err)) => Err(err),
        None => Ok(()),
    }
}

fn read_central_entry_metadata<'a>(
    data: &'a [u8],
    cursor: usize,
    central_end: usize,
    entry_number: usize,
) -> ArchiveResult<CentralEntryMetadata<'a>> {
    let hdr = read_zip_central_record_header(data, cursor, central_end, entry_number, "Archive File Error")?;
    let name_start = cursor + ZIP_CENTRAL_RECORD_NAME_INDEX;
    let extra_start = name_start + hdr.name_length;
    Ok(CentralEntryMetadata {
        entry_number,
        version_needed: read_le16(data, cursor + ZIP_CENTRAL_VERSION_NEEDED)?,
        flags: read_le16(data, cursor + ZIP_CENTRAL_FLAGS_OFFSET)?,
        compression_method: read_le16(data, cursor + ZIP_CENTRAL_COMPRESSION_METHOD)?,
        crc32: read_le32(data, cursor + ZIP_CENTRAL_CRC32)?,
        compressed_size: read_le32(data, cursor + ZIP_CENTRAL_COMPRESSED_SIZE)?,
        uncompressed_size: read_le32(data, cursor + ZIP_CENTRAL_UNCOMPRESSED_SIZE)?,
        external_attributes: read_le32(data, cursor + ZIP_CENTRAL_EXTERNAL_ATTRIBUTES)?,
        local_header_offset: hdr.local_header_offset,
        name: &data[name_start..extra_start],
        extra: &data[extra_start..extra_start + hdr.extra_length],
        record_size: hdr.record_size,
    })
}

fn ends_with_info_zip_version_suffix(name: &[u8]) -> bool {
    let base = name.rsplit(|&b| b == b'/').next().unwrap_or(name);
    let digits = base.iter().rev().take_while(|b| b.is_ascii_digit()).count();
    digits > 0 && base.len() > digits && base[base.len() - digits - 1] == b';'
}

fn validate_central_entry_metadata<'a>(
    entry: &CentralEntryMetadata<'a>,
    tracking: &mut ArchiveEntryTracking<'a>,
) -> ArchiveResult<()> {
    let n = entry.entry_number;
    if entry.local_header_offset == u32::MAX as usize {
        return Err(format!("Archive File Error: ZIP64 local-header offset is not supported on entry {n}."));
    }
    let is_ascii = validate_entry_name(entry.name, "central-directory", n)?;
    fold_name_for_collision_check(
        entry.name.strip_suffix(b"/").unwrap_or(entry.name),
        &mut tracking.folded,
        is_ascii,
        entry.flags,
        n,
    )?;
    if ends_with_info_zip_version_suffix(entry.name) {
        return Err(format!(
            "Archive Security Error: Archive entry {n} name carries an Info-ZIP version suffix \
             that would be stripped on extraction: \"{}\".",
            display_zip_name(entry.name)
        ));
    }
    validate_zip_extra_fields(entry.extra, "central-directory", n)?;
    let spec_ver = (entry.version_needed & 0xFF) as u8;
    if spec_ver > MAX_SUPPORTED_ZIP_VERSION_NEEDED {
        return Err(format!(
            "Archive File Error: Unsupported ZIP version needed to extract ({}.{}) on entry {n}. \
             Only ZIP versions up to 2.0 are supported.",
            spec_ver / 10,
            spec_ver % 10
        ));
    }
    if !matches!(entry.compression_method, 0 | 8) {
        return Err(format!(
            "Archive File Error: Unsupported ZIP compression method {} on entry {n}.",
            entry.compression_method
        ));
    }
    validate_entry_attributes(entry)?;
    validate_entry_size_metadata(entry, &mut tracking.total_declared_uncompressed)?;
    tracking.paths.insert(entry.name, n, &tracking.folded)
}

struct ValidatedArchiveSummary<'a> {
    first_filename: &'a [u8],
    has_jar_manifest: bool,
    verified_stored_spans: Vec<VerifiedStoredSpan>,
}

fn validate_and_summarize_archive(archive_data: &[u8]) -> ArchiveResult<ValidatedArchiveSummary<'_>> {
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
    let mut first_filename: &[u8] = &[];
    let mut first_offset = usize::MAX;
    let mut has_jar_manifest = false;

    let mut cursor = central.start;
    for i in 0..central.total_records {
        let entry = read_central_entry_metadata(archive_data, cursor, central.eocd_index, usize::from(i) + 1)?;
        validate_central_entry_metadata(&entry, &mut tracking)?;
        validate_local_entry_for_central_entry(archive_data, central.start, &entry, &mut tracking)?;
        if entry.local_header_offset < first_offset {
            first_offset = entry.local_header_offset;
            first_filename = entry.name;
        }
        has_jar_manifest |= entry.name == b"META-INF/MANIFEST.MF";
        cursor = checked_add(cursor, entry.record_size, "Archive File Error: Central directory cursor overflow.")?;
    }

    if cursor != central.eocd_index {
        return Err("Archive File Error: Central directory size does not match parsed records.".into());
    }
    tracking.paths.check()?;
    validate_local_entry_spans(&mut tracking.local_spans, central.start)?;
    verify_pending_payloads(archive_data, &tracking.pending_payloads)?;
    if first_filename.is_empty() {
        return Err("Archive File Error: No referenced local ZIP entry was found.".into());
    }

    let mut verified_stored_spans: Vec<VerifiedStoredSpan> = tracking
        .pending_payloads
        .iter()
        .filter_map(|p| {
            let len = p.compressed_end - p.compressed_begin;
            (p.compression_method == 0 && len >= 1024 * 1024).then_some(VerifiedStoredSpan {
                begin: p.compressed_begin,
                length: len,
                crc32: p.crc32,
            })
        })
        .collect();
    if verified_stored_spans.len() > 1 {
        verified_stored_spans.sort_unstable_by_key(|s| s.begin);
    }
    Ok(ValidatedArchiveSummary { first_filename, has_jar_manifest, verified_stored_spans })
}

fn classify_zip_filename(filename: &[u8]) -> ArchiveResult<FileType> {
    if !filename.is_ascii() {
        return Err(
            "File Error:\n\nThe first file within the archive is launched by the extraction script,\n\
             so its path must contain ASCII characters only. Rename it and try again."
                .into(),
        );
    }
    if filename.len() < 4 {
        return Err(
            "File Error:\n\nName length of first file within archive is too short.\n\
             Increase length (minimum 4 characters). Make sure it has a valid extension."
                .into(),
        );
    }
    if filename.ends_with(b"/") {
        return Ok(FileType::Folder);
    }
    let base = filename.rsplit(|&b| b == b'/').next().unwrap_or(filename);
    let Some(dot) = base.iter().rposition(|&b| b == b'.').filter(|&p| p > 0) else {
        return Ok(FileType::LinuxExecutable);
    };
    let ext = &base[dot + 1..];
    Ok(match EXTENSION_LIST.iter().find(|e| ext.eq_ignore_ascii_case(e.as_bytes())).copied() {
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

pub fn analyze_archive(archive_data: &[u8], is_zip_file: bool) -> ArchiveResult<ArchiveMetadata> {
    let summary = validate_and_summarize_archive(archive_data)?;
    let file_type = if is_zip_file {
        classify_zip_filename(summary.first_filename)?
    } else {
        if !summary.has_jar_manifest {
            return Err("File Type Error: Archive does not appear to be a valid JAR file.".into());
        }
        FileType::Jar
    };
    let mut first_filename = try_vec(
        summary.first_filename.len(),
        "Archive Security Error: Unable to allocate ZIP filename metadata.",
    )?;
    first_filename.extend_from_slice(summary.first_filename);
    Ok(ArchiveMetadata {
        file_type,
        first_filename,
        verified_stored_spans: summary.verified_stored_spans,
    })
}

pub fn validate_archive_entry_paths(archive_data: &[u8]) -> ArchiveResult<()> {
    validate_and_summarize_archive(archive_data).map(|_| ())
}

#[cfg(test)]
mod review_tests;
