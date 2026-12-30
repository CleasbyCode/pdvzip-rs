use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    Big,
    Little,
}

pub type BinResult<T> = Result<T, String>;

pub(crate) const ZIP_LOCAL_SIG: [u8; 4] = *b"PK\x03\x04";
pub(crate) const CHUNK_OVERHEAD: usize = 12;

// ZIP chunk wrapping and record layout shared by archive validation and polyglot assembly.
pub const ZIP_WRAP_PREFIX_SIZE: usize = 8; // IDAT length + type
pub const ZIP_WRAP_TRAILER_SIZE: usize = 4; // IDAT CRC
pub const ZIP_IEND_CHUNK_SIZE: usize = CHUNK_OVERHEAD;
pub const ZIP_PNG_TRAILING_BYTES: usize = ZIP_WRAP_TRAILER_SIZE + ZIP_IEND_CHUNK_SIZE;
pub const ZIP_EOCD_MIN_SIZE: usize = 22;
pub const ZIP_EOCD_CENTRAL_OFFSET: usize = 16;
pub const ZIP_EOCD_COMMENT_LENGTH_OFFSET: usize = 20;
// libarchive (Windows tar.exe) scans at most 16,383 bytes back from EOF for EOCD:
// 16,383 - 22 = 16,361 final comment bytes, leaving 16,345 before the 16-byte PNG trailer.
pub const MAX_COMPATIBLE_FINAL_ZIP_COMMENT_LENGTH: usize = 16361;
pub const MAX_COMPATIBLE_ZIP_COMMENT_LENGTH: usize =
    MAX_COMPATIBLE_FINAL_ZIP_COMMENT_LENGTH - ZIP_PNG_TRAILING_BYTES;
pub const ZIP64_LOCATOR_SIZE: usize = 20;
pub const ZIP_CENTRAL_RECORD_MIN_SIZE: usize = 46;
pub const ZIP_CENTRAL_RECORD_NAME_INDEX: usize = ZIP_CENTRAL_RECORD_MIN_SIZE;
pub const ZIP_CENTRAL_VERSION_MADE_BY: usize = 4;
pub const ZIP_CENTRAL_VERSION_NEEDED: usize = 6;
pub const ZIP_CENTRAL_FLAGS_OFFSET: usize = 8;
pub const ZIP_CENTRAL_COMPRESSION_METHOD: usize = 10;
pub const ZIP_CENTRAL_CRC32: usize = 16;
pub const ZIP_CENTRAL_COMPRESSED_SIZE: usize = 20;
pub const ZIP_CENTRAL_UNCOMPRESSED_SIZE: usize = 24;
pub const ZIP_CENTRAL_NAME_LENGTH_OFFSET: usize = 28;
pub const ZIP_CENTRAL_EXTRA_LENGTH_OFFSET: usize = 30;
pub const ZIP_CENTRAL_COMMENT_LENGTH_OFFSET: usize = 32;
pub const ZIP_CENTRAL_DISK_START: usize = 34;
pub const ZIP_CENTRAL_EXTERNAL_ATTRIBUTES: usize = 38;
pub const ZIP_CENTRAL_LOCAL_OFFSET: usize = 42;

// Bytes that break bash or CMD parsing before execution reaches the extraction script.
pub const fn is_linux_problem_metacharacter(value: u8) -> bool {
    matches!(
        value,
        b'\n' | b'\r' | 0x1A | b'"' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'(' | b')' | b';'
            | b'<' | b'>' | b'`' | b'|'
    )
}

fn validate_field_bounds(
    data_len: usize,
    offset: usize,
    length: usize,
    fn_name: &str,
) -> BinResult<()> {
    if !matches!(length, 2 | 4) {
        return Err(format!("{fn_name}: unsupported length {length}"));
    }
    if offset > data_len || length > data_len - offset {
        return Err(format!("{fn_name}: index out of bounds"));
    }
    Ok(())
}

pub fn write_value_at(
    data: &mut [u8],
    offset: usize,
    value: usize,
    length: usize,
    byte_order: ByteOrder,
) -> BinResult<()> {
    validate_field_bounds(data.len(), offset, length, "write_value_at")?;
    let overflow = |_| format!("write_value_at: value {value} exceeds {length}-byte field");
    let field = &mut data[offset..offset + length];
    if length == 2 {
        let v = u16::try_from(value).map_err(overflow)?;
        field.copy_from_slice(&if byte_order == ByteOrder::Little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    } else {
        let v = u32::try_from(value).map_err(overflow)?;
        field.copy_from_slice(&if byte_order == ByteOrder::Little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    }
    Ok(())
}

pub fn read_value_at(
    data: &[u8],
    offset: usize,
    length: usize,
    byte_order: ByteOrder,
) -> BinResult<usize> {
    validate_field_bounds(data.len(), offset, length, "read_value_at")?;
    Ok(match (&data[offset..offset + length], byte_order) {
        (&[a, b], ByteOrder::Little) => u16::from_le_bytes([a, b]) as usize,
        (&[a, b], ByteOrder::Big) => u16::from_be_bytes([a, b]) as usize,
        (&[a, b, c, d], ByteOrder::Little) => u32::from_le_bytes([a, b, c, d]) as usize,
        (&[a, b, c, d], ByteOrder::Big) => u32::from_be_bytes([a, b, c, d]) as usize,
        _ => unreachable!("validated field length"),
    })
}

pub fn checked_add(lhs: usize, rhs: usize, context: &str) -> BinResult<usize> {
    lhs.checked_add(rhs).ok_or_else(|| context.into())
}

/// Bidirectional formatting characters and the Unicode line separators.
pub const fn is_text_direction_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Neutralizes C0/DEL/C1 controls and bidi/line-separator characters before display.
pub fn sanitize_for_display(text: &str) -> String {
    text.chars()
        .map(|ch| {
            let c = ch as u32;
            if c < 0x20 || c == 0x7f || (0x80..=0x9f).contains(&c) || is_text_direction_control(ch)
            {
                '?'
            } else {
                ch
            }
        })
        .collect()
}

pub fn sanitize_message_for_display(message: &str) -> String {
    message.split('\n').map(sanitize_for_display).collect::<Vec<_>>().join("\n")
}

pub fn zip_central_directory_record_size(
    name_length: usize,
    extra_length: usize,
    comment_length: usize,
) -> BinResult<usize> {
    const META_ERR: &str = "Archive File Error: Central directory metadata length overflow.";
    let variable = checked_add(name_length, checked_add(extra_length, comment_length, META_ERR)?, META_ERR)?;
    checked_add(
        ZIP_CENTRAL_RECORD_MIN_SIZE,
        variable,
        "Archive File Error: Central directory record size overflow.",
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZipEocdLocator {
    index: usize,
    comment_length: u16,
}

fn find_zip_eocd_locator(
    data: &[u8],
    archive_begin: usize,
    archive_end: usize,
) -> BinResult<Option<ZipEocdLocator>> {
    const EOCD_SIG: [u8; 4] = *b"PK\x05\x06";
    const ZIP64_LOCATOR_SIG: [u8; 4] = *b"PK\x06\x07";
    const MAX_SEARCH: usize = ZIP_EOCD_MIN_SIZE + u16::MAX as usize;

    if archive_end > data.len() || archive_end < archive_begin || archive_end - archive_begin < ZIP_EOCD_MIN_SIZE {
        return Ok(None);
    }

    let search_floor = archive_begin.max(archive_end.saturating_sub(MAX_SEARCH));
    let mut pos = archive_end - EOCD_SIG.len();
    if pos < search_floor {
        return Ok(None);
    }

    let mut found_later_signature = false;
    loop {
        if data[pos..pos + EOCD_SIG.len()] == EOCD_SIG {
            if pos + ZIP_EOCD_MIN_SIZE <= archive_end
                && usize::from(read_le16(data, pos + ZIP_EOCD_COMMENT_LENGTH_OFFSET)?)
                    == archive_end - pos - ZIP_EOCD_MIN_SIZE
            {
                if found_later_signature {
                    return Err(
                        "Archive Security Error: Archive comment contains an end-of-central-directory signature."
                            .into(),
                    );
                }
                if pos >= archive_begin + ZIP64_LOCATOR_SIZE
                    && data[pos - ZIP64_LOCATOR_SIZE..pos - ZIP64_LOCATOR_SIZE + 4]
                        == ZIP64_LOCATOR_SIG
                {
                    return Err(
                        "Archive Security Error: ZIP64 locator signature precedes the EOCD record."
                            .into(),
                    );
                }
                return Ok(Some(ZipEocdLocator {
                    index: pos,
                    comment_length: (archive_end - pos - ZIP_EOCD_MIN_SIZE) as u16,
                }));
            }
            found_later_signature = true;
        }
        if pos == search_floor {
            break;
        }
        pos -= 1;
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipCentralRecordHeader {
    pub name_length: usize,
    pub extra_length: usize,
    pub local_header_offset: usize,
    pub record_size: usize,
}

pub fn read_zip_central_record_header(
    data: &[u8],
    cursor: usize,
    central_end: usize,
    record_number: usize,
    error_prefix: &str,
) -> BinResult<ZipCentralRecordHeader> {
    if central_end > data.len() || cursor > central_end || ZIP_CENTRAL_RECORD_MIN_SIZE > central_end - cursor {
        return Err(format!("{error_prefix}: Truncated central directory file header."));
    }
    if &data[cursor..cursor + 4] != b"PK\x01\x02" {
        return Err(format!(
            "{error_prefix}: Invalid central directory file header signature at record {record_number}."
        ));
    }

    let f16 = |off: usize| read_le16(data, cursor + off).map_err(|e| format!("{error_prefix}: {e}"));
    let f32 = |off: usize| read_le32(data, cursor + off).map_err(|e| format!("{error_prefix}: {e}"));
    let name_length = usize::from(f16(ZIP_CENTRAL_NAME_LENGTH_OFFSET)?);
    let extra_length = usize::from(f16(ZIP_CENTRAL_EXTRA_LENGTH_OFFSET)?);
    let comment_length = usize::from(f16(ZIP_CENTRAL_COMMENT_LENGTH_OFFSET)?);
    let record_size = zip_central_directory_record_size(name_length, extra_length, comment_length)?;

    if f16(ZIP_CENTRAL_DISK_START)? != 0 {
        return Err(format!(
            "{error_prefix}: Multi-disk local header reference on record {record_number} is not supported."
        ));
    }
    if record_size > central_end - cursor {
        return Err(format!("{error_prefix}: Central directory entry exceeds archive bounds."));
    }
    Ok(ZipCentralRecordHeader {
        name_length,
        extra_length,
        local_header_offset: f32(ZIP_CENTRAL_LOCAL_OFFSET)? as usize,
        record_size,
    })
}

/// Combines `crc1 = CRC(A)` and `crc2 = CRC(B)` into `CRC(A || B)` where `len2 = |B|`.
pub fn crc32_combine(crc1: u32, crc2: u32, len2: usize) -> u32 {
    if len2 == 0 {
        return crc1;
    }
    let mut combined = crc32fast::Hasher::new_with_initial_len(crc1, 0);
    combined.combine(&crc32fast::Hasher::new_with_initial_len(crc2, len2 as u64));
    combined.finalize()
}

pub(crate) const PARALLEL_CRC_THRESHOLD: usize = 2 * crate::parallel::MIN_SLICE_BYTES;

pub fn crc32_parallel(data: &[u8]) -> u32 {
    let thread_count = crate::parallel::slice_count(data.len(), PARALLEL_CRC_THRESHOLD);
    if thread_count <= 1 {
        return crc32fast::hash(data);
    }

    let chunks: Vec<&[u8]> = data.chunks(data.len().div_ceil(thread_count)).collect();
    let partials: Vec<AtomicU32> = (0..chunks.len()).map(|_| AtomicU32::new(0)).collect();
    let next = AtomicUsize::new(0);

    crate::parallel::run_workers(thread_count, || loop {
        let idx = next.fetch_add(1, Ordering::Relaxed);
        if idx >= chunks.len() {
            break;
        }
        partials[idx].store(crc32fast::hash(chunks[idx]), Ordering::Relaxed);
    });

    chunks[1..]
        .iter()
        .zip(&partials[1..])
        .fold(partials[0].load(Ordering::Relaxed), |acc, (chunk, slot)| {
            crc32_combine(acc, slot.load(Ordering::Relaxed), chunk.len())
        })
}

pub fn validate_zip_comment_length(
    comment_length: u16,
    error_prefix: &str,
    overflow_message: &str,
) -> BinResult<()> {
    if usize::from(comment_length) > u16::MAX as usize - ZIP_PNG_TRAILING_BYTES {
        return Err(format!("{error_prefix}: {overflow_message}"));
    }
    if usize::from(comment_length) > MAX_COMPATIBLE_ZIP_COMMENT_LENGTH {
        return Err(format!(
            "{error_prefix}: Archive comment length ({comment_length} bytes) exceeds the \
             {MAX_COMPATIBLE_ZIP_COMMENT_LENGTH}-byte limit required for extractor compatibility \
             after PNG trailer embedding."
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipCentralDirectory {
    pub eocd_index: usize,
    pub eocd_comment_length: u16,
    pub total_records: u16,
    pub start: usize,
}

pub fn read_zip_central_directory(
    data: &[u8],
    zip_begin: usize,
    zip_end: usize,
    error_prefix: &str,
) -> BinResult<ZipCentralDirectory> {
    let fail = |msg: &str| format!("{error_prefix}: {msg}");
    if zip_end > data.len() || zip_end < zip_begin || zip_end - zip_begin < ZIP_EOCD_MIN_SIZE {
        return Err(fail("Archive is too small."));
    }
    let locator = find_zip_eocd_locator(data, zip_begin, zip_end)?
        .ok_or_else(|| fail("End of central directory record not found."))?;
    let eocd = locator.index;
    let f16 = |off: usize| read_le16(data, eocd + off).map_err(|e| fail(&e));
    let f32 = |off: usize| read_le32(data, eocd + off).map_err(|e| fail(&e));

    let total_records = f16(10)?;
    let central_size = f32(12)?;
    let central_offset = f32(ZIP_EOCD_CENTRAL_OFFSET)?;
    if f16(4)? != 0 || f16(6)? != 0 || f16(8)? != total_records {
        return Err(fail("Multi-disk ZIP archives are not supported."));
    }
    if total_records == 0 {
        return Err(fail("Archive contains no central directory entries."));
    }
    if total_records == u16::MAX || central_size == u32::MAX || central_offset == u32::MAX {
        return Err(fail("ZIP64 archives are not supported."));
    }
    let start = zip_begin
        .checked_add(central_offset as usize)
        .ok_or_else(|| fail("Central directory offset overflow."))?;
    let end = start
        .checked_add(central_size as usize)
        .ok_or_else(|| fail("Central directory size overflow."))?;
    if end > eocd {
        return Err(fail("Central directory bounds are invalid."));
    }
    if end != eocd {
        return Err(fail("Central directory does not end at the EOCD record."));
    }
    Ok(ZipCentralDirectory {
        eocd_index: eocd,
        eocd_comment_length: locator.comment_length,
        total_records,
        start,
    })
}

pub fn read_le16(data: &[u8], offset: usize) -> BinResult<u16> {
    read_value_at(data, offset, 2, ByteOrder::Little).map(|v| v as u16)
}

pub fn read_le32(data: &[u8], offset: usize) -> BinResult<u32> {
    read_value_at(data, offset, 4, ByteOrder::Little).map(|v| v as u32)
}

pub fn write_le16(data: &mut [u8], offset: usize, value: u16) -> BinResult<()> {
    write_value_at(data, offset, usize::from(value), 2, ByteOrder::Little)
}

pub fn write_le32(data: &mut [u8], offset: usize, value: u32) -> BinResult<()> {
    write_value_at(data, offset, value as usize, 4, ByteOrder::Little)
}

#[cfg(test)]
mod tests;
