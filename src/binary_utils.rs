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
// libarchive (backing Windows tar.exe) scans at most 16,383 bytes back from
// EOF for the EOCD record: 16,383 - 22 (EOCD) = 16,361 final comment bytes,
// leaving 16,345 bytes before appending the 16-byte PNG trailer.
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

// Bytes that can start comments or break bash or CMD parsing before execution
// reaches the extraction script; they must not appear in IHDR width/height/CRC
// or the iCCP length LSB that bash (Linux) or CMD (Windows) may skim while
// treating the PNG as a script. (The name predates the CMD cases.)
pub const fn is_linux_problem_metacharacter(value: u8) -> bool {
    // b'\n' (0x0A): bash strips NUL then splits the line here, so a line feed
    // in an IHDR field or the iCCP length byte would move the bytes after it
    // into command position before the extraction script runs.
    // b'\r' (0x0D): the Windows stub puts its REM after a bare CR; refused in
    // case CMD breaks the header line at one, which would move the bytes after
    // it into command position.
    // 0x1A (Ctrl-Z): CMD reads it as a line feed in a batch file.
    // b'%' (0x25): CMD expands %...% across the whole line before it acts on
    // REM, so one here pairs with the % in the Linux script's ${SELF%.*} and
    // removes the REM along with what lies between.
    matches!(
        value,
        b'\n'
            | b'\r'
            | 0x1A
            | b'"'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b';'
            | b'<'
            | b'>'
            | b'`'
            | b'|'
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
    if offset > data_len || length > (data_len - offset) {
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
        let value = u16::try_from(value).map_err(overflow)?;
        field.copy_from_slice(&match byte_order {
            ByteOrder::Little => value.to_le_bytes(),
            ByteOrder::Big => value.to_be_bytes(),
        });
    } else {
        let value = u32::try_from(value).map_err(overflow)?;
        field.copy_from_slice(&match byte_order {
            ByteOrder::Little => value.to_le_bytes(),
            ByteOrder::Big => value.to_be_bytes(),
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
    let field = &data[offset..offset + length];
    Ok(match (field, byte_order) {
        (&[a, b], ByteOrder::Little) => u16::from_le_bytes([a, b]) as usize,
        (&[a, b], ByteOrder::Big) => u16::from_be_bytes([a, b]) as usize,
        (&[a, b, c, d], ByteOrder::Little) => u32::from_le_bytes([a, b, c, d]) as usize,
        (&[a, b, c, d], ByteOrder::Big) => u32::from_be_bytes([a, b, c, d]) as usize,
        _ => unreachable!("validated field length"),
    })
}

pub fn checked_add(lhs: usize, rhs: usize, context: &str) -> BinResult<usize> {
    lhs.checked_add(rhs).ok_or_else(|| context.to_string())
}

/// Bidirectional formatting characters and the Unicode line separators.
pub const fn is_text_direction_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Neutralizes terminal controls in untrusted text before it is embedded in a
/// diagnostic, so a crafted filename, archive entry name or argv[0] cannot
/// inject escape sequences via stderr: C0 controls (ESC among them), DEL, and
/// the C1 controls U+0080..U+009F (U+009B is CSI and U+009D is OSC, the same as
/// ESC [ and ESC ]). Bidirectional formatting characters and the Unicode line
/// separators go too: they make a name read as a different one ("exe.txt" for
/// "txt.exe"). Other characters are kept so non-ASCII names still display.
/// Callers turn raw bytes into text with from_utf8_lossy, so invalid bytes,
/// including bare 0x80..0x9F, are already U+FFFD.
pub fn sanitize_for_display(text: &str) -> String {
    text.chars()
        .map(|ch| {
            let code = ch as u32;
            if code < 0x20
                || code == 0x7f
                || (0x80..=0x9f).contains(&code)
                || is_text_direction_control(ch)
            {
                '?'
            } else {
                ch
            }
        })
        .collect()
}

/// sanitize_for_display for a whole diagnostic, keeping the line breaks that
/// multi-line messages use. Applied where errors are printed, so a message
/// that embeds untrusted text without sanitizing it is still safe.
pub fn sanitize_message_for_display(message: &str) -> String {
    message
        .split('\n')
        .map(sanitize_for_display)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn zip_central_directory_record_size(
    name_length: usize,
    extra_length: usize,
    comment_length: usize,
) -> BinResult<usize> {
    let variable_size = checked_add(
        name_length,
        checked_add(
            extra_length,
            comment_length,
            "Archive File Error: Central directory metadata length overflow.",
        )?,
        "Archive File Error: Central directory metadata length overflow.",
    )?;
    checked_add(
        ZIP_CENTRAL_RECORD_MIN_SIZE,
        variable_size,
        "Archive File Error: Central directory record size overflow.",
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZipEocdLocator {
    index: usize,
    comment_length: u16,
}

/// Returns the EOCD record whose comment ends exactly at `archive_end`. Fails if
/// another EOCD signature follows it or a ZIP64 locator precedes it, since
/// extractors could then select a different central directory.
fn find_zip_eocd_locator(
    data: &[u8],
    archive_begin: usize,
    archive_end: usize,
) -> BinResult<Option<ZipEocdLocator>> {
    const EOCD_MIN_SIZE: usize = ZIP_EOCD_MIN_SIZE;
    const EOCD_SIGNATURE: [u8; 4] = *b"PK\x05\x06";
    const ZIP64_LOCATOR_SIGNATURE: [u8; 4] = *b"PK\x06\x07";
    const MAX_EOCD_SEARCH_DISTANCE: usize = EOCD_MIN_SIZE + u16::MAX as usize;

    if archive_end > data.len()
        || archive_end < archive_begin
        || archive_end - archive_begin < EOCD_MIN_SIZE
    {
        return Ok(None);
    }

    let distance_floor = archive_end.saturating_sub(MAX_EOCD_SEARCH_DISTANCE);
    let search_floor = archive_begin.max(distance_floor);
    let mut position = archive_end - EOCD_SIGNATURE.len();
    if position < search_floor {
        return Ok(None);
    }

    // Extractors disagree on which EOCD to use when more than one signature is
    // present: Info-ZIP takes the last one in the file even if its comment
    // length does not reach the archive end. A signature after the selected
    // record could therefore point those extractors at a different, unvalidated
    // central directory, so treat it as an error rather than skipping it.
    let mut found_later_signature = false;
    loop {
        if data[position..position + EOCD_SIGNATURE.len()] == EOCD_SIGNATURE {
            if position + EOCD_MIN_SIZE <= archive_end
                && usize::from(read_le16(data, position + ZIP_EOCD_COMMENT_LENGTH_OFFSET)?)
                    == archive_end - position - EOCD_MIN_SIZE
            {
                if found_later_signature {
                    return Err("Archive Security Error: Archive comment contains an end-of-central-directory signature."
                        .to_string());
                }
                // Info-ZIP, 7-Zip and libarchive switch to ZIP64 when a ZIP64
                // locator immediately precedes the EOCD. Those bytes lie inside
                // the last central record, so a crafted record could redirect them.
                if position >= archive_begin + ZIP64_LOCATOR_SIZE
                    && data[position - ZIP64_LOCATOR_SIZE..position - ZIP64_LOCATOR_SIZE + 4]
                        == ZIP64_LOCATOR_SIGNATURE
                {
                    return Err(
                        "Archive Security Error: ZIP64 locator signature precedes the EOCD record.".to_string(),
                    );
                }
                return Ok(Some(ZipEocdLocator {
                    index: position,
                    comment_length: (archive_end - position - EOCD_MIN_SIZE) as u16,
                }));
            }
            found_later_signature = true;
        }

        if position == search_floor {
            break;
        }
        position -= 1;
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

/// Reads and structurally validates one central directory file header at
/// `data[cursor..central_end]`: checks bounds, signature, zero disk start,
/// and that the full variable-length record fits within `cursor..central_end`.
pub fn read_zip_central_record_header(
    data: &[u8],
    cursor: usize,
    central_end: usize,
    record_number: usize,
    error_prefix: &str,
) -> BinResult<ZipCentralRecordHeader> {
    const CENTRAL_DIR_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];

    if central_end > data.len()
        || cursor > central_end
        || ZIP_CENTRAL_RECORD_MIN_SIZE > central_end - cursor
    {
        return Err(format!(
            "{error_prefix}: Truncated central directory file header."
        ));
    }
    if data[cursor..cursor + CENTRAL_DIR_SIG.len()] != CENTRAL_DIR_SIG {
        return Err(format!(
            "{error_prefix}: Invalid central directory file header signature at record {record_number}."
        ));
    }

    let field16 = |offset: usize| {
        read_le16(data, cursor + offset).map_err(|err| format!("{error_prefix}: {err}"))
    };
    let field32 = |offset: usize| {
        read_le32(data, cursor + offset).map_err(|err| format!("{error_prefix}: {err}"))
    };
    let name_length = usize::from(field16(ZIP_CENTRAL_NAME_LENGTH_OFFSET)?);
    let extra_length = usize::from(field16(ZIP_CENTRAL_EXTRA_LENGTH_OFFSET)?);
    let comment_length = usize::from(field16(ZIP_CENTRAL_COMMENT_LENGTH_OFFSET)?);
    let disk_start = field16(ZIP_CENTRAL_DISK_START)?;
    let record_size = zip_central_directory_record_size(name_length, extra_length, comment_length)?;

    if disk_start != 0 {
        return Err(format!(
            "{error_prefix}: Multi-disk local header reference on record {record_number} is not supported."
        ));
    }
    if record_size > central_end - cursor {
        return Err(format!(
            "{error_prefix}: Central directory entry exceeds archive bounds."
        ));
    }

    Ok(ZipCentralRecordHeader {
        name_length,
        extra_length,
        local_header_offset: field32(ZIP_CENTRAL_LOCAL_OFFSET)? as usize,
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

/// Computes CRC-32 over `data`, splitting large buffers across worker threads
/// and merging partial CRCs via `crc32_combine`.
pub fn crc32_parallel(data: &[u8]) -> u32 {
    let thread_count = crate::parallel::slice_count(data.len(), PARALLEL_CRC_THRESHOLD);
    if thread_count <= 1 {
        return crc32fast::hash(data);
    }

    let chunk_size = data.len().div_ceil(thread_count);
    let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
    let partials: Vec<std::sync::atomic::AtomicU32> =
        (0..chunks.len()).map(|_| std::sync::atomic::AtomicU32::new(0)).collect();
    let next_index = std::sync::atomic::AtomicUsize::new(0);

    let run_worker = || {
        loop {
            let idx = next_index.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if idx >= chunks.len() {
                break;
            }
            partials[idx].store(
                crc32fast::hash(chunks[idx]),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
    };

    crate::parallel::run_workers(thread_count, run_worker);

    let mut combined = partials[0].load(std::sync::atomic::Ordering::Relaxed);
    for (chunk, slot) in chunks[1..].iter().zip(partials[1..].iter()) {
        combined = crc32_combine(
            combined,
            slot.load(std::sync::atomic::Ordering::Relaxed),
            chunk.len(),
        );
    }
    combined
}

/// Validates that an EOCD comment length can accommodate the appended PNG
/// trailer without overflowing `u16` or exceeding extractor search limits.
pub fn validate_zip_comment_length(
    comment_length: u16,
    error_prefix: &str,
    overflow_message: &str,
) -> BinResult<()> {
    if usize::from(comment_length) > (u16::MAX as usize - ZIP_PNG_TRAILING_BYTES) {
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
    /// First central record; offsets are positions in the data.
    pub start: usize,
}

/// Finds the EOCD of the ZIP data in `data[zip_begin..zip_end]` and validates
/// it: one disk, no ZIP64 markers, at least one record, and a central directory
/// that ends exactly at the EOCD. Error messages start with `error_prefix`.
pub fn read_zip_central_directory(
    data: &[u8],
    zip_begin: usize,
    zip_end: usize,
    error_prefix: &str,
) -> BinResult<ZipCentralDirectory> {
    const EOCD_DISK_NUMBER_OFFSET: usize = 4;
    const EOCD_CENTRAL_DISK_OFFSET: usize = 6;
    const EOCD_RECORDS_ON_DISK: usize = 8;
    const EOCD_TOTAL_RECORDS_OFFSET: usize = 10;
    const EOCD_CENTRAL_SIZE_OFFSET: usize = 12;
    let fail = |message: &str| format!("{error_prefix}: {message}");

    if zip_end > data.len() || zip_end < zip_begin || zip_end - zip_begin < ZIP_EOCD_MIN_SIZE {
        return Err(fail("Archive is too small."));
    }
    let locator = find_zip_eocd_locator(data, zip_begin, zip_end)?
        .ok_or_else(|| fail("End of central directory record not found."))?;

    let eocd = locator.index;
    let field16 = |offset: usize| read_le16(data, eocd + offset).map_err(|err| fail(&err));
    let field32 = |offset: usize| read_le32(data, eocd + offset).map_err(|err| fail(&err));
    let total_records = field16(EOCD_TOTAL_RECORDS_OFFSET)?;
    let central_size = field32(EOCD_CENTRAL_SIZE_OFFSET)?;
    let central_offset = field32(ZIP_EOCD_CENTRAL_OFFSET)?;
    if field16(EOCD_DISK_NUMBER_OFFSET)? != 0
        || field16(EOCD_CENTRAL_DISK_OFFSET)? != 0
        || field16(EOCD_RECORDS_ON_DISK)? != total_records
    {
        return Err(fail("Multi-disk ZIP archives are not supported."));
    }
    if total_records == 0 {
        return Err(fail("Archive contains no central directory entries."));
    }
    if total_records == u16::MAX || central_size == u32::MAX || central_offset == u32::MAX {
        return Err(fail("ZIP64 archives are not supported."));
    }

    let central_start = zip_begin
        .checked_add(central_offset as usize)
        .ok_or_else(|| fail("Central directory offset overflow."))?;
    let central_end = central_start
        .checked_add(central_size as usize)
        .ok_or_else(|| fail("Central directory size overflow."))?;
    if central_end > eocd {
        return Err(fail("Central directory bounds are invalid."));
    }
    if central_end != eocd {
        return Err(fail("Central directory does not end at the EOCD record."));
    }
    Ok(ZipCentralDirectory {
        eocd_index: eocd,
        eocd_comment_length: locator.comment_length,
        total_records,
        start: central_start,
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
