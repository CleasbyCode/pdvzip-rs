use crate::binary_utils::{
    self, ByteOrder, CHUNK_OVERHEAD, ZIP_LOCAL_SIG,
    ZIP_PNG_TRAILING_BYTES, ZIP_WRAP_PREFIX_SIZE, ZIP_WRAP_TRAILER_SIZE,
    crc32_combine, crc32_parallel, write_value_at,
};
use crate::types::VerifiedStoredSpan;

pub type AssemblyResult<T> = Result<T, String>;

const ICCP_CHUNK_INDEX: usize = 0x21;
const CANONICAL_IEND: [u8; 12] = [0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82];

/// Scatter-gather representation of the finished polyglot so neither the cover
/// image nor the up-to-2 GiB archive needs to be copied or shifted.
pub struct PolyglotImage {
    pub image: Vec<u8>,
    pub script_chunk: Vec<u8>,
    pub archive_chunk: Vec<u8>,
}

impl PolyglotImage {
    pub fn parts(&self) -> AssemblyResult<[&[u8]; 5]> {
        if self.image.len() < ICCP_CHUNK_INDEX + CANONICAL_IEND.len()
            || self.script_chunk.len() < CHUNK_OVERHEAD
            || self.image[self.image.len() - CANONICAL_IEND.len()..] != CANONICAL_IEND
        {
            return Err(
                "PolyglotImage Error: Image buffer does not end with a canonical IEND chunk."
                    .to_string(),
            );
        }
        let body_end = self.image.len() - CANONICAL_IEND.len();
        Ok([
            &self.image[..ICCP_CHUNK_INDEX],
            &self.script_chunk,
            &self.image[ICCP_CHUNK_INDEX..body_end],
            &self.archive_chunk,
            &self.image[body_end..],
        ])
    }

    pub fn total_len(&self) -> usize {
        self.image.len() + self.script_chunk.len() + self.archive_chunk.len()
    }
}

fn write_le16(data: &mut [u8], offset: usize, value: u16) -> AssemblyResult<()> {
    binary_utils::write_le16(data, offset, value).map_err(|err| format!("ZIP Error: {err}"))
}

fn write_le32(data: &mut [u8], offset: usize, value: u32) -> AssemblyResult<()> {
    binary_utils::write_le32(data, offset, value).map_err(|err| format!("ZIP Error: {err}"))
}

struct RebasedDirectory {
    central_start: usize,
    eocd_index: usize,
}

/// UnZip reads names from FAT, HPFS and NTFS 5.0 creators in an OEM code page,
/// even with the UTF-8 flag, so a renamed entry could replace the validated first
/// one. Marking them NTFS 2.0 keeps the name; ASCII names are the same either way.
fn keep_utf8_name_on_extraction(
    archive: &mut [u8],
    record: usize,
    name_length: usize,
) -> AssemblyResult<()> {
    const NTFS_2_0: u16 = 0x0B14;
    const NTFS_5_0: u16 = 0x0B32;
    let field = record + binary_utils::ZIP_CENTRAL_VERSION_MADE_BY;
    let made_by =
        binary_utils::read_le16(archive, field).map_err(|err| format!("ZIP Error: {err}"))?;
    let name_start = record + binary_utils::ZIP_CENTRAL_RECORD_NAME_INDEX;
    if (matches!(made_by >> 8, 0 | 6) || made_by == NTFS_5_0)
        && !archive[name_start..name_start + name_length].is_ascii()
    {
        write_le16(archive, field, NTFS_2_0)?;
    }
    Ok(())
}

/// Rebases every ZIP offset in-place inside the wrapped `archive` buffer onto
/// `zip_base_offset`, returning the central directory and EOCD positions.
fn fix_zip_offsets(archive: &mut [u8], zip_base_offset: usize) -> AssemblyResult<RebasedDirectory> {
    if archive.len() < CHUNK_OVERHEAD {
        return Err("ZIP Error: Archive data is truncated.".to_string());
    }
    let zip_end_offset = archive.len() - ZIP_WRAP_TRAILER_SIZE;
    // Re-check the EOCD at the mutation boundary.
    let directory = binary_utils::read_zip_central_directory(
        archive,
        ZIP_WRAP_PREFIX_SIZE,
        zip_end_offset,
        "ZIP Error",
    )?;
    let central_start = directory.start;
    let central_end = directory.eocd_index;
    let central_offset = binary_utils::checked_add(
        zip_base_offset,
        central_start - ZIP_WRAP_PREFIX_SIZE,
        "ZIP Error: Central directory offset overflow.",
    )?;
    if central_offset >= u32::MAX as usize {
        return Err("ZIP Error: Central directory offset exceeds ZIP32 limits.".to_string());
    }
    binary_utils::validate_zip_comment_length(
        directory.eocd_comment_length,
        "ZIP Error",
        "Comment length overflow.",
    )?;

    write_le16(
        archive,
        directory.eocd_index + binary_utils::ZIP_EOCD_COMMENT_LENGTH_OFFSET,
        (usize::from(directory.eocd_comment_length) + ZIP_PNG_TRAILING_BYTES) as u16,
    )?;
    write_le32(
        archive,
        directory.eocd_index + binary_utils::ZIP_EOCD_CENTRAL_OFFSET,
        central_offset as u32,
    )?;

    let mut cursor = central_start;
    for record_index in 0..usize::from(directory.total_records) {
        let header = binary_utils::read_zip_central_record_header(
            archive,
            cursor,
            central_end,
            record_index + 1,
            "ZIP Error",
        )?;

        let local_header = binary_utils::checked_add(
            ZIP_WRAP_PREFIX_SIZE,
            header.local_header_offset,
            "ZIP Error: Local file header offset overflow.",
        )?;
        if local_header >= central_start || 4 > archive.len() - local_header {
            return Err("ZIP Error: Local file header offset is out of bounds.".to_string());
        }
        if archive[local_header..local_header + ZIP_LOCAL_SIG.len()] != ZIP_LOCAL_SIG {
            return Err(format!(
                "ZIP Error: Local file header signature mismatch for record {}.",
                record_index + 1
            ));
        }

        let local_offset = binary_utils::checked_add(
            zip_base_offset,
            header.local_header_offset,
            "ZIP Error: Local file header offset overflow.",
        )?;
        if local_offset >= u32::MAX as usize {
            return Err("ZIP Error: Local file header offset exceeds ZIP32 limits.".to_string());
        }

        write_le32(
            archive,
            cursor + binary_utils::ZIP_CENTRAL_LOCAL_OFFSET,
            local_offset as u32,
        )?;
        keep_utf8_name_on_extraction(archive, cursor, header.name_length)?;
        cursor += header.record_size;
    }

    if cursor != central_end {
        return Err("ZIP Error: Central directory size does not match parsed records.".to_string());
    }

    Ok(RebasedDirectory {
        central_start,
        eocd_index: directory.eocd_index,
    })
}

fn write_archive_chunk_crc(
    archive: &mut [u8],
    central_start: usize,
    verified_stored: &[VerifiedStoredSpan],
) -> AssemblyResult<()> {
    let crc_start = ZIP_WRAP_PREFIX_SIZE - 4;
    let crc_index = archive.len() - ZIP_WRAP_TRAILER_SIZE;

    let mut crc = 0u32;
    let mut cursor = crc_start;
    for span in verified_stored {
        // fix_zip_offsets only mutates [central_start, crc_index); only splice
        // pre-verified stored payloads strictly before central_start.
        if span.length == 0
            || span.begin < cursor.max(ZIP_WRAP_PREFIX_SIZE)
            || span.begin > central_start
            || span.length > central_start - span.begin
        {
            continue;
        }
        if span.begin > cursor {
            let gap = &archive[cursor..span.begin];
            crc = crc32_combine(crc, crc32_parallel(gap), gap.len());
        }
        crc = crc32_combine(crc, span.crc32, span.length);
        cursor = span.begin + span.length;
    }
    if cursor < crc_index {
        let tail = &archive[cursor..crc_index];
        crc = crc32_combine(crc, crc32_parallel(tail), tail.len());
    }

    write_value_at(archive, crc_index, crc as usize, 4, ByteOrder::Big)
        .map_err(|err| format!("ZIP Error: {err}"))
}

pub fn embed_chunks_scatter(
    image_vec: Vec<u8>,
    script_vec: Vec<u8>,
    mut archive_vec: Vec<u8>,
    verified_stored: &[VerifiedStoredSpan],
) -> AssemblyResult<PolyglotImage> {
    if script_vec.len() < CHUNK_OVERHEAD {
        return Err("Script Error: iCCP chunk is truncated.".to_string());
    }
    if image_vec.len() < ICCP_CHUNK_INDEX {
        return Err("PNG Error: Cover image is too small for iCCP insertion.".to_string());
    }
    if image_vec.len() < CANONICAL_IEND.len() {
        return Err("PNG Error: Cover image is truncated before IEND.".to_string());
    }
    if archive_vec.len() < CHUNK_OVERHEAD {
        return Err("ZIP Error: Archive data is truncated.".to_string());
    }
    if image_vec[image_vec.len() - CANONICAL_IEND.len()..] != CANONICAL_IEND {
        return Err("PNG Error: Cover image does not end with a canonical IEND chunk.".to_string());
    }
    let archive_data_size = archive_vec.len() - CHUNK_OVERHEAD;
    if archive_data_size > i32::MAX as usize {
        return Err("ZIP Error: Archive chunk exceeds PNG 31-bit length limit.".to_string());
    }
    archive_vec[0..4].copy_from_slice(&(archive_data_size as u32).to_be_bytes());
    archive_vec[4..8].copy_from_slice(b"IDAT");

    let png_with_script_before_iend = binary_utils::checked_add(
        image_vec.len() - CANONICAL_IEND.len(),
        script_vec.len(),
        "ZIP Error: Base offset overflow.",
    )?;
    let zip_base_offset = binary_utils::checked_add(
        png_with_script_before_iend,
        ZIP_WRAP_PREFIX_SIZE,
        "ZIP Error: Base offset overflow.",
    )?;

    let rebased = fix_zip_offsets(&mut archive_vec, zip_base_offset)?;
    write_archive_chunk_crc(&mut archive_vec, rebased.central_start, verified_stored)?;
    ensure_eocd_is_still_selected(&archive_vec, rebased.eocd_index)?;

    Ok(PolyglotImage {
        image: image_vec,
        script_chunk: script_vec,
        archive_chunk: archive_vec,
    })
}

/// `find_zip_eocd_locator` checked the archive as the user supplied it, but the
/// bytes written since then can spell a signature that extractors would act on:
/// rebasing rewrote the EOCD's comment length and central directory offset and
/// every record's local header offset (the last record's sits 20 bytes before
/// the EOCD, where a ZIP64 locator would be read), and the final CRC and IEND
/// chunk extend the comment to the end of the file. Re-check the final bytes:
/// no EOCD signature may follow the real record, since Info-ZIP and others take
/// the last one, and no ZIP64 locator may precede it.
fn ensure_eocd_is_still_selected(archive: &[u8], eocd_index: usize) -> AssemblyResult<()> {
    const SIGNATURE_OVERLAP: usize = 3;
    const ZIP64_LOCATOR_SIZE: usize = 20;

    let crc_index = archive.len() - ZIP_WRAP_TRAILER_SIZE;
    if archive[eocd_index + 1..crc_index]
        .windows(4)
        .any(|window| window == b"PK\x05\x06")
    {
        return Err(
            "Embed Error: Rebasing the archive's offsets for this cover image forms a second ZIP \
end-of-central-directory signature. Change the archive (or its comment) or the cover image and try again."
                .to_string(),
        );
    }
    let mut tail = [0u8; SIGNATURE_OVERLAP + ZIP_WRAP_TRAILER_SIZE + CANONICAL_IEND.len()];
    let tail_src = &archive[crc_index - SIGNATURE_OVERLAP..];
    tail[..tail_src.len()].copy_from_slice(tail_src);
    tail[tail_src.len()..].copy_from_slice(&CANONICAL_IEND);
    if tail.windows(4).any(|window| window == b"PK\x05\x06") {
        return Err(
            "Embed Error: The final IDAT CRC forms a ZIP end-of-central-directory signature. \
Change the archive or cover image slightly and try again."
                .to_string(),
        );
    }
    if eocd_index >= ZIP_WRAP_PREFIX_SIZE + ZIP64_LOCATOR_SIZE
        && archive[eocd_index - ZIP64_LOCATOR_SIZE..eocd_index - ZIP64_LOCATOR_SIZE + 4] == *b"PK\x06\x07"
    {
        return Err("Embed Error: Rebasing the archive's offsets for this cover image forms a ZIP64 \
locator signature before the end-of-central-directory record. Change the archive or the cover image \
and try again."
            .to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
