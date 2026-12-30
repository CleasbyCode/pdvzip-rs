use crate::binary_utils::{
    self, ByteOrder, CHUNK_OVERHEAD, ZIP_CENTRAL_LOCAL_OFFSET, ZIP_CENTRAL_RECORD_NAME_INDEX,
    ZIP_CENTRAL_VERSION_MADE_BY, ZIP_EOCD_CENTRAL_OFFSET, ZIP_EOCD_COMMENT_LENGTH_OFFSET,
    ZIP_LOCAL_SIG, ZIP_PNG_TRAILING_BYTES, ZIP_WRAP_PREFIX_SIZE, ZIP_WRAP_TRAILER_SIZE,
    ZIP64_LOCATOR_SIZE, checked_add, crc32_combine, crc32_parallel, read_zip_central_directory,
    read_zip_central_record_header, validate_zip_comment_length, write_value_at,
};
use crate::types::VerifiedStoredSpan;

pub type AssemblyResult<T> = Result<T, String>;

const ICCP_CHUNK_INDEX: usize = 0x21;
const CANONICAL_IEND: [u8; 12] = [0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82];

fn ends_with_canonical_iend(bytes: &[u8]) -> bool {
    bytes.ends_with(&CANONICAL_IEND)
}

/// Scatter-gather view of the finished polyglot (avoids copying cover or archive).
pub struct PolyglotImage {
    pub image: Vec<u8>,
    pub script_chunk: Vec<u8>,
    pub archive_chunk: Vec<u8>,
}

impl PolyglotImage {
    pub fn parts(&self) -> AssemblyResult<[&[u8]; 5]> {
        if self.image.len() < ICCP_CHUNK_INDEX + CANONICAL_IEND.len()
            || self.script_chunk.len() < CHUNK_OVERHEAD
            || !ends_with_canonical_iend(&self.image)
        {
            return Err(
                "PolyglotImage Error: Image buffer does not end with a canonical IEND chunk."
                    .into(),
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

fn zip_err(err: String) -> String {
    format!("ZIP Error: {err}")
}

// UnZip reads FAT/HPFS/NTFS-5.0 names via an OEM code page even with the UTF-8
// flag; marking non-ASCII entries NTFS 2.0 preserves their validated UTF-8 names.
fn keep_utf8_name_on_extraction(
    archive: &mut [u8],
    record: usize,
    name_length: usize,
) -> AssemblyResult<()> {
    const NTFS_2_0: u16 = 0x0B14;
    const NTFS_5_0: u16 = 0x0B32;
    let field = record + ZIP_CENTRAL_VERSION_MADE_BY;
    let made_by = binary_utils::read_le16(archive, field).map_err(zip_err)?;
    let name_start = record + ZIP_CENTRAL_RECORD_NAME_INDEX;
    if (matches!(made_by >> 8, 0 | 6) || made_by == NTFS_5_0)
        && !archive[name_start..name_start + name_length].is_ascii()
    {
        binary_utils::write_le16(archive, field, NTFS_2_0).map_err(zip_err)?;
    }
    Ok(())
}

/// Rebases ZIP offsets in place onto `zip_base_offset`; returns `(central_start, eocd_index)`.
fn fix_zip_offsets(archive: &mut [u8], zip_base_offset: usize) -> AssemblyResult<(usize, usize)> {
    if archive.len() < CHUNK_OVERHEAD {
        return Err("ZIP Error: Archive data is truncated.".into());
    }
    let dir = read_zip_central_directory(
        archive,
        ZIP_WRAP_PREFIX_SIZE,
        archive.len() - ZIP_WRAP_TRAILER_SIZE,
        "ZIP Error",
    )?;
    let central_offset = checked_add(
        zip_base_offset,
        dir.start - ZIP_WRAP_PREFIX_SIZE,
        "ZIP Error: Central directory offset overflow.",
    )?;
    if central_offset >= u32::MAX as usize {
        return Err("ZIP Error: Central directory offset exceeds ZIP32 limits.".into());
    }
    validate_zip_comment_length(dir.eocd_comment_length, "ZIP Error", "Comment length overflow.")?;

    binary_utils::write_le16(
        archive,
        dir.eocd_index + ZIP_EOCD_COMMENT_LENGTH_OFFSET,
        (usize::from(dir.eocd_comment_length) + ZIP_PNG_TRAILING_BYTES) as u16,
    )
    .map_err(zip_err)?;
    binary_utils::write_le32(
        archive,
        dir.eocd_index + ZIP_EOCD_CENTRAL_OFFSET,
        central_offset as u32,
    )
    .map_err(zip_err)?;

    let mut cursor = dir.start;
    for i in 0..usize::from(dir.total_records) {
        let header =
            read_zip_central_record_header(archive, cursor, dir.eocd_index, i + 1, "ZIP Error")?;
        let local_header = checked_add(
            ZIP_WRAP_PREFIX_SIZE,
            header.local_header_offset,
            "ZIP Error: Local file header offset overflow.",
        )?;
        if local_header >= dir.start || ZIP_LOCAL_SIG.len() > archive.len() - local_header {
            return Err("ZIP Error: Local file header offset is out of bounds.".into());
        }
        if archive[local_header..local_header + ZIP_LOCAL_SIG.len()] != ZIP_LOCAL_SIG {
            return Err(format!(
                "ZIP Error: Local file header signature mismatch for record {}.",
                i + 1
            ));
        }
        let local_offset = checked_add(
            zip_base_offset,
            header.local_header_offset,
            "ZIP Error: Local file header offset overflow.",
        )?;
        if local_offset >= u32::MAX as usize {
            return Err("ZIP Error: Local file header offset exceeds ZIP32 limits.".into());
        }
        binary_utils::write_le32(archive, cursor + ZIP_CENTRAL_LOCAL_OFFSET, local_offset as u32)
            .map_err(zip_err)?;
        keep_utf8_name_on_extraction(archive, cursor, header.name_length)?;
        cursor += header.record_size;
    }

    if cursor != dir.eocd_index {
        return Err("ZIP Error: Central directory size does not match parsed records.".into());
    }
    Ok((dir.start, dir.eocd_index))
}

fn write_archive_chunk_crc(
    archive: &mut [u8],
    central_start: usize,
    verified_stored: &[VerifiedStoredSpan],
) -> AssemblyResult<()> {
    let crc_index = archive.len() - ZIP_WRAP_TRAILER_SIZE;
    let hash_gap = |crc: u32, slice: &[u8]| {
        if slice.is_empty() {
            crc
        } else {
            crc32_combine(crc, crc32_parallel(slice), slice.len())
        }
    };

    let mut crc = 0u32;
    let mut cursor = ZIP_WRAP_PREFIX_SIZE - 4;
    for span in verified_stored {
        // fix_zip_offsets only mutates [central_start, crc_index).
        if span.length == 0
            || span.begin < cursor.max(ZIP_WRAP_PREFIX_SIZE)
            || span.begin > central_start
            || span.length > central_start - span.begin
        {
            continue;
        }
        crc = hash_gap(crc, &archive[cursor..span.begin]);
        crc = crc32_combine(crc, span.crc32, span.length);
        cursor = span.begin + span.length;
    }
    crc = hash_gap(crc, &archive[cursor..crc_index]);
    write_value_at(archive, crc_index, crc as usize, 4, ByteOrder::Big).map_err(zip_err)
}

pub fn embed_chunks_scatter(
    image_vec: Vec<u8>,
    script_vec: Vec<u8>,
    mut archive_vec: Vec<u8>,
    verified_stored: &[VerifiedStoredSpan],
) -> AssemblyResult<PolyglotImage> {
    if script_vec.len() < CHUNK_OVERHEAD {
        return Err("Script Error: iCCP chunk is truncated.".into());
    }
    if image_vec.len() < ICCP_CHUNK_INDEX {
        return Err("PNG Error: Cover image is too small for iCCP insertion.".into());
    }
    if archive_vec.len() < CHUNK_OVERHEAD {
        return Err("ZIP Error: Archive data is truncated.".into());
    }
    if !ends_with_canonical_iend(&image_vec) {
        return Err("PNG Error: Cover image does not end with a canonical IEND chunk.".into());
    }
    let archive_data_size = archive_vec.len() - CHUNK_OVERHEAD;
    if archive_data_size > i32::MAX as usize {
        return Err("ZIP Error: Archive chunk exceeds PNG 31-bit length limit.".into());
    }
    archive_vec[0..4].copy_from_slice(&(archive_data_size as u32).to_be_bytes());
    archive_vec[4..8].copy_from_slice(b"IDAT");

    let base_before_zip = checked_add(
        image_vec.len() - CANONICAL_IEND.len(),
        script_vec.len(),
        "ZIP Error: Base offset overflow.",
    )?;
    let zip_base_offset = checked_add(
        base_before_zip,
        ZIP_WRAP_PREFIX_SIZE,
        "ZIP Error: Base offset overflow.",
    )?;

    let (central_start, eocd_index) = fix_zip_offsets(&mut archive_vec, zip_base_offset)?;
    write_archive_chunk_crc(&mut archive_vec, central_start, verified_stored)?;
    ensure_eocd_is_still_selected(&archive_vec, eocd_index)?;

    Ok(PolyglotImage {
        image: image_vec,
        script_chunk: script_vec,
        archive_chunk: archive_vec,
    })
}

// Re-check after rebasing and CRC writing: no EOCD signature may follow the
// real record, and no ZIP64 locator signature may sit 20 bytes before it.
fn ensure_eocd_is_still_selected(archive: &[u8], eocd_index: usize) -> AssemblyResult<()> {
    const OVERLAP: usize = 3;
    let crc_index = archive.len() - ZIP_WRAP_TRAILER_SIZE;
    if archive[eocd_index + 1..crc_index].windows(4).any(|w| w == b"PK\x05\x06") {
        return Err(
            "Embed Error: Rebasing the archive's offsets for this cover image forms a second ZIP \
end-of-central-directory signature. Change the archive (or its comment) or the cover image and try again."
                .into(),
        );
    }
    let mut tail = [0u8; OVERLAP + ZIP_WRAP_TRAILER_SIZE + CANONICAL_IEND.len()];
    let src = &archive[crc_index - OVERLAP..];
    tail[..src.len()].copy_from_slice(src);
    tail[src.len()..].copy_from_slice(&CANONICAL_IEND);
    if tail.windows(4).any(|w| w == b"PK\x05\x06") {
        return Err(
            "Embed Error: The final IDAT CRC forms a ZIP end-of-central-directory signature. \
Change the archive or cover image slightly and try again."
                .into(),
        );
    }
    if eocd_index >= ZIP_WRAP_PREFIX_SIZE + ZIP64_LOCATOR_SIZE
        && &archive[eocd_index - ZIP64_LOCATOR_SIZE..eocd_index - ZIP64_LOCATOR_SIZE + 4]
            == b"PK\x06\x07"
    {
        return Err("Embed Error: Rebasing the archive's offsets for this cover image forms a ZIP64 \
locator signature before the end-of-central-directory record. Change the archive or the cover image \
and try again."
            .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
