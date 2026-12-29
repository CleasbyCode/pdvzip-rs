use super::{AssemblyResult, embed_chunks_scatter};
use crate::binary_utils::{ByteOrder, read_value_at, write_value_at};

fn embed_chunks(image: &mut Vec<u8>, script: Vec<u8>, archive: Vec<u8>) -> AssemblyResult<()> {
    let polyglot = embed_chunks_scatter(std::mem::take(image), script, archive, &[])?;
    *image = polyglot.parts()?.concat();
    Ok(())
}

fn base_image() -> Vec<u8> {
    include_bytes!("../../tests/fixtures/assembly_base_image.bin").to_vec()
}

#[test]
fn parity_zip_video_fixture() {
    let mut image = base_image();
    let script = include_bytes!("../../tests/fixtures/assembly_zip_video.script.bin").to_vec();
    let archive = include_bytes!("../../tests/fixtures/assembly_zip_video.archive.bin").to_vec();
    let expected = include_bytes!("../../tests/fixtures/assembly_zip_video.out.bin").to_vec();

    embed_chunks(&mut image, script, archive).expect("embed zip fixture");
    assert_eq!(image, expected);
}

#[test]
fn parity_jar_fixture() {
    let mut image = base_image();
    let script = include_bytes!("../../tests/fixtures/assembly_jar_manifest.script.bin").to_vec();
    let archive =
        include_bytes!("../../tests/fixtures/assembly_jar_manifest.archive.bin").to_vec();
    let expected = include_bytes!("../../tests/fixtures/assembly_jar_manifest.out.bin").to_vec();

    embed_chunks(&mut image, script, archive).expect("embed jar fixture");
    assert_eq!(image, expected);
}

#[test]
fn oem_creators_are_rewritten_for_non_ascii_names() {
    let name = "\u{fb}.py";
    for (name, made_by, expected) in [
        // UnZip translates these names from an OEM code page despite the UTF-8 flag.
        (name, 0x0000u16, 0x0B14u16),
        (name, 0x0014, 0x0B14),
        (name, 0x003F, 0x0B14),
        (name, 0x0614, 0x0B14),
        (name, 0x0B32, 0x0B14),
        // These are read as UTF-8, and Unix entries need their host for permissions.
        (name, 0x0314, 0x0314),
        (name, 0x033F, 0x033F),
        (name, 0x0B3F, 0x0B3F),
        (name, 0x1314, 0x1314),
        // ASCII names are the same in every code page.
        ("main.py", 0x0014, 0x0014),
        ("main.py", 0x0B32, 0x0B32),
    ] {
        let name_length = name.len() as u16;
        let mut archive = vec![0u8; 8];
        archive.extend_from_slice(b"PK\x03\x04");
        archive.extend_from_slice(&[0; 22]);
        archive.extend_from_slice(&name_length.to_le_bytes());
        archive.extend_from_slice(&[0; 2]);
        archive.extend_from_slice(name.as_bytes());
        let central = archive.len();
        archive.extend_from_slice(b"PK\x01\x02");
        archive.extend_from_slice(&made_by.to_le_bytes());
        archive.extend_from_slice(&[0; 22]);
        archive.extend_from_slice(&name_length.to_le_bytes());
        archive.extend_from_slice(&[0; 16]);
        archive.extend_from_slice(name.as_bytes());
        let central_size = (archive.len() - central) as u32;
        archive.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        archive.extend_from_slice(&central_size.to_le_bytes());
        archive.extend_from_slice(&((central - 8) as u32).to_le_bytes());
        archive.extend_from_slice(&[0; 2 + 4]);

        let polyglot = embed_chunks_scatter(base_image(), vec![0; 20], archive, &[])
            .expect("embed archive");
        let field = &polyglot.archive_chunk[central + 4..central + 6];
        assert_eq!(field, expected.to_le_bytes(), "{name} from creator {made_by:#06x}");
    }
}

#[test]
fn rejects_truncated_script_chunk() {
    let mut image = vec![0u8; 64];
    let script = vec![0u8; 11];
    let archive = vec![0u8; 12];
    let err =
        embed_chunks(&mut image, script, archive).expect_err("expected truncation error");
    assert!(err.contains("iCCP chunk is truncated"));
}

#[test]
fn rejects_archive_without_eocd() {
    let mut image = base_image();
    let script = include_bytes!("../../tests/fixtures/assembly_zip_video.script.bin").to_vec();
    // The archive buffer includes the 12-byte PNG chunk wrapper. Keep the
    // payload large enough for a minimum ZIP EOCD so this specifically
    // exercises the missing-signature path instead of wrapper truncation.
    let archive = vec![0u8; 34];
    let err = embed_chunks(&mut image, script, archive)
        .expect_err("expected EOCD lookup failure");
    assert!(err.contains("ZIP Error: End of central directory record not found"), "{err}");
}

#[test]
fn rejects_incomplete_archive_chunk_wrapper() {
    let mut image = base_image();
    let script = include_bytes!("../../tests/fixtures/assembly_zip_video.script.bin").to_vec();
    let archive = vec![0u8; 11];
    let err = embed_chunks(&mut image, script, archive)
        .expect_err("expected wrapper truncation");
    assert!(err.contains("Archive data is truncated"));
}

#[test]
fn rejects_eocd_gap_before_png_trailer() {
    let mut image = base_image();
    let script = include_bytes!("../../tests/fixtures/assembly_zip_video.script.bin").to_vec();
    let mut archive =
        include_bytes!("../../tests/fixtures/assembly_zip_video.archive.bin").to_vec();
    archive.insert(archive.len() - 4, 0x41);

    let err = embed_chunks(&mut image, script, archive)
        .expect_err("EOCD comment must end exactly at archive boundary");
    assert!(err.contains("ZIP Error: End of central directory record not found"), "{err}");
}

#[test]
fn rejects_multidisk_metadata_during_rebase() {
    let mut image = base_image();
    let script = include_bytes!("../../tests/fixtures/assembly_zip_video.script.bin").to_vec();
    let mut archive =
        include_bytes!("../../tests/fixtures/assembly_zip_video.archive.bin").to_vec();
    let eocd = archive
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .expect("EOCD");
    archive[eocd + 4..eocd + 6].copy_from_slice(&1u16.to_le_bytes());

    let err = embed_chunks(&mut image, script, archive)
        .expect_err("multi-disk archive must fail");
    assert!(err.contains("ZIP Error: Multi-disk ZIP archives are not supported"), "{err}");
}

#[test]
fn rejects_central_entry_disk_start_during_rebase() {
    let mut image = base_image();
    let script = include_bytes!("../../tests/fixtures/assembly_zip_video.script.bin").to_vec();
    let mut archive =
        include_bytes!("../../tests/fixtures/assembly_zip_video.archive.bin").to_vec();
    let central = archive
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .expect("central record");
    archive[central + 34..central + 36].copy_from_slice(&1u16.to_le_bytes());

    let err = embed_chunks(&mut image, script, archive)
        .expect_err("entry disk start must fail");
    assert!(err.contains("Multi-disk local header reference"));
}

/// A one-entry stored ZIP in its 12-byte IDAT chunk wrapper.
fn wrapped_zip(name: &str, comment: &[u8]) -> Vec<u8> {
    let payload = b"x";
    let crc = crc32fast::hash(payload);
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04");
    for value in [20u16, 0, 0, 0, 0] {
        zip.extend_from_slice(&value.to_le_bytes());
    }
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name.as_bytes());
    zip.extend_from_slice(payload);
    let central_offset = zip.len() as u32;
    zip.extend_from_slice(b"PK\x01\x02");
    for value in [0x0314u16, 20, 0, 0, 0, 0] {
        zip.extend_from_slice(&value.to_le_bytes());
    }
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    for value in [name.len() as u16, 0, 0, 0, 0] {
        zip.extend_from_slice(&value.to_le_bytes());
    }
    zip.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(name.as_bytes());
    let central_size = zip.len() as u32 - central_offset;
    zip.extend_from_slice(b"PK\x05\x06");
    for value in [0u16, 0, 1, 1] {
        zip.extend_from_slice(&value.to_le_bytes());
    }
    zip.extend_from_slice(&central_size.to_le_bytes());
    zip.extend_from_slice(&central_offset.to_le_bytes());
    zip.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    zip.extend_from_slice(comment);

    let mut wrapped = Vec::with_capacity(zip.len() + 12);
    wrapped.extend_from_slice(&(zip.len() as u32).to_be_bytes());
    wrapped.extend_from_slice(b"IDAT");
    wrapped.extend_from_slice(&zip);
    wrapped.extend_from_slice(&[0; 4]);
    wrapped
}

/// Rebasing rewrites bytes inside and just before the EOCD record after the
/// archive was validated; none of them may spell a signature that an
/// extractor would act on instead of the real record.
#[test]
fn rebased_offsets_cannot_form_signatures() {
    const IEND: [u8; 12] = [0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82];
    let script = vec![0x55u8; 20];
    let cover = |size: usize| {
        let mut image = vec![0xAAu8; size];
        image[size - 12..].copy_from_slice(&IEND);
        image
    };
    // The ZIP data starts here once the archive chunk is inserted.
    let cover_size_for_base = |zip_base: usize| zip_base - (script.len() - 12) - 8;
    let embed = |image_size: usize, archive: Vec<u8>| {
        let mut image = cover(image_size);
        embed_chunks(&mut image, script.clone(), archive)
    };
    let small = 0x21 + 12;

    // A central directory rebased to 0x054B5000 writes 00 50 4B 05 into
    // EOCD + 16..19; a 246-byte comment grows by 16 to 0x0106, writing 06
    // at EOCD + 20 and completing an EOCD signature across EOCD + 17..20.
    const CENTRAL_RELATIVE_OFFSET: usize = 30 + 7 + 1;
    let err = embed(
        cover_size_for_base(0x054B_5000 - CENTRAL_RELATIVE_OFFSET),
        wrapped_zip("main.py", &[0u8; 246]),
    )
    .expect_err("EOCD + 17");
    assert!(err.contains("end-of-central-directory signature"), "{err}");
    // The same 246-byte comment with an ordinary base offset is fine.
    embed(small, wrapped_zip("main.py", &[0u8; 246])).expect("plain 246-byte comment");

    // A central directory rebased to 0x06054B50 writes the signature itself
    // into the EOCD's offset field (EOCD + 16). The local header, the name
    // and the one-byte payload come first.
    let err = embed(
        cover_size_for_base(0x0605_4B50 - CENTRAL_RELATIVE_OFFSET),
        wrapped_zip("main.py", &[]),
    )
    .expect_err("central offset");
    assert!(err.contains("end-of-central-directory signature"), "{err}");

    // The last record's local header offset sits 20 bytes before the EOCD
    // when its name, extra field and comment total 16 bytes: rebased to
    // 0x07064B50 it reads as a ZIP64 locator.
    let err = embed(
        cover_size_for_base(0x0706_4B50),
        wrapped_zip("sixteen_name.txt", &[]),
    )
    .expect_err("ZIP64 locator");
    assert!(err.contains("ZIP64 locator"), "{err}");
}

#[test]
fn rewrites_zip_offsets_to_rebased_locations() {
    const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
    const CENTRAL_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
    const LOCAL_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];

    let mut image = base_image();
    let original_image_size = image.len();

    let script = include_bytes!("../../tests/fixtures/assembly_zip_video.script.bin").to_vec();
    let mut archive =
        include_bytes!("../../tests/fixtures/assembly_zip_video.archive.bin").to_vec();
    let archive_data_len = archive.len() - 12;
    write_value_at(&mut archive, 0, archive_data_len, 4, ByteOrder::Big)
        .expect("archive length update");

    embed_chunks(&mut image, script, archive).expect("embed");

    let eocd_index = image
        .windows(EOCD_SIG.len())
        .rposition(|window| window == EOCD_SIG)
        .expect("EOCD");

    assert_eq!(
        read_value_at(&image, eocd_index + 20, 2, ByteOrder::Little).expect("comment"),
        16
    );
    let total_records =
        read_value_at(&image, eocd_index + 10, 2, ByteOrder::Little).expect("records");
    assert!(total_records >= 1);

    let central_start =
        read_value_at(&image, eocd_index + 16, 4, ByteOrder::Little).expect("central start");
    assert!(central_start > original_image_size);

    let mut cursor = central_start;
    for _ in 0..total_records {
        assert!(cursor + 46 <= image.len());
        assert_eq!(&image[cursor..cursor + 4], &CENTRAL_SIG);

        let local_offset =
            read_value_at(&image, cursor + 42, 4, ByteOrder::Little).expect("local offset");
        assert!(local_offset + 30 <= image.len());
        assert_eq!(&image[local_offset..local_offset + 4], &LOCAL_SIG);

        let name_length =
            read_value_at(&image, cursor + 28, 2, ByteOrder::Little).expect("name length");
        let extra_length =
            read_value_at(&image, cursor + 30, 2, ByteOrder::Little).expect("extra length");
        let comment_length =
            read_value_at(&image, cursor + 32, 2, ByteOrder::Little).expect("comment len");
        cursor += 46 + name_length + extra_length + comment_length;
    }

    assert_eq!(cursor, eocd_index);
}

#[test]
fn rejects_non_canonical_iend_and_frames_zeroed_idat_header() {
    let mut bad_image = vec![0xAAu8; 0x21 + 12];
    let script = vec![0x55u8; 20];
    let archive = wrapped_zip("main.py", &[]);
    let err = embed_chunks(&mut bad_image, script.clone(), archive.clone())
        .expect_err("non-canonical IEND must be rejected");
    assert!(err.contains("canonical IEND"), "{err}");

    let mut image = base_image();
    let original_size = image.len();
    let mut unframed = archive;
    unframed[0..8].fill(0);
    let expected_data_len = (unframed.len() - 12) as u32;
    embed_chunks(&mut image, script, unframed).expect("embed unframed archive");
    let idat_offset = original_size + 20 - 12;
    assert_eq!(&image[idat_offset..idat_offset + 4], &expected_data_len.to_be_bytes());
    assert_eq!(&image[idat_offset + 4..idat_offset + 8], b"IDAT");
}

#[test]
fn enforces_zip_comment_compatibility_and_overflow_limits() {
    let script = vec![0x55u8; 20];
    let mut image = base_image();
    embed_chunks(
        &mut image,
        script.clone(),
        wrapped_zip("main.py", &vec![b'c'; 16345]),
    )
    .expect("16,345-byte ZIP comment should embed");

    let mut image = base_image();
    let err = embed_chunks(
        &mut image,
        script.clone(),
        wrapped_zip("main.py", &vec![b'c'; 16346]),
    )
    .expect_err("16,346-byte ZIP comment must be rejected");
    assert!(err.contains("16345-byte limit"), "{err}");

    let mut image = base_image();
    let err = embed_chunks(
        &mut image,
        script,
        wrapped_zip("main.py", &vec![b'c'; u16::MAX as usize - 15]),
    )
    .expect_err("overflowing ZIP comment must be rejected");
    assert!(err.contains("Comment length overflow"), "{err}");
}

#[test]
fn scatter_embed_with_verified_stored_spans_matches_unspliced() {
    let mut payload = vec![0u8; 1024 * 1024 + 73];
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte = ((i.wrapping_mul(173)) ^ (i >> 5)) as u8;
    }
    let payload_crc = crc32fast::hash(&payload);
    let name = "blob.bin";

    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04");
    for value in [20u16, 0, 0, 0, 0] {
        zip.extend_from_slice(&value.to_le_bytes());
    }
    zip.extend_from_slice(&payload_crc.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name.as_bytes());
    let payload_offset_in_zip = zip.len();
    zip.extend_from_slice(&payload);

    let central_offset = zip.len() as u32;
    zip.extend_from_slice(b"PK\x01\x02");
    for value in [0x0314u16, 20, 0, 0, 0, 0] {
        zip.extend_from_slice(&value.to_le_bytes());
    }
    zip.extend_from_slice(&payload_crc.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    for value in [name.len() as u16, 0, 0, 0, 0] {
        zip.extend_from_slice(&value.to_le_bytes());
    }
    zip.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(name.as_bytes());
    let central_size = zip.len() as u32 - central_offset;

    zip.extend_from_slice(b"PK\x05\x06");
    for value in [0u16, 0, 1, 1] {
        zip.extend_from_slice(&value.to_le_bytes());
    }
    zip.extend_from_slice(&central_size.to_le_bytes());
    zip.extend_from_slice(&central_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());

    let mut wrapped = Vec::with_capacity(zip.len() + 12);
    wrapped.extend_from_slice(&(zip.len() as u32).to_be_bytes());
    wrapped.extend_from_slice(b"IDAT");
    wrapped.extend_from_slice(&zip);
    wrapped.extend_from_slice(&[0; 4]);

    let script = include_bytes!("../../tests/fixtures/assembly_zip_video.script.bin").to_vec();
    let span = crate::types::VerifiedStoredSpan {
        begin: 8 + payload_offset_in_zip,
        length: payload.len(),
        crc32: payload_crc,
    };

    let spliced = embed_chunks_scatter(base_image(), script.clone(), wrapped.clone(), &[span])
        .expect("spliced embed");
    let unspliced = embed_chunks_scatter(base_image(), script, wrapped, &[])
        .expect("unspliced embed");

    let spliced_parts = spliced.parts().expect("spliced parts");
    assert_eq!(spliced_parts.len(), 5);
    let spliced_bytes: Vec<u8> = spliced_parts.iter().flat_map(|p| p.iter().copied()).collect();
    let unspliced_bytes: Vec<u8> = unspliced
        .parts()
        .expect("unspliced parts")
        .iter()
        .flat_map(|p| p.iter().copied())
        .collect();
    assert_eq!(spliced_bytes.len(), spliced.total_len());
    assert_eq!(spliced_bytes, unspliced_bytes);
}
