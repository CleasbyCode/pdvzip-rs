use super::*;

#[test]
fn path_text_budget_is_exact() {
    let names: Vec<String> = (0..16)
        .map(|i| format!("{i:02}{}", "a".repeat(65533)))
        .chain(["z".repeat(16)])
        .collect();
    let mut paths = PathCollisionCheck::with_entry_capacity(names.len()).unwrap();
    for (i, name) in names.iter().enumerate() {
        paths.insert(name.as_bytes(), i + 1, name.as_bytes()).unwrap();
    }
    assert_eq!(paths.total_path_bytes, MAX_TOTAL_NORMALIZED_PATH_BYTES);
    assert!(paths.insert(b"n", 18, b"n").unwrap_err().contains("1 MiB"));
    paths.check().unwrap();
}

#[test]
fn file_and_directory_conflicts_are_found_in_any_order() {
    let check = |names: &[&'static str]| {
        let mut paths = PathCollisionCheck::with_entry_capacity(names.len()).unwrap();
        for (i, name) in names.iter().enumerate() {
            let folded = name.trim_end_matches('/').to_ascii_uppercase();
            paths.insert(name.as_bytes(), i + 1, folded.as_bytes()).unwrap();
        }
        paths.check()
    };
    // "a-b" and "a.txt" sort between "a" and "a/b" unless '/' sorts first.
    for names in [["a", "a-b", "a.txt", "A/b"], ["a/B", "a.txt", "a-b", "A"]] {
        assert!(check(&names).unwrap_err().contains("conflicts with an existing file path"));
    }
    for names in [["dir/f", "DIR/F"], ["dir", "dir/"], ["dir/", "Dir/"]] {
        assert!(check(&names).unwrap_err().contains("case-conflicting"));
    }
    check(&["dir/", "dir/f", "dir/g/h", "dir.txt"]).unwrap();
    check(&["dir/f", "dir/"]).unwrap();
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

#[test]
fn dotfile_leading_dot_is_part_of_stem() {
    for (name, expected) in [
        (".bashrc", FileType::LinuxExecutable),
        ("pkg.v1/.profile", FileType::LinuxExecutable),
        ("pkg.v1/.py", FileType::LinuxExecutable),
        (".hidden.py", FileType::Python),
        (".hidden.xyz", FileType::UnknownFileType),
    ] {
        let (local, crc) = make_local_record(name.as_bytes(), b"x");
        let central = make_central_record(name.as_bytes(), 1, crc, 0);
        let eocd = make_eocd(1, central.len() as u32, local.len() as u32);
        let mut zip = Vec::new();
        zip.extend_from_slice(&local);
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&eocd);
        let metadata = analyze_archive(&wrap_raw_zip(&zip), true).expect("valid zip");
        assert_eq!(metadata.file_type, expected, "{name}");
    }
}

#[test]
fn known_extensions_are_case_insensitive() {
    for ext in EXTENSION_LIST {
        let filename = format!("sample.{}", ext.to_ascii_uppercase());
        let expected = match *ext {
            "pdf" => FileType::Pdf,
            "py" => FileType::Python,
            "js" => FileType::Javascript,
            "ps1" => FileType::Powershell,
            "sh" => FileType::BashShell,
            "exe" => FileType::WindowsExecutable,
            _ => FileType::VideoAudio,
        };
        assert_eq!(classify_zip_filename(filename.as_bytes()).unwrap(), expected);
    }
}
