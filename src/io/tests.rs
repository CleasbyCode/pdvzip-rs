use super::{
    has_file_extension, has_valid_filename, open_archive_file, read_cover_image,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn unique_path(stem: &str, ext: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "pdvzip_rs_io_test_{stem}_{}_{}.{}",
        std::process::id(),
        id,
        ext
    ))
}

fn write_test_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(path, bytes).expect("write test file");
}

#[test]
fn filename_and_extension_checks() {
    assert!(has_valid_filename(std::ffi::OsStr::new("face_img.png")));
    assert!(has_valid_filename(std::ffi::OsStr::new("bad name.png")));
    assert!(!has_valid_filename(std::ffi::OsStr::new("bad\nname.png")));
    assert!(has_file_extension(Path::new("A/FILE.ZIP"), &[".zip"]));
    assert!(has_file_extension(Path::new("demo.JaR"), &["zip", "jar"]));
}

#[test]
fn archive_read_wraps_idat_chunk() {
    let path = unique_path("archive", "zip");
    let mut raw = vec![0u8; 30];
    raw[0..4].copy_from_slice(b"PK\x03\x04");
    write_test_file(&path, &raw);

    let wrapped = open_archive_file(&path)
        .expect("archive should open")
        .read_wrapped()
        .expect("archive should read");
    assert_eq!(&wrapped[0..8], &[0, 0, 0, 0, b'I', b'D', b'A', b'T']);
    assert_eq!(&wrapped[8..12], b"PK\x03\x04");
    assert_eq!(wrapped.len(), raw.len() + 12);

    let _ = std::fs::remove_file(path);
}

#[test]
fn cover_image_checks_enforced() {
    let path = unique_path("cover", "png");
    write_test_file(&path, &[0u8; 66]);
    let err = read_cover_image(&path).expect_err("66-byte cover must be rejected");
    assert!(err.contains("Cover image too small"), "{err}");
    write_test_file(&path, &[0u8; 67]);
    let image = read_cover_image(&path).expect("67-byte floor should read");
    assert_eq!(image.len(), 67);
    write_test_file(&path, &[0u8; 86]);
    let image = read_cover_image(&path).expect("86-byte valid 68x68 PNG size should read");
    assert_eq!(image.len(), 86);
    let _ = std::fs::remove_file(path);
}

#[test]
fn path_without_a_filename_is_reported_as_such() {
    for path in ["", "/", ".."] {
        let error = read_cover_image(Path::new(path)).expect_err("no filename");
        assert!(error.contains("does not name a file"), "{path:?}: {error}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn input_symlinks_are_rejected() {
    use std::os::unix::fs::symlink;

    let target = unique_path("cover_target", "png");
    let link = unique_path("cover_link", "png");
    write_test_file(&target, &[0u8; 87]);
    symlink(&target, &link).expect("create symlink");

    let err = read_cover_image(&link).expect_err("symlink must fail");
    assert!(err.contains("Failed to open file"));

    let _ = std::fs::remove_file(link);
    let _ = std::fs::remove_file(target);
}

#[test]
fn opened_archive_file_defers_read_and_matches_read_file() {
    let tiny_path = unique_path("tiny_opened", "zip");
    write_test_file(&tiny_path, &[0u8; 10]);
    let err = open_archive_file(&tiny_path)
        .err()
        .expect("too-small archive must fail on open");
    assert!(err.contains("Invalid file size"));
    let _ = std::fs::remove_file(&tiny_path);

    let bad_sig_path = unique_path("bad_sig_opened", "zip");
    write_test_file(&bad_sig_path, &[0u8; 40]);
    let bad_sig = open_archive_file(&bad_sig_path).expect("open defers signature check");
    assert_eq!(bad_sig.file_size(), 40);
    let err = bad_sig.read_wrapped().expect_err("bad signature must fail on read");
    assert!(err.contains("Signature check failure"));
    let _ = std::fs::remove_file(&bad_sig_path);

    let valid_path = unique_path("valid_opened", "zip");
    let mut raw = vec![0xABu8; 64];
    raw[0..4].copy_from_slice(b"PK\x03\x04");
    write_test_file(&valid_path, &raw);

    let mut expected = vec![0, 0, 0, 0, b'I', b'D', b'A', b'T'];
    expected.extend_from_slice(&raw);
    expected.extend_from_slice(&[0; 4]);
    let opened = open_archive_file(&valid_path).expect("open valid archive");
    assert_eq!(opened.file_size(), raw.len());
    #[cfg(unix)]
    std::fs::remove_file(&valid_path).expect("unlink opened archive");
    let wrapped = opened.read_wrapped().expect("read_wrapped");
    assert_eq!(wrapped, expected);
    let _ = std::fs::remove_file(&valid_path);
}

#[test]
fn archive_limit_matches_png_chunk_limit() {
    let path = unique_path("oversized_sparse", "zip");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .expect("create sparse archive");
    file.set_len(i32::MAX as u64 + 1)
        .expect("size sparse archive");
    drop(file);

    let err = open_archive_file(&path)
        .err()
        .expect("oversized archive");
    assert!(err.contains("exceeds maximum size limit"));
    let _ = std::fs::remove_file(path);
}
