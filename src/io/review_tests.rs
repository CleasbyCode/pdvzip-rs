use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};

#[test]
fn output_permissions_and_writes_stay_on_original_descriptor() {
    let root =
        std::env::temp_dir().join(format!("pdvzip-rust-descriptor-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let output = root.join("temporary.png");
    let peer = root.join("original");
    let target = root.join("unrelated");
    let file = open_new_output(&output).unwrap();
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    fs::hard_link(&output, &peer).unwrap();
    fs::write(&target, b"unchanged").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&output).unwrap();
    symlink(&target, &output).unwrap();
    write_file_contents(file, &output, b"polyglot").unwrap();
    assert_eq!(fs::read(&peer).unwrap(), b"polyglot");
    assert_eq!(
        fs::metadata(&peer).unwrap().permissions().mode() & 0o777,
        output_mode_for_umask(current_process_umask())
    );
    assert_eq!(fs::read(&target).unwrap(), b"unchanged");
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::remove_dir_all(root).unwrap();
}
fn staging_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("pdvzip-rust-publish-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    dir
}

fn has_staging_leftover(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".pdvzip-tmp-")
    })
}

fn assert_published(dir: &Path, path: &Path) {
    assert_eq!(fs::read(path).unwrap(), b"polyglot");
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        output_mode_for_umask(current_process_umask())
    );
    assert!(
        !has_staging_leftover(dir),
        "hidden staging file left behind"
    );
}

// A symlink to a private file already holds the name: it must be neither
// followed nor replaced, and nothing may be left behind.
fn assert_name_taken_is_respected(dir: &Path, create: fn(&Path, &[u8]) -> io::Result<()>) {
    let private = dir.join("private.txt");
    fs::write(&private, b"private").unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    let taken = dir.join("taken.png");
    symlink(&private, &taken).unwrap();
    let err = create(&taken, b"polyglot").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert!(
        fs::symlink_metadata(&taken)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&private).unwrap(), b"private");
    assert_eq!(
        fs::metadata(&private).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !has_staging_leftover(dir),
        "hidden staging file left behind"
    );
}

#[test]
fn anonymous_staging_publishes_without_a_temporary_name() {
    let dir = staging_dir("anon");
    assert!(
        open_anonymous_output(&dir.join("probe.png"))
            .unwrap()
            .is_some(),
        "temp dir should support O_TMPFILE"
    );
    let path = dir.join("out.png");
    atomic_create(&path, b"polyglot").unwrap();
    assert_published(&dir, &path);
    assert_name_taken_is_respected(&dir, atomic_create);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn named_staging_publishes_with_rename_noreplace() {
    let dir = staging_dir("named");
    let path = dir.join("out.png");
    atomic_create_named(&path, b"polyglot").unwrap();
    assert_published(&dir, &path);
    assert_name_taken_is_respected(&dir, atomic_create_named);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn named_staging_falls_back_to_link_without_rename_noreplace() {
    fn unsupported(_: &Path, _: &Path) -> rustix::io::Result<()> {
        Err(rustix::io::Errno::INVAL)
    }
    let dir = staging_dir("link");
    let temp = dir.join(".pdvzip-tmp-test");
    let expected_mode = output_mode_for_umask(current_process_umask());
    fs::write(&temp, b"polyglot").unwrap();
    fs::set_permissions(&temp, fs::Permissions::from_mode(expected_mode)).unwrap();
    let staged = StagedTempFile::from_file(temp.clone(), &File::open(&temp).unwrap()).unwrap();
    let path = dir.join("out.png");
    publish_named_no_replace_with(&staged, &path, unsupported).unwrap();
    assert_published(&dir, &path);

    fs::write(&temp, b"second").unwrap();
    let staged_second =
        StagedTempFile::from_file(temp.clone(), &File::open(&temp).unwrap()).unwrap();
    let err = publish_named_no_replace_with(&staged_second, &path, unsupported).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(&path).unwrap(),
        b"polyglot",
        "existing output replaced"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn umask_parsing_and_output_mode_masking() {
    assert_eq!(parse_proc_status_umask("Name:\tpdvzip\nUmask:\t0022\n"), Some(0o022));
    assert_eq!(parse_proc_status_umask("Umask:   0077\r\n"), Some(0o077));
    assert_eq!(parse_proc_status_umask("Umask:\tbad\n"), None);
    assert_eq!(parse_proc_status_umask("Name:\tpdvzip\n"), None);

    assert_eq!(output_mode_for_umask(0o002), 0o755);
    assert_eq!(output_mode_for_umask(0o022), 0o755);
    assert_eq!(output_mode_for_umask(0o027), 0o750);
    assert_eq!(output_mode_for_umask(0o077), 0o700);
}

#[test]
fn concurrent_input_growth_is_rejected() {
    let dir = staging_dir("growth");
    let path = dir.join("growing.zip");
    let mut raw = vec![0x42u8; 64];
    raw[0..4].copy_from_slice(b"PK\x03\x04");
    fs::write(&path, &raw).unwrap();

    let opened = open_archive_file(&path).expect("open archive");
    let mut append = OpenOptions::new().append(true).open(&path).unwrap();
    append.write_all(b"extra bytes").unwrap();
    drop(append);

    let err = opened
        .read_wrapped()
        .expect_err("concurrent growth must be rejected");
    assert!(err.contains("grew while being read"), "{err}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn large_parallel_archive_read_preserves_bytes_and_rejects_growth() {
    let dir = staging_dir("large_parallel");
    let path = dir.join("large_parallel.zip");
    let size = 17 * 1024 * 1024 + 37;
    let mut raw = vec![0u8; size];
    raw[0..4].copy_from_slice(b"PK\x03\x04");
    for (i, byte) in raw[4..].iter_mut().enumerate() {
        let pos = i + 4;
        *byte = ((pos.wrapping_mul(97)) ^ (pos >> 9)) as u8;
    }
    fs::write(&path, &raw).unwrap();

    let wrapped = open_archive_file(&path)
        .expect("open large archive")
        .read_wrapped()
        .expect("parallel read");
    assert_eq!(wrapped.len(), raw.len() + 12);
    assert_eq!(&wrapped[0..8], &[0, 0, 0, 0, b'I', b'D', b'A', b'T']);
    assert_eq!(&wrapped[8..8 + raw.len()], &raw[..]);
    assert_eq!(&wrapped[8 + raw.len()..], &[0, 0, 0, 0]);

    let opened = open_archive_file(&path).expect("reopen large archive");
    let mut append = OpenOptions::new().append(true).open(&path).unwrap();
    append.write_all(b"!").unwrap();
    drop(append);
    let err = opened
        .read_wrapped()
        .expect_err("large parallel read must reject concurrent growth");
    assert!(err.contains("grew while being read"), "{err}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn staged_temp_replacement_is_rejected_and_preserved_on_cleanup() {
    let dir = staging_dir("replace");
    let destination = dir.join("out.png");
    let staged = write_temporary_output(&destination, b"polyglot").unwrap();
    // Create the replacement before unlinking the staged path so the
    // filesystem cannot reuse the just-freed inode number.
    let attacker = dir.join("attacker");
    fs::write(&attacker, b"attacker").unwrap();
    fs::rename(&attacker, &staged.path).unwrap();

    let err = publish_named_no_replace(&staged, &destination).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(!destination.exists(), "replaced file must not be published");

    cleanup_staged_temp_file(&staged);
    assert_eq!(
        fs::read(&staged.path).unwrap(),
        b"attacker",
        "cleanup must not unlink an attacker-replaced path"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn parent_directory_sync_classification_and_post_publish_reporting() {
    for raw in [libc::EINVAL, libc::EROFS, libc::EOPNOTSUPP] {
        assert!(matches!(
            classify_dir_sync_error(io::Error::from_raw_os_error(raw)),
            DirSyncOutcome::Unsupported(_)
        ));
    }
    assert!(matches!(
        classify_dir_sync_error(io::Error::from_raw_os_error(libc::EIO)),
        DirSyncOutcome::Failed(_)
    ));
    for raw in [libc::EACCES, libc::EPERM] {
        assert!(matches!(
            classify_dir_open_error(io::Error::from_raw_os_error(raw)),
            DirSyncOutcome::Unsupported(_)
        ));
    }
    assert!(matches!(
        classify_dir_open_error(io::Error::from_raw_os_error(libc::EIO)),
        DirSyncOutcome::Failed(_)
    ));

    let ok = finalize_published_output(
        PathBuf::from("pzip_12345.png"),
        DirSyncOutcome::Unsupported(io::Error::from_raw_os_error(libc::EINVAL)),
    )
    .expect("unsupported dir fsync should succeed with warning");
    assert_eq!(ok, PathBuf::from("pzip_12345.png"));

    let err = finalize_published_output(
        PathBuf::from("pzip_54321.png"),
        DirSyncOutcome::Failed(io::Error::from_raw_os_error(libc::EIO)),
    )
    .expect_err("genuine dir fsync failure must return error");
    assert!(err.contains("pzip_54321.png"), "{err}");
    assert!(err.contains("failed to sync output directory"), "{err}");
}
