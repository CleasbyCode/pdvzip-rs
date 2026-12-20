use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::binary_utils::sanitize_for_display;

pub type IoResult<T> = Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    CoverImage,
    ArchiveFile,
}

const CHUNK_FIELDS_COMBINED_LENGTH: usize = 12;
const IDAT_MARKER_BYTES: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0x49, 0x44, 0x41, 0x54];
const ARCHIVE_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];

fn has_valid_filename(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }

    let Some(filename) = path.file_name() else {
        return false;
    };

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = filename.as_bytes();
        !bytes.is_empty() && !bytes.iter().any(|byte| *byte < 0x20 || *byte == 0x7f)
    }

    #[cfg(not(unix))]
    {
        let Some(filename) = filename.to_str() else {
            return false;
        };
        !filename.is_empty() && !filename.chars().any(char::is_control)
    }
}

pub fn has_file_extension(path: &Path, exts: &[&str]) -> bool {
    let ext = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    exts.iter().any(|candidate| {
        let candidate = candidate.trim_start_matches('.');
        ext.eq_ignore_ascii_case(candidate)
    })
}

fn open_and_validate_file(path: &Path, input_kind: InputKind) -> IoResult<(File, usize)> {
    if !has_valid_filename(path) {
        return Err(
            "Invalid Input Error: Filename contains unsupported control characters.".to_string(),
        );
    }

    let mut open_options = OpenOptions::new();
    open_options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Open FIFOs without waiting for a writer so descriptor validation can reject them.
        open_options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_options
        .open(path)
        .map_err(|err| {
            format!(
                "Failed to open file: {} ({err})",
                sanitize_for_display(&path.display().to_string())
            )
        })?;

    // Validate metadata from the descriptor we actually read. This avoids the
    // path-based stat/open race and, on Linux, O_NOFOLLOW rejects symlink inputs.
    let metadata = file
        .metadata()
        .map_err(|err| {
            format!(
                "Error: Failed to stat \"{}\": {err}",
                sanitize_for_display(&path.display().to_string())
            )
        })?;
    if !metadata.is_file() {
        return Err(format!(
            "Error: File \"{}\" not found or not a regular file.",
            sanitize_for_display(&path.display().to_string())
        ));
    }

    let file_size = metadata.len();
    if file_size == 0 {
        return Err("Error: File is empty.".to_string());
    }
    let file_size = usize::try_from(file_size)
        .map_err(|_| "Error: File is too large to process on this platform.".to_string())?;

    match input_kind {
        InputKind::CoverImage => {
            // Application-enforced input floor for accepted cover images (above the
            // theoretical 67-byte 1x1 PNG minimum; accepted covers are at least 68x68).
            const MINIMUM_IMAGE_SIZE: usize = 87;
            const MAX_IMAGE_SIZE: usize = 4 * 1024 * 1024;

            if !has_file_extension(path, &[".png"]) {
                return Err(
                    "Image File Error: Invalid image extension. Only expecting \".png\"."
                        .to_string(),
                );
            }
            if file_size < MINIMUM_IMAGE_SIZE {
                return Err("Image File Error: Cover image too small. Not a valid PNG.".to_string());
            }
            if file_size > MAX_IMAGE_SIZE {
                return Err("Image File Error: Cover image exceeds the 4MB size limit.".to_string());
            }
        }
        InputKind::ArchiveFile => {
            const MAX_ARCHIVE_SIZE: usize = i32::MAX as usize;
            const MINIMUM_ARCHIVE_SIZE: usize = 30;

            if !has_file_extension(path, &[".zip", ".jar"]) {
                return Err("Archive File Error: Invalid file extension. Only expecting \".zip\" or \".jar\".".to_string());
            }
            if file_size < MINIMUM_ARCHIVE_SIZE {
                return Err("Archive File Error: Invalid file size.".to_string());
            }
            if file_size > MAX_ARCHIVE_SIZE {
                return Err("Archive File Error: File exceeds maximum size limit.".to_string());
            }
        }
    }

    Ok((file, file_size))
}

fn read_exact_uninit_into(file: &mut File, data: &mut Vec<u8>, file_size: usize) -> IoResult<()> {
    // Use Take::read_to_end so std reads directly into Vec's uninitialized
    // spare capacity (BorrowedBuf) without an upfront zero-fill pass.
    let read_bytes = file
        .take(file_size as u64)
        .read_to_end(data)
        .map_err(|_| "Failed to read full file: partial read".to_string())?;
    if read_bytes != file_size {
        return Err("Failed to read full file: partial read".to_string());
    }
    let mut extra = [0u8; 1];
    loop {
        match file.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => {
                return Err(
                    "Failed to read full file: input file grew while being read".to_string(),
                );
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("Failed to read full file: partial read".to_string()),
        }
    }
    Ok(())
}

fn validate_wrapped_archive_signature(data: &[u8]) -> IoResult<()> {
    let prefix_size = IDAT_MARKER_BYTES.len();
    if data.len() < prefix_size + ARCHIVE_SIG.len()
        || data[prefix_size..prefix_size + ARCHIVE_SIG.len()] != ARCHIVE_SIG
    {
        return Err(
            "Archive File Error: Signature check failure. Not a valid archive file.".to_string(),
        );
    }
    Ok(())
}

/// An archive file already opened and validated via its descriptor, deferring
/// allocation and reading until the cover image has been optimized.
pub struct OpenedArchiveFile {
    file: File,
    file_size: usize,
}

impl OpenedArchiveFile {
    pub fn file_size(&self) -> usize {
        self.file_size
    }

    pub fn read_wrapped(mut self) -> IoResult<Vec<u8>> {
        let buffer_size = self
            .file_size
            .checked_add(CHUNK_FIELDS_COMBINED_LENGTH)
            .ok_or_else(|| "Archive File Error: Wrapped archive size overflow.".to_string())?;

        let mut data = Vec::<u8>::new();
        data.try_reserve_exact(buffer_size)
            .map_err(|_| "Error: Unable to allocate file input buffer.".to_string())?;
        data.extend_from_slice(&IDAT_MARKER_BYTES);
        read_exact_uninit_into(&mut self.file, &mut data, self.file_size)?;
        data.extend_from_slice(&[0u8; 4]);
        validate_wrapped_archive_signature(&data)?;
        Ok(data)
    }
}

pub fn open_archive_file(path: &Path) -> IoResult<OpenedArchiveFile> {
    let (file, file_size) = open_and_validate_file(path, InputKind::ArchiveFile)?;
    Ok(OpenedArchiveFile { file, file_size })
}

pub fn read_cover_image(path: &Path) -> IoResult<Vec<u8>> {
    let (mut file, file_size) = open_and_validate_file(path, InputKind::CoverImage)?;
    let mut data = Vec::<u8>::new();
    data.try_reserve_exact(file_size)
        .map_err(|_| "Error: Unable to allocate file input buffer.".to_string())?;
    read_exact_uninit_into(&mut file, &mut data, file_size)?;
    Ok(data)
}

fn open_new_output(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Keep incomplete output private until descriptor-based chmod after writing.
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    options.open(path)
}

fn write_file_contents(mut file: File, path: &Path, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.flush()?;
    set_output_permissions(&file, path)?;
    file.sync_all()
}

/// `write_file_contents` for a file that has no path yet (O_TMPFILE).
#[cfg(target_os = "linux")]
fn write_staged_contents(mut file: &File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.flush()?;
    set_output_permissions(file, Path::new(""))?;
    file.sync_all()
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
fn sync_parent_directory(path: &Path) -> io::Result<()> {
    File::open(output_parent(path))?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

fn random_u64() -> u64 {
    let mut random_bytes = [0u8; 8];
    if File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut random_bytes))
        .is_ok()
    {
        return u64::from_le_bytes(random_bytes);
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_le_bytes();
    let mut fallback = u64::from(std::process::id());
    for (index, byte) in nanos.iter().enumerate() {
        fallback ^= u64::from(*byte) << ((index % 8) * 8);
    }
    fallback
}

struct StagedTempFile {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl StagedTempFile {
    fn from_file(path: PathBuf, file: &File) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.metadata()?;
            Ok(Self {
                path,
                dev: metadata.dev(),
                ino: metadata.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(Self { path })
        }
    }
}

fn verify_staged_temp_file(staged: &StagedTempFile) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(&staged.path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.dev() != staged.dev
            || metadata.ino() != staged.ino
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged temporary output file was replaced before publication",
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = staged;
    }
    Ok(())
}

fn cleanup_staged_temp_file(staged: &StagedTempFile) {
    if verify_staged_temp_file(staged).is_ok() {
        let _ = fs::remove_file(&staged.path);
    }
}

fn write_temporary_output(path: &Path, bytes: &[u8]) -> io::Result<StagedTempFile> {
    let parent = output_parent(path);

    const MAX_TEMP_ATTEMPTS: usize = 256;
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let seed = random_u64();
        // Keep temporary names independent of the destination basename so
        // valid names close to NAME_MAX remain replaceable.
        let temp_path = parent.join(format!(
            ".pdvzip-tmp-{}-{seed:016x}-{attempt:02x}",
            std::process::id(),
        ));
        let file = match open_new_output(&temp_path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        };
        let staged = match StagedTempFile::from_file(temp_path.clone(), &file) {
            Ok(staged) => staged,
            Err(err) => {
                drop(file);
                let _ = fs::remove_file(&temp_path);
                return Err(err);
            }
        };

        if let Err(err) = write_file_contents(file, &staged.path, bytes) {
            cleanup_staged_temp_file(&staged);
            return Err(err);
        }
        return Ok(staged);
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "unable to create a unique temporary output file",
    ))
}

fn atomic_replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to replace a symlink or non-regular output path",
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let staged = write_temporary_output(path, bytes)?;
    if let Err(err) = verify_staged_temp_file(&staged) {
        return Err(err);
    }
    if let Err(err) = fs::rename(&staged.path, path) {
        cleanup_staged_temp_file(&staged);
        return Err(err);
    }
    sync_parent_directory(path)
}

/// Publish `staged` as `path` without ever replacing an existing entry:
/// renameat2(RENAME_NOREPLACE) where the filesystem supports it, otherwise
/// link(2) + unlink(2). An existing destination reports `AlreadyExists`.
fn publish_named_no_replace(staged: &StagedTempFile, path: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return publish_named_no_replace_with(staged, path, rename_no_replace);
    #[cfg(not(target_os = "linux"))]
    link_then_unlink(staged, path)
}

#[cfg(target_os = "linux")]
fn rename_no_replace(from: &Path, to: &Path) -> rustix::io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)
}

#[cfg(target_os = "linux")]
fn publish_named_no_replace_with(
    staged: &StagedTempFile,
    path: &Path,
    rename: fn(&Path, &Path) -> rustix::io::Result<()>,
) -> io::Result<()> {
    verify_staged_temp_file(staged)?;
    {
        use rustix::io::Errno;
        match rename(&staged.path, path) {
            Ok(()) => return Ok(()),
            // No RENAME_NOREPLACE here: link() is the other no-replace primitive.
            Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => {}
            Err(err) => return Err(err.into()),
        }
    }
    link_then_unlink(staged, path)
}

fn link_then_unlink(staged: &StagedTempFile, path: &Path) -> io::Result<()> {
    verify_staged_temp_file(staged)?;
    fs::hard_link(&staged.path, path)?;
    if verify_staged_temp_file(staged).is_ok()
        && let Err(err) = fs::remove_file(&staged.path)
    {
        // The destination is already complete; do not risk deleting a path
        // that another process may have replaced during this rare failure.
        let _ = sync_parent_directory(path);
        return Err(err);
    }
    Ok(())
}

/// An unnamed O_TMPFILE file in `path`'s directory, or `None` where the
/// filesystem (or a pre-3.11 kernel) does not support one.
#[cfg(target_os = "linux")]
fn open_anonymous_output(path: &Path) -> io::Result<Option<File>> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    use rustix::io::Errno;
    match openat(
        CWD,
        output_parent(path),
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => Ok(Some(File::from(fd))),
        // EOPNOTSUPP: no O_TMPFILE on this filesystem. EISDIR: a pre-3.11
        // kernel that saw only the flag's O_DIRECTORY bit. ENOSYS/EINVAL:
        // container, FUSE, or seccomp environments refusing O_TMPFILE.
        Err(Errno::OPNOTSUPP | Errno::ISDIR | Errno::NOSYS | Errno::INVAL) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Give an O_TMPFILE inode its first name. link never replaces an entry. The
/// /proc route needs no privilege; AT_EMPTY_PATH covers a system without /proc.
#[cfg(target_os = "linux")]
fn link_anonymous_output(file: &File, path: &Path) -> io::Result<()> {
    use rustix::fs::{AtFlags, CWD, linkat};
    use rustix::io::Errno;
    use std::os::fd::AsRawFd;
    let proc_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    match linkat(CWD, proc_path.as_str(), CWD, path, AtFlags::SYMLINK_FOLLOW) {
        Ok(()) => Ok(()),
        Err(Errno::NOENT) => Ok(linkat(file, "", CWD, path, AtFlags::EMPTY_PATH)?),
        Err(err) => Err(err.into()),
    }
}

/// Create `path` holding `bytes`, never replacing an existing entry and never
/// exposing a partial file under `path`. On Linux the image is staged in an
/// unnamed O_TMPFILE file, so an interrupted or killed run (Ctrl-C included:
/// there are no signal handlers) leaves nothing behind. Where that is not
/// available it is staged under a hidden ".pdvzip-tmp-*" name, removed on every
/// path that unwinds; there, Ctrl-C, SIGKILL, a crash or power loss mid-write
/// can leave that hidden 0600 file behind. Either way it is fsynced before it
/// is named.
fn atomic_create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(file) = open_anonymous_output(path)? {
        write_staged_contents(&file, bytes)?;
        link_anonymous_output(&file, path)?;
        drop(file);
        return sync_parent_directory(path);
    }
    atomic_create_named(path, bytes)
}

fn atomic_create_named(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let staged = write_temporary_output(path, bytes)?;
    if let Err(err) = publish_named_no_replace(&staged, path) {
        cleanup_staged_temp_file(&staged);
        return Err(err);
    }
    sync_parent_directory(path)
}

fn write_exact(path: &Path, bytes: &[u8], force: bool) -> io::Result<()> {
    if force {
        return atomic_replace(path, bytes);
    }

    atomic_create(path, bytes)
}

#[cfg(unix)]
fn parse_proc_status_umask(status_text: &str) -> Option<u32> {
    for line in status_text.lines() {
        let Some(rest) = line.strip_prefix("Umask:") else {
            continue;
        };
        let digits = rest.trim();
        if digits.is_empty() || !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        return u32::from_str_radix(digits, 8).ok().map(|v| v & 0o777);
    }
    None
}

#[cfg(unix)]
fn current_process_umask() -> u32 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .as_deref()
        .and_then(parse_proc_status_umask)
        .unwrap_or(0o077)
}

#[cfg(unix)]
const fn output_mode_for_umask(mask: u32) -> u32 {
    0o700 | (0o055 & !mask)
}

#[cfg(unix)]
fn set_output_permissions(file: &File, _path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(output_mode_for_umask(
        current_process_umask(),
    )))
}

#[cfg(not(unix))]
fn set_output_permissions(_file: &File, _path: &Path) -> io::Result<()> {
    Ok(())
}

pub fn write_polyglot_file(
    image_data: &[u8],
    is_zip_file: bool,
    output_path: Option<&Path>,
    force: bool,
) -> IoResult<PathBuf> {
    if let Some(path) = output_path {
        if !has_valid_filename(path) {
            return Err(
                "Invalid Input Error: Filename contains unsupported control characters."
                    .to_string(),
            );
        }
        if !has_file_extension(path, &[".png"]) {
            return Err("Write File Error: Output filename must use .png extension.".to_string());
        }
        match write_exact(path, image_data, force) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && !force => {
                return Err(
                    "Write File Error: Output file already exists. Use --force to overwrite."
                        .to_string(),
                );
            }
            Err(err) => {
                return Err(format!(
                    "Write File Error: Failed to write output file: {err}"
                ));
            }
        }
        return Ok(path.to_path_buf());
    }

    const MAX_NAME_ATTEMPTS: usize = 256;
    let prefix = if is_zip_file { "pzip_" } else { "pjar_" };

    let mut seed = random_u64();

    for _ in 0..MAX_NAME_ATTEMPTS {
        let number = 10_000 + (seed % 90_000);
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);

        let candidate = PathBuf::from(format!("{prefix}{number}.png"));
        match write_exact(&candidate, image_data, false) {
            Ok(()) => {
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "Write File Error: Failed to write output file: {err}"
                ));
            }
        }
    }

    Err("Write File Error: Unable to create a unique output file.".to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        has_file_extension, has_valid_filename, open_archive_file, read_cover_image,
        write_polyglot_file,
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
        assert!(has_valid_filename(Path::new("face_img.png")));
        assert!(has_valid_filename(Path::new("bad name.png")));
        assert!(!has_valid_filename(Path::new("bad\nname.png")));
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
        write_test_file(&path, &[0u8; 87]);
        let image = read_cover_image(&path).expect("image should read");
        assert_eq!(image.len(), 87);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn write_output_respects_force() {
        let path = unique_path("out", "png");
        let first = vec![1u8, 2, 3];
        let second = vec![9u8, 8, 7, 6];

        let written = write_polyglot_file(&first, true, Some(&path), false).expect("first write");
        assert_eq!(written, path);
        assert_eq!(std::fs::read(&written).expect("read"), first);

        let err = write_polyglot_file(&second, true, Some(&written), false).expect_err("must fail");
        assert!(err.contains("already exists"));

        write_polyglot_file(&second, true, Some(&written), true).expect("force overwrite");
        assert_eq!(std::fs::read(&written).expect("read"), second);

        let _ = std::fs::remove_file(written);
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

    #[cfg(target_os = "linux")]
    #[test]
    fn forced_output_does_not_follow_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let target = unique_path("output_target", "data");
        let link = unique_path("output_link", "png");
        write_test_file(&target, b"unchanged");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            .expect("set target mode");
        symlink(&target, &link).expect("create symlink");

        assert!(write_polyglot_file(b"replacement", true, Some(&link), true).is_err());
        assert_eq!(std::fs::read(&target).expect("target bytes"), b"unchanged");
        assert_eq!(
            std::fs::metadata(&target)
                .expect("target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let _ = std::fs::remove_file(link);
        let _ = std::fs::remove_file(target);
    }

    #[cfg(unix)]
    #[test]
    fn forced_output_atomically_replaces_instead_of_mutating_hard_links() {
        let output = unique_path("atomic_output", "png");
        let peer = unique_path("atomic_peer", "data");
        write_test_file(&output, b"original");
        std::fs::hard_link(&output, &peer).expect("create hard link");

        write_polyglot_file(b"replacement", true, Some(&output), true).expect("atomic replacement");
        assert_eq!(std::fs::read(&output).expect("new output"), b"replacement");
        assert_eq!(std::fs::read(&peer).expect("old hard link"), b"original");

        let _ = std::fs::remove_file(output);
        let _ = std::fs::remove_file(peer);
    }

    #[cfg(unix)]
    #[test]
    fn forced_output_supports_destination_names_near_name_max() {
        let directory = unique_path("long_output_directory", "dir");
        std::fs::create_dir(&directory).expect("create test directory");
        let filename = format!("{}.png", "x".repeat(240));
        let output = directory.join(filename);
        write_test_file(&output, b"original");

        write_polyglot_file(b"replacement", true, Some(&output), true)
            .expect("replace long filename");
        assert_eq!(std::fs::read(&output).expect("replacement"), b"replacement");

        let _ = std::fs::remove_file(output);
        let _ = std::fs::remove_dir(directory);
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
}

#[cfg(all(test, target_os = "linux"))]
mod review_tests {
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
}
