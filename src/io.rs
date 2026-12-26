use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::binary_utils::{CHUNK_OVERHEAD, ZIP_LOCAL_SIG, sanitize_for_display};

pub type IoResult<T> = Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    CoverImage,
    ArchiveFile,
}

const IDAT_MARKER_BYTES: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0x49, 0x44, 0x41, 0x54];

fn has_valid_filename(filename: &std::ffi::OsStr) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = filename.as_bytes();
        !bytes.iter().any(|byte| *byte < 0x20 || *byte == 0x7f)
    }

    #[cfg(not(unix))]
    {
        let Some(filename) = filename.to_str() else {
            return false;
        };
        !filename.chars().any(char::is_control)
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
    let Some(filename) = path.file_name() else {
        return Err(format!(
            "Invalid Input Error: Path does not name a file: \"{}\".",
            sanitize_for_display(&path.to_string_lossy())
        ));
    };
    if !has_valid_filename(filename) {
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
            // Theoretical 1x1 PNG minimum; full structural, chunk, and dimension checks
            // run in optimize_image().
            const MINIMUM_IMAGE_SIZE: usize = 67;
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
    check_eof(|extra| file.read(extra))
}

fn check_eof(mut read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> IoResult<()> {
    let mut extra = [0u8; 1];
    loop {
        match read(&mut extra) {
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
    if data.len() < prefix_size + ZIP_LOCAL_SIG.len()
        || data[prefix_size..prefix_size + ZIP_LOCAL_SIG.len()] != ZIP_LOCAL_SIG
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

#[cfg(unix)]
fn read_slice_at(file: &File, mut dst: &mut [u8], mut offset: u64) -> IoResult<()> {
    use std::os::unix::fs::FileExt;
    while !dst.is_empty() {
        match file.read_at(dst, offset) {
            Ok(0) => return Err("Failed to read full file: partial read".to_string()),
            Ok(n) => {
                dst = &mut dst[n..];
                offset += n as u64;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("Failed to read full file: partial read".to_string()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_wrapped_parallel(
    file: &File, file_size: usize, buffer_size: usize, thread_count: usize,
) -> IoResult<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    // vec![0u8; buffer_size] routes to alloc_zeroed/calloc (lazy anonymous mmap
    // pages on Linux), so worker threads fault and populate pages in parallel.
    let mut data = Vec::<u8>::new();
    data.try_reserve_exact(buffer_size)
        .map_err(|_| "Error: Unable to allocate file input buffer.".to_string())?;
    drop(data);
    let mut data = vec![0u8; buffer_size];
    data[..IDAT_MARKER_BYTES.len()].copy_from_slice(&IDAT_MARKER_BYTES);

    let payload = &mut data[IDAT_MARKER_BYTES.len()..IDAT_MARKER_BYTES.len() + file_size];
    let chunk_size = file_size.div_ceil(thread_count);
    let mut work: Vec<(u64, &mut [u8])> = Vec::with_capacity(thread_count);
    let mut offset = 0u64;
    for chunk in payload.chunks_mut(chunk_size) {
        let len = chunk.len() as u64;
        work.push((offset, chunk));
        offset += len;
    }
    work.reverse();
    let queue = std::sync::Mutex::new(work);
    let first_error: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let run_worker = || {
        loop {
            let item = queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop();
            let Some((this_offset, chunk)) = item else {
                break;
            };
            if let Err(err) = read_slice_at(file, chunk, this_offset) {
                let mut guard = first_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.is_none() {
                    *guard = Some(err);
                }
                break;
            }
        }
    };

    crate::parallel::run_workers(thread_count, run_worker);

    if let Some(err) = first_error
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(err);
    }

    check_eof(|extra| file.read_at(extra, file_size as u64))?;
    Ok(data)
}

impl OpenedArchiveFile {
    pub fn file_size(&self) -> usize {
        self.file_size
    }

    pub fn read_wrapped(mut self) -> IoResult<Vec<u8>> {
        let buffer_size = self
            .file_size
            .checked_add(CHUNK_OVERHEAD)
            .ok_or_else(|| "Archive File Error: Wrapped archive size overflow.".to_string())?;

        #[cfg(target_os = "linux")]
        if self.file_size >= 1024 * 1024 {
            let _ = rustix::fs::fadvise(
                &self.file,
                0,
                std::num::NonZeroU64::new(self.file_size as u64),
                rustix::fs::Advice::Sequential,
            );
        }

        #[cfg(unix)]
        {
            const PARALLEL_READ_THRESHOLD: usize = 16 * 1024 * 1024;
            let threads = crate::parallel::slice_count(self.file_size, PARALLEL_READ_THRESHOLD);
            if threads > 1 {
                let data = read_wrapped_parallel(&self.file, self.file_size, buffer_size, threads)?;
                validate_wrapped_archive_signature(&data)?;
                return Ok(data);
            }
        }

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

fn preallocate_output(file: &File, parts: &[&[u8]]) {
    #[cfg(target_os = "linux")]
    {
        let total: u64 = parts.iter().map(|part| part.len() as u64).sum();
        if total >= 1024 * 1024 {
            let _ = rustix::fs::fallocate(file, rustix::fs::FallocateFlags::empty(), 0, total);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, parts);
    }
}

fn write_parts_contents(mut file: File, path: &Path, parts: &[&[u8]]) -> io::Result<()> {
    preallocate_output(&file, parts);
    for part in parts {
        file.write_all(part)?;
    }
    file.flush()?;
    set_output_permissions(&file, path)?;
    file.sync_all()
}

#[cfg(test)]
fn write_file_contents(file: File, path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_parts_contents(file, path, &[bytes])
}

/// `write_parts_contents` for a file that has no path yet (O_TMPFILE).
#[cfg(target_os = "linux")]
fn write_staged_parts_contents(mut file: &File, parts: &[&[u8]]) -> io::Result<()> {
    preallocate_output(file, parts);
    for part in parts {
        file.write_all(part)?;
    }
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

fn write_temporary_parts(path: &Path, parts: &[&[u8]]) -> io::Result<StagedTempFile> {
    let parent = output_parent(path);

    const MAX_TEMP_ATTEMPTS: usize = 256;
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let seed = random_u64();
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

        if let Err(err) = write_parts_contents(file, &staged.path, parts) {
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

#[cfg(test)]
fn write_temporary_output(path: &Path, bytes: &[u8]) -> io::Result<StagedTempFile> {
    write_temporary_parts(path, &[bytes])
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
    loop {
        match openat(
            CWD,
            output_parent(path),
            OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => return Ok(Some(File::from(fd))),
            Err(Errno::INTR) => continue,
            // EOPNOTSUPP: no O_TMPFILE on this filesystem. EISDIR: a pre-3.11
            // kernel that saw only the flag's O_DIRECTORY bit. ENOSYS/EINVAL:
            // container, FUSE, or seccomp environments refusing O_TMPFILE.
            Err(Errno::OPNOTSUPP | Errno::ISDIR | Errno::NOSYS | Errno::INVAL) => return Ok(None),
            Err(err) => return Err(err.into()),
        }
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
fn atomic_create_parts(path: &Path, parts: &[&[u8]]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(file) = open_anonymous_output(path)? {
        write_staged_parts_contents(&file, parts)?;
        link_anonymous_output(&file, path)?;
        drop(file);
        return sync_parent_directory(path);
    }
    atomic_create_named_parts(path, parts)
}

#[cfg(test)]
fn atomic_create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    atomic_create_parts(path, &[bytes])
}

fn atomic_create_named_parts(path: &Path, parts: &[&[u8]]) -> io::Result<()> {
    let staged = write_temporary_parts(path, parts)?;
    if let Err(err) = publish_named_no_replace(&staged, path) {
        cleanup_staged_temp_file(&staged);
        return Err(err);
    }
    sync_parent_directory(path)
}

#[cfg(test)]
fn atomic_create_named(path: &Path, bytes: &[u8]) -> io::Result<()> {
    atomic_create_named_parts(path, &[bytes])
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

pub fn write_polyglot_parts(parts: &[&[u8]], is_zip_file: bool) -> IoResult<PathBuf> {
    const MAX_NAME_ATTEMPTS: usize = 256;
    let prefix = if is_zip_file { "pzip_" } else { "pjar_" };

    let mut seed = random_u64();

    for _ in 0..MAX_NAME_ATTEMPTS {
        let number = 10_000 + (seed % 90_000);
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);

        let candidate = PathBuf::from(format!("{prefix}{number}.png"));
        match atomic_create_parts(&candidate, parts) {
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
mod tests;

#[cfg(all(test, target_os = "linux"))]
mod review_tests;
