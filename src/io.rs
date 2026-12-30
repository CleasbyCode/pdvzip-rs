use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::binary_utils::{CHUNK_OVERHEAD, ZIP_LOCAL_SIG, sanitize_for_display};

pub type IoResult<T> = Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    CoverImage,
    ArchiveFile,
}

const IDAT_MARKER_BYTES: [u8; 8] = [0, 0, 0, 0, b'I', b'D', b'A', b'T'];

fn has_valid_filename(filename: &std::ffi::OsStr) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        !filename.as_bytes().iter().any(|&b| b < 0x20 || b == 0x7f)
    }
    #[cfg(not(unix))]
    {
        filename
            .to_str()
            .is_some_and(|s| !s.chars().any(char::is_control))
    }
}

pub fn has_file_extension(path: &Path, exts: &[&str]) -> bool {
    let ext = path.extension().and_then(|v| v.to_str()).unwrap_or_default();
    exts.iter()
        .any(|c| ext.eq_ignore_ascii_case(c.trim_start_matches('.')))
}

fn open_and_validate_file(path: &Path, input_kind: InputKind) -> IoResult<(File, usize)> {
    let Some(filename) = path.file_name() else {
        return Err(format!(
            "Invalid Input Error: Path does not name a file: \"{}\".",
            sanitize_for_display(&path.to_string_lossy())
        ));
    };
    if !has_valid_filename(filename) {
        return Err("Invalid Input Error: Filename contains unsupported control characters.".into());
    }

    let shown = sanitize_for_display(&path.display().to_string());
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|err| format!("Failed to open file: {shown} ({err})"))?;

    let metadata = file
        .metadata()
        .map_err(|err| format!("Error: Failed to stat \"{shown}\": {err}"))?;
    if !metadata.is_file() {
        return Err(format!("Error: File \"{shown}\" not found or not a regular file."));
    }
    let file_size = metadata.len();
    if file_size == 0 {
        return Err("Error: File is empty.".into());
    }
    let file_size = usize::try_from(file_size)
        .map_err(|_| "Error: File is too large to process on this platform.".to_string())?;

    let (exts, min_size, max_size, ext_err, min_err, max_err): (
        &[&str],
        usize,
        usize,
        &str,
        &str,
        &str,
    ) = match input_kind {
        InputKind::CoverImage => (
            &[".png"],
            67,
            4 * 1024 * 1024,
            "Image File Error: Invalid image extension. Only expecting \".png\".",
            "Image File Error: Cover image too small. Not a valid PNG.",
            "Image File Error: Cover image exceeds the 4MB size limit.",
        ),
        InputKind::ArchiveFile => (
            &[".zip", ".jar"],
            30,
            i32::MAX as usize,
            "Archive File Error: Invalid file extension. Only expecting \".zip\" or \".jar\".",
            "Archive File Error: Invalid file size.",
            "Archive File Error: File exceeds maximum size limit.",
        ),
    };
    if !has_file_extension(path, exts) {
        return Err(ext_err.into());
    }
    if file_size < min_size {
        return Err(min_err.into());
    }
    if file_size > max_size {
        return Err(max_err.into());
    }
    Ok((file, file_size))
}

fn check_eof(mut read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> IoResult<()> {
    let mut extra = [0u8; 1];
    loop {
        match read(&mut extra) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err("Failed to read full file: input file grew while being read".into()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("Failed to read full file: partial read".into()),
        }
    }
}

fn read_exact_uninit_into(file: &mut File, data: &mut Vec<u8>, file_size: usize) -> IoResult<()> {
    let n = file
        .take(file_size as u64)
        .read_to_end(data)
        .map_err(|_| "Failed to read full file: partial read".to_string())?;
    if n != file_size {
        return Err("Failed to read full file: partial read".into());
    }
    check_eof(|extra| file.read(extra))
}

fn validate_wrapped_archive_signature(data: &[u8]) -> IoResult<()> {
    let off = IDAT_MARKER_BYTES.len();
    if data.get(off..off + ZIP_LOCAL_SIG.len()) != Some(ZIP_LOCAL_SIG.as_slice()) {
        return Err("Archive File Error: Signature check failure. Not a valid archive file.".into());
    }
    Ok(())
}

/// An archive already opened and validated via its descriptor.
pub struct OpenedArchiveFile {
    file: File,
    file_size: usize,
}

#[cfg(unix)]
fn read_slice_at(file: &File, mut dst: &mut [u8], mut offset: u64) -> IoResult<()> {
    use std::os::unix::fs::FileExt;
    while !dst.is_empty() {
        match file.read_at(dst, offset) {
            Ok(0) => return Err("Failed to read full file: partial read".into()),
            Ok(n) => {
                dst = &mut dst[n..];
                offset += n as u64;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("Failed to read full file: partial read".into()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_wrapped_parallel(
    file: &File,
    file_size: usize,
    buffer_size: usize,
    thread_count: usize,
) -> IoResult<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    // Check OOM fallibly first, then allocate via alloc_zeroed/calloc so workers
    // fault anonymous mmap pages in parallel.
    let mut probe = Vec::<u8>::new();
    probe
        .try_reserve_exact(buffer_size)
        .map_err(|_| "Error: Unable to allocate file input buffer.".to_string())?;
    drop(probe);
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
    let queue = Mutex::new(work);
    let first_error: Mutex<Option<String>> = Mutex::new(None);

    crate::parallel::run_workers(thread_count, || loop {
        let Some((off, chunk)) = queue.lock().unwrap_or_else(PoisonError::into_inner).pop() else {
            break;
        };
        if let Err(err) = read_slice_at(file, chunk, off) {
            first_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_or_insert(err);
            break;
        }
    });

    if let Some(err) = first_error.into_inner().unwrap_or_else(PoisonError::into_inner) {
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

        let mut data = Vec::new();
        data.try_reserve_exact(buffer_size)
            .map_err(|_| "Error: Unable to allocate file input buffer.".to_string())?;
        data.extend_from_slice(&IDAT_MARKER_BYTES);
        read_exact_uninit_into(&mut self.file, &mut data, self.file_size)?;
        data.extend_from_slice(&[0; 4]);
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
    let mut data = Vec::new();
    data.try_reserve_exact(file_size)
        .map_err(|_| "Error: Unable to allocate file input buffer.".to_string())?;
    read_exact_uninit_into(&mut file, &mut data, file_size)?;
    Ok(data)
}

fn open_new_output(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    opts.open(path)
}

fn write_parts_to(mut file: &File, parts: &[&[u8]]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let total: u64 = parts.iter().map(|p| p.len() as u64).sum();
        if total >= 1024 * 1024 {
            let _ = rustix::fs::fallocate(file, rustix::fs::FallocateFlags::empty(), 0, total);
        }
    }
    for part in parts {
        file.write_all(part)?;
    }
    file.flush()?;
    set_output_permissions(file)?;
    file.sync_all()
}

#[cfg(test)]
fn write_file_contents(file: File, _path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_parts_to(&file, &[bytes])
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[derive(Debug)]
enum DirSyncOutcome {
    Synced,
    Unsupported(io::Error),
    Failed(io::Error),
}

fn classify_dir_open_error(err: io::Error) -> DirSyncOutcome {
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM)) {
        return DirSyncOutcome::Unsupported(err);
    }
    DirSyncOutcome::Failed(err)
}

fn classify_dir_sync_error(err: io::Error) -> DirSyncOutcome {
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::EINVAL | libc::EROFS | libc::EOPNOTSUPP)
    ) {
        return DirSyncOutcome::Unsupported(err);
    }
    DirSyncOutcome::Failed(err)
}

fn sync_parent_directory_checked(path: &Path) -> DirSyncOutcome {
    #[cfg(unix)]
    {
        let dir = match File::open(output_parent(path)) {
            Ok(dir) => dir,
            Err(err) => return classify_dir_open_error(err),
        };
        match dir.sync_all() {
            Ok(()) => DirSyncOutcome::Synced,
            Err(err) => classify_dir_sync_error(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        DirSyncOutcome::Synced
    }
}

fn sync_parent_directory(path: &Path) -> io::Result<()> {
    match sync_parent_directory_checked(path) {
        DirSyncOutcome::Synced | DirSyncOutcome::Unsupported(_) => Ok(()),
        DirSyncOutcome::Failed(err) => Err(err),
    }
}

fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    if File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok()
    {
        return u64::from_le_bytes(bytes);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_le_bytes();
    nanos.iter().enumerate().fold(u64::from(std::process::id()), |acc, (i, &b)| {
        acc ^ (u64::from(b) << ((i % 8) * 8))
    })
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
            let md = file.metadata()?;
            Ok(Self { path, dev: md.dev(), ino: md.ino() })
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
        let md = fs::symlink_metadata(&staged.path)?;
        if md.file_type().is_symlink() || !md.is_file() || md.dev() != staged.dev || md.ino() != staged.ino {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged temporary output file was replaced before publication",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = staged;
    Ok(())
}

fn cleanup_staged_temp_file(staged: &StagedTempFile) {
    if verify_staged_temp_file(staged).is_ok() {
        let _ = fs::remove_file(&staged.path);
    }
}

fn write_temporary_parts(path: &Path, parts: &[&[u8]]) -> io::Result<StagedTempFile> {
    let parent = output_parent(path);
    for attempt in 0..256usize {
        let temp_path = parent.join(format!(
            ".pdvzip-tmp-{}-{:016x}-{attempt:02x}",
            std::process::id(),
            random_u64()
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
        if let Err(err) = write_parts_to(&file, parts) {
            drop(file);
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

fn publish_named_no_replace(staged: &StagedTempFile, path: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return publish_named_no_replace_with(staged, path, |from, to| {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)
    });
    #[cfg(not(target_os = "linux"))]
    link_then_unlink(staged, path)
}

#[cfg(target_os = "linux")]
fn publish_named_no_replace_with(
    staged: &StagedTempFile,
    path: &Path,
    rename: fn(&Path, &Path) -> rustix::io::Result<()>,
) -> io::Result<()> {
    use rustix::io::Errno;
    verify_staged_temp_file(staged)?;
    match rename(&staged.path, path) {
        Ok(()) => return Ok(()),
        Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => {}
        Err(err) => return Err(err.into()),
    }
    link_then_unlink(staged, path)
}

fn link_then_unlink(staged: &StagedTempFile, path: &Path) -> io::Result<()> {
    verify_staged_temp_file(staged)?;
    fs::hard_link(&staged.path, path)?;
    if verify_staged_temp_file(staged).is_ok()
        && let Err(err) = fs::remove_file(&staged.path)
    {
        let _ = sync_parent_directory(path);
        return Err(err);
    }
    Ok(())
}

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
            Err(Errno::OPNOTSUPP | Errno::ISDIR | Errno::NOSYS | Errno::INVAL) => return Ok(None),
            Err(err) => return Err(err.into()),
        }
    }
}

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

fn publish_parts(path: &Path, parts: &[&[u8]]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(file) = open_anonymous_output(path)? {
        write_parts_to(&file, parts)?;
        link_anonymous_output(&file, path)?;
        drop(file);
        return Ok(());
    }
    publish_named_parts(path, parts)
}

#[cfg(test)]
fn atomic_create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    publish_parts(path, &[bytes])?;
    sync_parent_directory(path)
}

fn publish_named_parts(path: &Path, parts: &[&[u8]]) -> io::Result<()> {
    let staged = write_temporary_parts(path, parts)?;
    if let Err(err) = publish_named_no_replace(&staged, path) {
        cleanup_staged_temp_file(&staged);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
fn atomic_create_named(path: &Path, bytes: &[u8]) -> io::Result<()> {
    publish_named_parts(path, &[bytes])?;
    sync_parent_directory(path)
}

#[cfg(unix)]
fn parse_proc_status_umask(status_text: &str) -> Option<u32> {
    let digits = status_text
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))?
        .trim();
    if digits.is_empty() || !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return None;
    }
    u32::from_str_radix(digits, 8).ok().map(|v| v & 0o777)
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

fn set_output_permissions(file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(output_mode_for_umask(
            current_process_umask(),
        )))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Ok(())
    }
}

fn finalize_published_output(candidate: PathBuf, sync_outcome: DirSyncOutcome) -> IoResult<PathBuf> {
    match sync_outcome {
        DirSyncOutcome::Synced => Ok(candidate),
        DirSyncOutcome::Unsupported(err) => {
            let _ = writeln!(
                io::stderr().lock(),
                "\nWarning: Could not sync output directory for {} ({err}).",
                candidate.display()
            );
            Ok(candidate)
        }
        DirSyncOutcome::Failed(err) => Err(format!(
            "Write File Error: Created {}, but failed to sync output directory: {err}",
            candidate.display()
        )),
    }
}

pub fn write_polyglot_parts(parts: &[&[u8]], is_zip_file: bool) -> IoResult<PathBuf> {
    let prefix = if is_zip_file { "pzip_" } else { "pjar_" };
    let mut seed = random_u64();

    for _ in 0..256 {
        let number = 10_000 + (seed % 90_000);
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let candidate = PathBuf::from(format!("{prefix}{number}.png"));
        match publish_parts(&candidate, parts) {
            Ok(()) => {
                let sync_outcome = sync_parent_directory_checked(&candidate);
                return finalize_published_output(candidate, sync_outcome);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("Write File Error: Failed to write output file: {err}")),
        }
    }
    Err("Write File Error: Unable to create a unique output file.".into())
}

#[cfg(test)]
mod tests;

#[cfg(all(test, target_os = "linux"))]
mod review_tests;
