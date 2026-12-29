#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum FileType {
    // Retain the public discriminants for existing library consumers.
    VideoAudio = 29,
    Pdf,
    Python,
    Javascript,
    Powershell,
    BashShell,
    WindowsExecutable,
    UnknownFileType,
    Folder,
    LinuxExecutable,
    Jar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedStoredSpan {
    pub begin: usize,
    pub length: usize,
    pub crc32: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveMetadata {
    pub file_type: FileType,
    pub first_filename: Vec<u8>,
    pub verified_stored_spans: Vec<VerifiedStoredSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserArguments {
    pub linux_args: Vec<u8>,
    pub windows_args: Vec<u8>,
}

// Public list of supported extensions. Classification is independent of order.
pub const EXTENSION_LIST: &[&str] = &[
    "mp4", "mp3", "wav", "mpg", "webm", "flac", "3gp", "aac", "aiff", "aif", "alac", "ape",
    "avchd", "avi", "dsd", "divx", "f4v", "flv", "m4a", "m4v", "mkv", "mov", "midi", "mpeg", "ogg",
    "pcm", "swf", "wma", "wmv", "xvid", "pdf", "py", "js", "ps1", "sh", "exe",
];
