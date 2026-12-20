#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pdvzip_rs::archive;
use pdvzip_rs::assembly;
use pdvzip_rs::binary_utils::{sanitize_for_display, sanitize_message_for_display};
use pdvzip_rs::image;
use pdvzip_rs::io as file_io;
use pdvzip_rs::script;
use pdvzip_rs::types::{FileType, UserArguments};

const BROKEN_PIPE: &str = "pdvzip: stdout closed";

#[derive(Debug, Clone, PartialEq, Eq)]
struct BuildArgs {
    image_file_path: PathBuf,
    archive_file_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Info,
    Build(BuildArgs),
}

fn usage(program_name: &str) -> String {
    format!("Usage: {program_name} <cover_image> <zip/jar>\n       {program_name} --info")
}

fn parse_cli(args: &[OsString], program_name: &str) -> Result<Command, String> {
    if args.is_empty() {
        return Err("Invalid program invocation: missing program name".to_string());
    }

    if args.len() == 2 {
        if args[1] == OsStr::new("--info") {
            return Ok(Command::Info);
        }
        return Err(usage(program_name));
    }

    if args.len() != 3 {
        return Err(usage(program_name));
    }

    Ok(Command::Build(BuildArgs {
        image_file_path: PathBuf::from(&args[1]),
        archive_file_path: PathBuf::from(&args[2]),
    }))
}

fn needs_user_arguments(file_type: FileType) -> bool {
    matches!(
        file_type,
        FileType::Python
            | FileType::Javascript
            | FileType::Powershell
            | FileType::BashShell
            | FileType::WindowsExecutable
            | FileType::LinuxExecutable
            | FileType::Jar
    )
}

fn write_stdout(arguments: fmt::Arguments<'_>) -> Result<(), String> {
    io::stdout().lock().write_fmt(arguments).map_err(|err| {
        if err.kind() == io::ErrorKind::BrokenPipe {
            BROKEN_PIPE.to_string()
        } else {
            format!("I/O Error: Failed writing output: {err}")
        }
    })
}

fn report_error(arguments: fmt::Arguments<'_>) {
    let message = sanitize_message_for_display(&arguments.to_string());
    let _ = io::stderr().lock().write_all(message.as_bytes());
}

fn read_argument_line(reader: &mut impl Read, label: &str) -> Result<Vec<u8>, String> {
    const MAX_ARG_LENGTH: usize = 1024;

    let mut bytes = Vec::<u8>::new();
    bytes
        .try_reserve_exact(MAX_ARG_LENGTH)
        .map_err(|_| "Input Error: Unable to allocate argument buffer.".to_string())?;
    let mut byte = [0u8; 1];

    let strip_single_trailing_cr = |buf: &mut Vec<u8>| {
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    };

    while bytes.len() < MAX_ARG_LENGTH {
        match reader.read(&mut byte) {
            Ok(0) => {
                strip_single_trailing_cr(&mut bytes);
                return Ok(bytes);
            }
            Ok(_) if byte[0] == b'\n' => {
                strip_single_trailing_cr(&mut bytes);
                return Ok(bytes);
            }
            Ok(_) => bytes.push(byte[0]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(format!(
                    "Input Error: Failed to read {label} (stdin closed or unreadable): {err}"
                ));
            }
        }
    }

    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                strip_single_trailing_cr(&mut bytes);
                return Ok(bytes);
            }
            Ok(_) if byte[0] == b'\n' => {
                strip_single_trailing_cr(&mut bytes);
                return Ok(bytes);
            }
            Ok(_) if byte[0] == b'\r' => loop {
                match reader.read(&mut byte) {
                    Ok(0) => return Ok(bytes),
                    Ok(_) if byte[0] == b'\n' => return Ok(bytes),
                    Ok(_) => {
                        return Err(format!(
                            "Input Error: {label} exceed maximum length of {MAX_ARG_LENGTH} bytes."
                        ));
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(format!(
                            "Input Error: Failed to read {label} (stdin closed or unreadable): {err}"
                        ));
                    }
                }
            },
            Ok(_) => {
                return Err(format!(
                    "Input Error: {label} exceed maximum length of {MAX_ARG_LENGTH} bytes."
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(format!(
                    "Input Error: Failed to read {label} (stdin closed or unreadable): {err}"
                ));
            }
        }
    }
}

fn prompt_line(label: &str, field_name: &str) -> Result<Vec<u8>, String> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(label.as_bytes())
        .and_then(|_| stdout.flush())
        .map_err(|err| {
            if err.kind() == io::ErrorKind::BrokenPipe {
                BROKEN_PIPE.to_string()
            } else {
                format!("I/O Error: Failed writing prompt: {err}")
            }
        })?;

    read_argument_line(&mut io::stdin().lock(), field_name)
}

fn collect_user_arguments(file_type: FileType) -> Result<UserArguments, String> {
    let mut args = UserArguments::default();

    if !needs_user_arguments(file_type) {
        return Ok(args);
    }

    write_stdout(format_args!(
        "\nFor this file type, if required, you can provide command-line arguments here.\n"
    ))?;

    if file_type != FileType::WindowsExecutable {
        args.linux_args = prompt_line("\nLinux: ", "Linux arguments")?;
    }
    if file_type != FileType::LinuxExecutable {
        args.windows_args = prompt_line("\nWindows: ", "Windows arguments")?;
    }

    Ok(args)
}

const INFO_TEXT: &str = r#"
PNG Data Vehicle ZIP/JAR Edition (PDVZIP v4.9).
Created by Nicholas Cleasby (@CleasbyCode) 6/08/2022.

Combine a PNG cover with a ZIP or JAR archive. The CLI writes a new file
in the current directory and reports its name and size in bytes.

Security warning:

pdvzip images can contain executable software. Running a polyglot grants its
embedded program access to your account and files with your current permissions.
Only run files you created from trusted inputs or verified with a trusted source.
Extract and inspect unfamiliar archives without launching their contents.
Listing entries does not verify the separate launcher or authenticate the file.

Inspect without running
  From a Linux terminal: unzip -l pzip_55183.png
  With the JDK:          jar tf pjar_19662.png
  On Windows, open a copy with a .zip extension in an archive viewer.

Cover image
  Use a .png file up to 4 MiB. Each dimension must be 68 to 4,096 pixels.
  Indexed PNG accepts 1, 2, 4 or 8 bits per pixel. RGB and RGBA require
  8 bits per channel. Native greyscale and 16-bit channels are unsupported.
  RGB/RGBA with up to 256 distinct colours converts to indexed colour.
  Images that remain truecolour must be at most 900 x 900 pixels.
  Processing may remove metadata, change the palette or shrink the image.
  Keep the original cover. A previous output cannot serve as a new cover.

Archive
  Use a non-empty .zip or .jar up to 2 GiB minus one byte, with at most
  2 GiB of uncompressed data in total. Use Stored or DEFLATE entries
  requiring ZIP 2.0 or earlier. Archive comments may be up to 16,345 bytes.
  Encryption, ZIP64, multi-disk archives, links and special files are rejected.
  Use ASCII names or UTF-8 names with the ZIP UTF-8 flag. Avoid absolute
  paths, parent traversal, Windows device names and case-insensitive conflicts.

  ZIP: The first local entry selects the launcher. Its full path must be
  ASCII and at least four characters long. An extensionless first file is
  treated as a Linux executable. A directory entry opens the folder.
  JAR: Include META-INF/MANIFEST.MF. Running with java -jar also requires
  a valid Main-Class entry and a compatible Java runtime.

  Optional arguments are visible in the output. Never include secrets.
  Each prompt accepts up to 1,024 bytes. Windows arguments must be ASCII.
  The entire iCCP data field, including both sets of arguments, must fit
  within 2,500 bytes.

Opening a trusted file
  Linux: The launcher supports sh (including dash) and Bash. Direct execution
  requires execute permission. Invoking the interpreter only requires read
  access to the image. ZIP extraction needs Info-ZIP unzip with -V support.
  Windows: The ZIP launcher uses tar.exe. See the README for .cmd handling.
  ZIP launchers create a new folder in the current working directory and
  normally move the image into it. An existing folder stops extraction.
  JAR: Running java -jar directly ignores the launcher's embedded arguments.

Sharing
  Output bytes = processed PNG bytes + archive bytes + iCCP data bytes + 24.
  Allow up to 2,524 bytes beyond the processed PNG and archive sizes.
  Check the actual output size against the host's current upload limit.
  Image editors and hosting services may discard the archive or launcher.
  Some PNG readers reject the unconventional use of iCCP and IDAT.
"#;

fn print_info() -> Result<(), String> {
    write_stdout(format_args!("{INFO_TEXT}"))
}

fn run_build(build_args: &BuildArgs) -> Result<(), String> {
    let mut image_vec = file_io::read_cover_image(&build_args.image_file_path)?;
    // Open and validate the archive descriptor up front without reading its
    // payload yet, so cover-image optimization failures never allocate or read
    // a large archive and the progress notice prints before reading it.
    let archive_file = file_io::open_archive_file(&build_args.archive_file_path)?;

    image::optimize_image(&mut image_vec)?;
    let original_image_size = image_vec.len();

    const LARGE_ARCHIVE_NOTICE_SIZE: usize = 500 * 1024 * 1024; // 500 MiB
    if archive_file.file_size() >= LARGE_ARCHIVE_NOTICE_SIZE {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(
            b"\nPlease wait... Larger archive files will take longer to complete the embedding process.\n",
        );
        let _ = stdout.flush();
    }

    let archive_vec = archive_file.read_wrapped()?;

    let is_zip_file = file_io::has_file_extension(&build_args.archive_file_path, &[".zip"]);

    let archive_metadata = archive::analyze_archive(&archive_vec, is_zip_file)?;
    let user_args = collect_user_arguments(archive_metadata.file_type)?;

    let script_vec = script::build_extraction_script(
        archive_metadata.file_type,
        &archive_metadata.first_filename,
        &user_args,
    )?;

    assembly::embed_chunks(&mut image_vec, script_vec, archive_vec, original_image_size)?;

    let output_path = file_io::write_polyglot_file(&image_vec, is_zip_file, None, false)?;

    write_stdout(format_args!(
        "\nCreated {} polyglot image file: {} ({} bytes).\n\nComplete!\n",
        if is_zip_file { "PNG-ZIP" } else { "PNG-JAR" },
        output_path.display(),
        image_vec.len()
    ))?;

    Ok(())
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    // argv[0] is controlled by the launching process; sanitize control characters
    // before it is embedded in the usage message printed to the terminal.
    let program_name = sanitize_for_display(
        &args
            .first()
            .and_then(|arg| Path::new(arg).file_name())
            .unwrap_or_else(|| OsStr::new("pdvzip-rs"))
            .to_string_lossy(),
    );
    let program_name = if program_name.is_empty() {
        "pdvzip-rs".to_string()
    } else {
        program_name
    };

    let command = match parse_cli(&args, &program_name) {
        Ok(command) => command,
        Err(err) => {
            report_error(format_args!("{err}\n"));
            std::process::exit(1);
        }
    };

    let result = match command {
        Command::Info => print_info(),
        Command::Build(build_args) => run_build(&build_args),
    };

    if let Err(err) = result {
        if err == BROKEN_PIPE {
            return;
        }
        report_error(format_args!("\n{err}\n\n"));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{BuildArgs, Command, INFO_TEXT, parse_cli, read_argument_line, usage};
    use std::ffi::OsString;
    use std::io::Cursor;

    fn vec_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(|value| OsString::from(*value)).collect()
    }

    #[test]
    fn info_banner_includes_prominent_security_warning() {
        let warning_pos = INFO_TEXT
            .find("Security warning:")
            .expect("info banner should include a security warning heading");
        let exec_pos = INFO_TEXT
            .find("Opening a trusted file")
            .expect("info banner should include execution instructions");
        assert!(
            warning_pos < exec_pos,
            "security warning should appear before execution instructions"
        );
        assert!(INFO_TEXT.contains("pdvzip images can contain executable software."));
        assert!(INFO_TEXT.contains("access to your account and files with your current permissions."));
        assert!(INFO_TEXT.contains("trusted source"));
        assert!(
            INFO_TEXT.contains(
                "Extract and inspect unfamiliar archives without launching their contents"
            )
        );
    }

    #[test]
    fn parse_info_and_build() {
        let cmd = parse_cli(&vec_args(&["pdvzip-rs", "--info"]), "pdvzip-rs").expect("parse");
        assert!(matches!(cmd, Command::Info));

        let cmd = parse_cli(
            &vec_args(&["pdvzip-rs", "face.png", "data.zip"]),
            "pdvzip-rs",
        )
        .expect("parse");
        assert_eq!(
            cmd,
            Command::Build(BuildArgs {
                image_file_path: "face.png".into(),
                archive_file_path: "data.zip".into(),
            })
        );
    }

    #[test]
    fn parse_rejects_extra_options() {
        let err = parse_cli(
            &vec_args(&["pdvzip-rs", "face.png", "data.zip", "--no-prompt"]),
            "pdvzip-rs",
        )
        .expect_err("should fail");
        assert_eq!(err, usage("pdvzip-rs"));
    }

    #[test]
    fn bounded_argument_reader_accepts_exact_limit_and_raw_bytes() {
        let mut exact = Cursor::new(format!("{}\n", "x".repeat(1024)).into_bytes());
        assert_eq!(
            read_argument_line(&mut exact, "Linux arguments")
                .expect("exact limit")
                .len(),
            1024
        );

        let mut oversized = Cursor::new(format!("{}\n", "x".repeat(1025)).into_bytes());
        assert!(read_argument_line(&mut oversized, "Linux arguments").is_err());

        let mut invalid_utf8 = Cursor::new(vec![0xff, b'\n']);
        assert_eq!(
            read_argument_line(&mut invalid_utf8, "Linux arguments").expect("raw byte"),
            vec![0xff]
        );
    }

    #[test]
    fn bounded_argument_reader_strips_crlf_and_preserves_interior_cr() {
        let mut crlf = Cursor::new(b"--flag value\r\n".to_vec());
        assert_eq!(
            read_argument_line(&mut crlf, "Linux arguments").expect("crlf"),
            b"--flag value"
        );

        let mut len_1023_crlf = Cursor::new(format!("{}\r\n", "a".repeat(1023)).into_bytes());
        assert_eq!(
            read_argument_line(&mut len_1023_crlf, "Linux arguments")
                .expect("1023 + crlf")
                .len(),
            1023
        );

        let mut len_1024_crlf = Cursor::new(format!("{}\r\n", "b".repeat(1024)).into_bytes());
        assert_eq!(
            read_argument_line(&mut len_1024_crlf, "Linux arguments")
                .expect("1024 + crlf")
                .len(),
            1024
        );

        let mut len_1024_cr_eof = Cursor::new(format!("{}\r", "c".repeat(1024)).into_bytes());
        assert_eq!(
            read_argument_line(&mut len_1024_cr_eof, "Linux arguments")
                .expect("1024 + cr + eof")
                .len(),
            1024
        );

        let mut len_1024_cr_extra = Cursor::new(format!("{}\rx\n", "d".repeat(1024)).into_bytes());
        assert!(read_argument_line(&mut len_1024_cr_extra, "Linux arguments").is_err());

        let mut len_1025_crlf = Cursor::new(format!("{}\r\n", "e".repeat(1025)).into_bytes());
        assert!(read_argument_line(&mut len_1025_crlf, "Linux arguments").is_err());

        let mut interior_cr = Cursor::new(b"a\rb\r\n".to_vec());
        assert_eq!(
            read_argument_line(&mut interior_cr, "Linux arguments").expect("interior cr"),
            b"a\rb"
        );
    }
}
