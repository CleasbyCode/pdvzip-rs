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

    let too_long = || format!("Input Error: {label} exceed maximum length of {MAX_ARG_LENGTH} bytes.");
    // One extra byte may be the CR in a terminating CRLF.
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(MAX_ARG_LENGTH + 1)
        .map_err(|_| "Input Error: Unable to allocate argument buffer.".to_string())?;
    let mut byte = [0];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => {
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
                break;
            }
            Ok(_) if bytes.len() < MAX_ARG_LENGTH => bytes.push(byte[0]),
            Ok(_) if bytes.len() == MAX_ARG_LENGTH && byte[0] == b'\r' => bytes.push(byte[0]),
            Ok(_) => return Err(too_long()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!(
                "Input Error: Failed to read {label} (stdin closed or unreadable): {err}"
            )),
        }
    }
    if bytes.len() > MAX_ARG_LENGTH {
        return Err(too_long());
    }
    Ok(bytes)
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

const INFO_TEXT: &str = concat!(
    "\nPNG Data Vehicle ZIP/JAR Edition (PDVZIP v",
    env!("CARGO_PKG_VERSION_MAJOR"), ".", env!("CARGO_PKG_VERSION_MINOR"),
    r#").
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
  APNG covers retain only the default image. Apply EXIF orientation to
  the pixels first if needed. The CLI warns when either change applies.
  Keep the original cover. A previous output cannot serve as a new cover.

Archive
  Use a non-empty .zip or .jar up to 2 GiB minus one byte, with at most
  2 GiB of uncompressed data in total. Use Stored or DEFLATE entries
  requiring ZIP 2.0 or earlier. Archive comments may be up to 16,345 bytes.
  Stored entries need final CRC and sizes in their local headers. Use
  DEFLATE when writing to a stream that cannot seek back to update them.
  The PNG trailer adds 16 binary bytes to the archive comment. Java and
  other text readers may report a changed or missing comment.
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
  Run Windows .cmd polyglots from a clean directory, not a shared Downloads
  folder, because cmd.exe reads the PNG header line before the launcher runs.
  ZIP launchers create a new folder in the current working directory and
  normally move the image into it. An existing folder stops extraction.
  JAR: Running java -jar directly ignores the launcher's embedded arguments.

Sharing
  Output bytes = processed PNG bytes + archive bytes + iCCP data bytes + 24.
  Allow up to 2,524 bytes beyond the processed PNG and archive sizes.
  Check the actual output size against the host's current upload limit.
  Image editors and hosting services may discard the archive or launcher.
  Some PNG readers reject the unconventional use of iCCP and IDAT.
"#
);

fn print_info() -> Result<(), String> {
    write_stdout(format_args!("{INFO_TEXT}"))
}

// The output name is random, so a failure to print it names the file itself:
// main puts that message on stderr.
fn report_created(
    stdout: &mut impl Write,
    is_zip_file: bool,
    output_path: &Path,
    output_size: usize,
) -> Result<(), String> {
    write!(
        stdout,
        "\nCreated {} polyglot image file: {} ({output_size} bytes).\n\nComplete!\n",
        if is_zip_file { "PNG-ZIP" } else { "PNG-JAR" },
        output_path.display(),
    )
    .and_then(|()| stdout.flush())
    .map_err(|err| {
        format!(
            "Output Error: Created {}, but could not write to standard output: {err}",
            output_path.display()
        )
    })
}

fn run_build(build_args: &BuildArgs) -> Result<(), String> {
    let mut image_vec = file_io::read_cover_image(&build_args.image_file_path)?;
    // Open and validate the archive descriptor up front without reading its
    // payload yet, so cover-image optimization failures never allocate or read
    // a large archive and the progress notice prints before reading it.
    let archive_file = file_io::open_archive_file(&build_args.archive_file_path)?;

    let mut warnings = image::CoverWarnings::default();
    let trailing_bytes = image::optimize_image_with_warnings(&mut image_vec, &mut warnings)?;
    if warnings.animation {
        report_error(format_args!("Warning: Only the default APNG image will be kept. Animation will be lost.\n"));
    }
    if warnings.orientation {
        report_error(format_args!("Warning: Removing EXIF orientation may rotate or mirror the cover. To preserve its appearance, apply the orientation to the pixels before embedding.\n"));
    }
    if trailing_bytes != 0 {
        let _ = io::stdout().write_all(image::trailing_data_note(trailing_bytes).as_bytes());
    }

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

    let polyglot = assembly::embed_chunks_scatter(
        image_vec,
        script_vec,
        archive_vec,
        &archive_metadata.verified_stored_spans,
    )?;
    let parts = polyglot.parts()?;
    let output_path = file_io::write_polyglot_parts(&parts, is_zip_file)?;

    report_created(
        &mut io::stdout().lock(),
        is_zip_file,
        &output_path,
        polyglot.total_len(),
    )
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
#[path = "cli/tests.rs"]
mod tests;
