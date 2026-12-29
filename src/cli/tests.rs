use super::{BuildArgs, Command, INFO_TEXT, parse_cli, read_argument_line, report_created, usage};
use std::ffi::OsString;
use std::io::{self, Cursor, Read, Write};
use std::path::Path;

/// Accepts writes into a buffer that fails when flushed, or fails every read.
struct Failing;

impl Write for Failing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(28)) // ENOSPC
    }
}

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(21)) // EISDIR
    }
}

#[test]
fn stdout_failure_reports_the_output_name() {
    let err = report_created(&mut Failing, true, Path::new("pzip_12345.png"), 7)
        .expect_err("stdout failure");
    assert!(err.contains("pzip_12345.png"), "{err}");
    assert!(err.contains("os error 28"), "{err}");

    let mut out = Vec::new();
    report_created(&mut out, false, Path::new("pjar_1.png"), 7).expect("report");
    assert_eq!(
        out,
        b"\nCreated PNG-JAR polyglot image file: pjar_1.png (7 bytes).\n\nComplete!\n"
    );
}

#[test]
fn stdin_read_error_is_not_empty_arguments() {
    let err = read_argument_line(&mut Failing, "Linux arguments").expect_err("read error");
    assert!(err.contains("Failed to read Linux arguments"), "{err}");
}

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
    assert!(read_argument_line(&mut len_1024_cr_eof, "Linux arguments").is_err());

    let mut bare_cr_eof = Cursor::new(b"foo\r".to_vec());
    assert_eq!(
        read_argument_line(&mut bare_cr_eof, "Linux arguments").expect("bare cr at eof"),
        b"foo\r"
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

#[test]
fn interrupted_reads_at_the_limit_do_not_consume_the_next_line() {
    struct InterruptEveryOtherRead(Cursor<Vec<u8>>, bool);
    impl Read for InterruptEveryOtherRead {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1 = !self.1;
            if self.1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.0.read(buf)
        }
    }

    let input = format!("{}\r\nnext\n", "x".repeat(1024));
    let mut reader = InterruptEveryOtherRead(Cursor::new(input.into_bytes()), false);
    assert_eq!(read_argument_line(&mut reader, "first").unwrap().len(), 1024);
    assert_eq!(read_argument_line(&mut reader, "second").unwrap(), b"next");
}
