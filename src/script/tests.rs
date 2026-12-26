use super::{MAX_SCRIPT_SIZE, build_extraction_script, build_script_text};
use super::{make_posix_command_path, quote_posix_argument_bytes, quote_windows_argument_bytes_for_cmd};
use crate::types::{FileType, UserArguments};

fn rendered_script(file_type: FileType, filename: &str, args: &UserArguments) -> String {
    String::from_utf8(
        build_script_text(file_type, filename.as_bytes(), args).expect("script text"),
    )
    .expect("ASCII test input renders UTF-8 script text")
}

#[test]
fn template_delimiters_in_arguments_are_literal() {
    // The renderer scans only the template, so placeholder-looking input is
    // emitted as an ordinary quoted argument.
    let args = UserArguments {
        linux_args: b"{{WINDOWS_ARGS}} {{x".to_vec(),
        windows_args: b"{{LINUX_ARGS}}".to_vec(),
    };
    let script = rendered_script(FileType::Python, "main.py", &args);
    assert!(script.contains("'{{WINDOWS_ARGS}}' '{{x'"), "{script}");
    assert!(script.contains("\"{{LINUX_ARGS}}\""), "{script}");
}

#[test]
fn posix_quote() {
    assert_eq!(quote_posix_argument_bytes(b"a'b").unwrap(), b"'a'\\''b'");
    assert_eq!(quote_posix_argument_bytes(b"x y").unwrap(), b"'x y'");
    assert_eq!(quote_posix_argument_bytes(b"a%b").unwrap(), b"'a%''b'");
}

#[test]
fn windows_quote_percent_and_bang() {
    let quote = |arg: &[u8]| quote_windows_argument_bytes_for_cmd(arg, "Windows argument");
    assert_eq!(quote(b"a%b").unwrap(), b"\"a%%b\"");
    assert_eq!(quote(b"a!b").unwrap(), b"\"a!b\"");
    assert_eq!(quote(br"a\b\").unwrap(), br#""a\b\\""#);
    assert!(quote(b"safe\"&calc").is_err());
}

#[test]
fn posix_path() {
    assert_eq!(make_posix_command_path("doc.pdf").unwrap(), "./doc.pdf");
}

#[test]
fn linux_extraction_retains_version_numbers() {
    // -V keeps Info-ZIP from stripping ";<digits>" suffixes, so extracted
    // names match the validated central-directory names.
    let script = rendered_script(FileType::Python, "main.py", &UserArguments::default());
    assert!(
        script.contains("unzip -qoV"),
        "Linux extraction must pass -V to retain version numbers"
    );
}

#[test]
fn rejects_control_characters() {
    let args = UserArguments {
        linux_args: b"--ok\n--bad".to_vec(),
        windows_args: Vec::new(),
    };
    assert!(build_extraction_script(FileType::Python, "tool.py", &args).is_err());
}

#[test]
fn template_replacement() {
    let args = UserArguments {
        linux_args: b"--linux-flag".to_vec(),
        windows_args: b"--win-flag".to_vec(),
    };
    let script = build_extraction_script(FileType::Python, "tool.py", &args).expect("script");
    let text = String::from_utf8_lossy(&script);

    assert!(!text.contains("{{LINUX_FILENAME_ARG}}"));
    assert!(!text.contains("{{WINDOWS_FILENAME_ARG}}"));
    assert!(!text.contains("{{LINUX_ARGS}}"));
    assert!(!text.contains("{{WINDOWS_ARGS}}"));
    assert!(text.contains("tool.py"));
    assert!(text.contains("--linux-flag"));
    assert!(text.contains("--win-flag"));

    let args = UserArguments {
        linux_args: b"--linux-only".to_vec(),
        windows_args: Vec::new(),
    };
    let script =
        build_extraction_script(FileType::LinuxExecutable, "runner", &args).expect("script");
    let text = String::from_utf8_lossy(&script);

    assert!(text.contains("runner"));
    assert!(text.contains("--linux-only"));
}

#[test]
fn argument_escaping() {
    let args = UserArguments {
        linux_args: br#"--alpha "two words" "O'Reilly""#.to_vec(),
        windows_args: br#"%USERPROFILE% "C:\Path With Spaces\tool.exe""#.to_vec(),
    };
    let script = build_extraction_script(FileType::Python, "tool.py", &args).expect("script");
    let text = String::from_utf8_lossy(&script);

    assert!(text.contains("'--alpha' 'two words' 'O'\\''Reilly'"));
    assert!(text.contains("\"%%USERPROFILE%%\" \"C:\\Path With Spaces\\tool.exe\""));

    let args = UserArguments {
        linux_args: Vec::new(),
        windows_args: br#"--run "%TEMP%\app.exe""#.to_vec(),
    };
    let script =
        build_extraction_script(FileType::WindowsExecutable, "app.exe", &args).expect("script");
    let text = String::from_utf8_lossy(&script);
    assert!(text.contains("\"--run\" \"%%TEMP%%\\app.exe\""));
}

#[test]
fn invalid_argument_syntax() {
    let args = UserArguments {
        linux_args: b"'unterminated".to_vec(),
        windows_args: Vec::new(),
    };
    assert!(build_extraction_script(FileType::Python, "tool.py", &args).is_err());

    let args = UserArguments {
        linux_args: Vec::new(),
        windows_args: b"\"unterminated".to_vec(),
    };
    assert!(build_extraction_script(FileType::Python, "tool.py", &args).is_err());
}

#[test]
fn only_parses_placeholders_used_by_selected_template() {
    let windows_only = UserArguments {
        linux_args: b"'unterminated".to_vec(),
        windows_args: b"C:\\tools\\".to_vec(),
    };
    assert!(
        build_extraction_script(FileType::WindowsExecutable, "tool.exe", &windows_only).is_ok()
    );

    let linux_only = UserArguments {
        linux_args: b"'linux\"choice'".to_vec(),
        windows_args: b"\"unterminated".to_vec(),
    };
    assert!(build_extraction_script(FileType::LinuxExecutable, "runner", &linux_only).is_ok());
}

#[test]
fn windows_arguments_require_ascii_and_preserve_bangs() {
    let args = UserArguments {
        linux_args: Vec::new(),
        windows_args: b"plain !literal!".to_vec(),
    };
    let script = build_extraction_script(FileType::WindowsExecutable, "!NAME!.exe", &args)
        .expect("ASCII Windows script");
    let text = String::from_utf8_lossy(&script);
    assert!(text.contains("setlocal EnableExtensions DisableDelayedExpansion"));
    assert!(!text.contains("EnableDelayedExpansion"));
    assert!(text.contains("!literal!"));
    assert!(text.contains("!NAME!.exe"));

    for non_ascii in ["café", "漢", "€"] {
        let bad = UserArguments {
            linux_args: Vec::new(),
            windows_args: non_ascii.as_bytes().to_vec(),
        };
        let err = build_extraction_script(FileType::Python, "main.py", &bad)
            .expect_err("non-ASCII Windows argument must be rejected");
        assert!(err.contains("ASCII characters only"), "{err}");
    }
    let err = build_extraction_script(FileType::Python, "café.py", &UserArguments::default())
        .expect_err("non-ASCII Windows filename must be rejected");
    assert!(err.contains("ASCII characters only"), "{err}");
}

#[test]
fn raw_linux_filename_bytes_are_preserved_when_windows_does_not_reference_filename() {
    let filename = b"caf\x82_runner";
    let script = build_extraction_script(
        FileType::LinuxExecutable,
        filename,
        &UserArguments::default(),
    )
    .expect("Linux-only filename bytes");

    assert!(
        script
            .windows(filename.len())
            .any(|window| window == filename)
    );
}

#[test]
fn raw_user_argument_bytes_are_preserved() {
    let args = UserArguments {
        linux_args: vec![b'-', b'-', b'x', b'=', 0xff],
        windows_args: Vec::new(),
    };
    let script = build_extraction_script(FileType::LinuxExecutable, "runner", &args)
        .expect("raw Linux argument");

    assert!(script.windows(5).any(|window| window == b"--x=\xff"));
}

#[test]
fn templates_use_same_stem_and_report_missing_runtimes() {
    let args = UserArguments::default();
    let python = build_extraction_script(FileType::Python, "tool.py", &args).expect("python");
    let python_text = String::from_utf8_lossy(&python);
    assert!(python_text.contains("DIR=${SELF%.*}"));
    assert!(python_text.contains(r#"set "DIR=%~n0""#));
    assert!(python_text.contains("required runtime python3 was not found"));
    assert!(python_text.contains("exit 127"));
    assert!(python_text.contains(r#"set "STATUS=127"&goto :PDVZIP_RESTORE"#));
    assert!(python_text.contains(r#"python3 "$ITEM" ;exit;else"#));
    assert!(!python_text.contains("STATUS=$?"));
    assert!(python_text.contains(r#"set "STATUS=%ERRORLEVEL%""#));
    assert!(
        python_text
            .contains(r#"for %%I in (".\%~n0.png") do set "PDVZIP_RESTORE_TARGET=%%~fI""#)
    );
    assert!(python_text.contains(r#"move /-Y "%~f0" "%PDVZIP_RESTORE_TARGET%""#));

    let jar = build_extraction_script(FileType::Jar, "META-INF/", &args).expect("jar");
    let jar_text = String::from_utf8_lossy(&jar);
    assert!(jar_text.contains("required runtime java was not found"));
    assert!(jar_text.contains(r#""%ComSpec%" /d /c exit %STATUS%"#));
    assert!(jar_text.contains(r#"ren "%~f0" "%~n0.png" >nul&if errorlevel 1 ((goto) 2>nul&"#));

    let powershell =
        build_extraction_script(FileType::Powershell, "app.ps1", &args).expect("powershell");
    let powershell_text = String::from_utf8_lossy(&powershell);
    assert!(powershell_text.contains(r#"pwsh -File "$ITEM""#));
    assert!(!powershell_text.contains(r#"pwsh "$ITEM""#));
}

#[test]
fn all_windows_templates_are_quiet_and_restore_after_unwinding_cmd() {
    let cases: [(FileType, &str); 11] = [
        (FileType::VideoAudio, "media.mp4"),
        (FileType::Pdf, "document.pdf"),
        (FileType::Python, "script.py"),
        (FileType::Javascript, "app.js"),
        (FileType::Powershell, "script.ps1"),
        (FileType::BashShell, "script.sh"),
        (FileType::WindowsExecutable, "program.exe"),
        (FileType::Folder, "folder"),
        (FileType::LinuxExecutable, "program"),
        (FileType::Jar, "program.jar"),
        (FileType::UnknownFileType, "data.bin"),
    ];

    for (file_type, filename) in cases {
        let script = rendered_script(file_type, filename, &UserArguments::default());
        assert!(!script.contains("#&cls"), "{filename}");
        if file_type != FileType::Jar {
            assert!(script.contains(r#"[ -e "$S" ]"#), "{filename}");
        }
        assert!(
            script.contains(concat!(
                "\r\n",
                r#"@echo off&setlocal EnableExtensions DisableDelayedExpansion&set "NoDefaultCurrentDirectoryInExePath=1"&set "ERRORLEVEL="&set "S=%SystemRoot%\System32"&cls"#,
                "\r\n",
            )),
            "{filename}"
        );
        assert!(!script.contains("EnableDelayedExpansion"));
        assert!(script.contains("(goto) 2>nul&"));
        assert_eq!(script.matches("NoDefaultCurrentDirectoryInExePath").count(), 1, "{filename}");
        // Built-in Windows tools use System32 (%S%) explicitly and runtime
        // probes search only PATH for .exe.
        assert_eq!(
            script.matches("where").count(),
            script.matches(r#""%S%\where.exe" $PATH:"#).count(),
            "{filename}"
        );
        assert!(script.ends_with("\r\n"));
        assert!(script.len() < MAX_SCRIPT_SIZE);
    }
}

#[test]
fn windows_runtime_restore_is_terminal() {
    for (file_type, filename) in [
        (FileType::Python, "script.py"),
        (FileType::Powershell, "script.ps1"),
    ] {
        let script = rendered_script(file_type, filename, &UserArguments::default());
        assert!(!script.contains(r#"move "%~dpnx0" ".\%DIR%""#));
        assert!(script.contains(concat!(
            "\"%S%\\tar.exe\" -xf \"%~dpnx0\"\r\n",
            "if \"%ERRORLEVEL%\"==\"0\" goto :PDVZIP_EXTRACTED\r\n",
            "set \"STATUS=%ERRORLEVEL%\"\r\n",
            "cd ..\r\n",
            "rmdir \".\\%DIR%\" 2>nul\r\n",
            "if exist \".\\%DIR%\\\" >&2 echo pdvzip: extraction failed; partial files remain in the extraction folder. Remove it before retrying.\r\n",
            "exit /b %STATUS%\r\n",
            ":PDVZIP_EXTRACTED\r\n",
        )));
        assert!(script.contains(concat!(
            "cd \".\\%DIR%\"||exit /b\r\n",
            "for %%I in (\".\\%~n0.png\") do set ",
            "\"PDVZIP_RESTORE_TARGET=%%~fI\"\r\n",
        )));
        assert!(script.contains(concat!(
            "set \"STATUS=%ERRORLEVEL%\"\r\n",
            ":PDVZIP_RESTORE\r\n",
            r#"if exist "%PDVZIP_RESTORE_TARGET%" (>&2 echo pdvzip: PNG restore target already exists.&exit /b 1)"#,
            "\r\n",
            r#"move /-Y "%~f0" "%PDVZIP_RESTORE_TARGET%" <nul >nul&if errorlevel 1 ((goto) 2>nul&"%ComSpec%" /d /c exit 1) else ((goto) 2>nul&"%ComSpec%" /d /c exit %STATUS%)"#,
        )));
    }
}

#[test]
fn script_cleanup_and_exit_statuses_are_preserved() {
    let py = rendered_script(FileType::Python, "main.py", &UserArguments::default());
    assert!(py.contains(r#"rmdir -- "$PATH_DIR" 2>/dev/null||printf"#), "{py}");
    assert!(py.contains("partial files remain"), "{py}");

    let win_exe = rendered_script(FileType::WindowsExecutable, "app.exe", &UserArguments::default());
    assert!(win_exe.contains("clear 2>/dev/null;exit 0;"), "{win_exe}");

    let pdf = rendered_script(FileType::Pdf, "doc.pdf", &UserArguments::default());
    assert!(!pdf.contains(r#"firefox "$ITEM" >/dev/null 2>&1;clear"#), "{pdf}");
    assert!(pdf.contains("no supported PDF viewer"), "{pdf}");

    let media = rendered_script(FileType::VideoAudio, "a.mp4", &UserArguments::default());
    assert!(media.contains("no supported media player"), "{media}");

    let folder = rendered_script(FileType::Folder, "docs/", &UserArguments::default());
    assert!(!folder.contains(r#"xdg-open "$ITEM" >/dev/null 2>&1;clear"#), "{folder}");
    assert!(folder.contains("required launcher xdg-open was not found"), "{folder}");
}

#[test]
fn jar_windows_restore_is_quiet_and_terminal() {
    let args = UserArguments {
        linux_args: Vec::new(),
        windows_args: br#"-u john_s -a 42 -f "John Smith""#.to_vec(),
    };
    let script = rendered_script(FileType::Jar, "program.jar", &args);

    assert!(script.contains(concat!(
        r#"java.exe -jar "%~dpnx0" "-u" "john_s" "-a" "42" "-f" "John Smith""#,
        "\r\nset \"STATUS=%ERRORLEVEL%\"\r\n",
        ":PDVZIP_RESTORE\r\n",
        r#"if exist "%~dpn0.png" (>&2 echo pdvzip: PNG restore target already exists.&exit /b 1)"#,
        "\r\n",
        r#"ren "%~f0" "%~n0.png" >nul&if errorlevel 1 ((goto) 2>nul&"%ComSpec%" /d /c exit 1) else ((goto) 2>nul&"%ComSpec%" /d /c exit %STATUS%)"#,
    )));
    assert!(script.contains(
        r#"case $0 in [-@]*)J=./$0;;*)J=$0;;esac;java -jar "$J" "#
    ));
    assert!(script.contains(
        r#"if not "%ERRORLEVEL%"=="0" (>&2 echo pdvzip: required runtime java was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#
    ));
    assert!(!script.contains(r#"ren "%~dpnx0" *.png"#));
    assert!(!script.contains(r#"ren "%~dpnx0" "%~n0.png""#));
    assert!(script.len() < MAX_SCRIPT_SIZE);
}

#[test]
fn extraction_script_limit_leaves_room_for_arguments() {
    // The script is stored in an iCCP chunk, which X-Twitter keeps only up
    // to 10 KB: the chunk data (limited to MAX_SCRIPT_SIZE) plus 12 bytes
    // of length, type and CRC.
    const { assert!(MAX_SCRIPT_SIZE + 12 <= 10 * 1024) };
    // The largest template (PowerShell) still takes a few hundred bytes of
    // arguments for each platform...
    let roomy = UserArguments {
        linux_args: vec![b'l'; 200],
        windows_args: vec![b'w'; 200],
    };
    build_extraction_script(FileType::Powershell, "script.ps1", &roomy)
        .expect("PowerShell script with 200-byte arguments fits");
    // ...and the limit is still enforced.
    let oversized = UserArguments {
        linux_args: vec![b'l'; MAX_SCRIPT_SIZE],
        windows_args: Vec::new(),
    };
    let err = build_extraction_script(FileType::Powershell, "script.ps1", &oversized)
        .expect_err("extraction script over MAX_SCRIPT_SIZE is refused");
    assert!(err.contains("exceeds size limit"), "{err}");
}

#[test]
fn extraction_directory_matches_the_polyglot_stem() {
    for file_type in [
        FileType::Folder,
        FileType::Python,
        FileType::VideoAudio,
        FileType::WindowsExecutable,
        FileType::Powershell,
    ] {
        let script = rendered_script(file_type, "payload", &UserArguments::default());
        assert!(script.contains(r#"SELF=${0##*/};DIR=${SELF%.*};"#));
        assert!(script.contains(r#"set "DIR=%~n0""#));
        assert!(
            script
                .contains(r#"for %%I in (".\%~n0.png") do set "PDVZIP_RESTORE_TARGET=%%~fI""#)
        );
        assert!(script.contains(r#"move /-Y "%~f0" "%PDVZIP_RESTORE_TARGET%""#));
        assert!(!script.contains("$$"));
        assert!(!script.contains("%RANDOM%"));
        assert!(script.len() < MAX_SCRIPT_SIZE);
    }
}
