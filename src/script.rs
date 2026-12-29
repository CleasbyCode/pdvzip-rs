use crate::binary_utils::{CHUNK_OVERHEAD, is_linux_problem_metacharacter};
use crate::types::{FileType, UserArguments};
use crc32fast::Hasher;

pub type ScriptResult<T> = Result<T, String>;

// iCCP data; X-Twitter keeps an iCCP chunk only up to 10 KB.
const MAX_SCRIPT_SIZE: usize = 2500;
const CRLF: &str = "\r\n";

const TOKEN_LINUX_FILENAME_ARG: &str = "{{LINUX_FILENAME_ARG}}";
const TOKEN_WINDOWS_FILENAME_ARG: &str = "{{WINDOWS_FILENAME_ARG}}";
const TOKEN_LINUX_ARGS: &str = "{{LINUX_ARGS}}";
const TOKEN_WINDOWS_ARGS: &str = "{{WINDOWS_ARGS}}";

// ============================================================================
// Shared Linux and Windows extraction fragments (verbatim from script_text_builder.cpp)
// ============================================================================

const LINUX_ITEM_ASSIGN: &str = r#"ITEM={{LINUX_FILENAME_ARG}};"#;
const LINUX_EXTRACT_SETUP: &str = r#"SELF=${0##*/};DIR=${SELF%.*};case $DIR in ''|.|..|"$SELF")DIR=${SELF}_files;;esac;PATH_DIR=./$DIR;"#;
const LINUX_NUL_ASSIGN: &str = r#"NUL=/dev/null;"#;
// An archive can record UNIX permissions without owner read access (some tools
// write zero attributes for a UNIX host), and UnZip applies them as they are.
// chmod gives the owner read access back, plus search access to directories, so
// the launched file can be opened. X leaves ordinary files non-executable.
const LINUX_EXTRACT: &str = r#"clear 2>/dev/null;mkdir -m 700 -- "$PATH_DIR"||exit;{ S=/proc/self/fd/3;[ -e "$S" ]||case $0 in -*)S=./$0;;*)S=$0;;esac;UNZIP= UNZIPOPT= unzip -qoV -d "$PATH_DIR" -- "$S";} 3<"$0"||{ E=$?;rmdir -- "$PATH_DIR" 2>/dev/null||printf '%s\n' "pdvzip: extraction failed; partial files remain in $PATH_DIR. Remove it before retrying." >&2;exit $E;};chmod -R u+rX -- "$PATH_DIR"||exit;[ -e "$PATH_DIR/$SELF" ]||[ -L "$PATH_DIR/$SELF" ]||mv -nT -- "$0" "$PATH_DIR/$SELF"||exit;cd "$PATH_DIR"||exit;"#;
const LINUX_HASH: &str = r#"hash -r;"#;

// Start WINDOWS_BASE exclusively with CMD internal commands (never `#`, which
// CMD searches in CWD before NoDefaultCurrentDirectoryInExePath=1 takes effect)
// and disable current-directory executable lookup on the very first line.
// Every Linux script path ends unconditionally in exit before this line.
// Built-in Windows tools use %SystemRoot%\System32\ (%S%) explicitly, and
// runtimes specify .exe so .bat/.cmd shims cannot hijack control or re-parse
// arguments.
const WINDOWS_BASE: &str = concat!(
    r#"@echo off&setlocal EnableExtensions DisableDelayedExpansion&set "NoDefaultCurrentDirectoryInExePath=1"&set "ERRORLEVEL="&set "S=%SystemRoot%\System32"&cls"#,
    "\r\n",
);
const WINDOWS_APP_INIT: &str = "set \"APP=\"\r\n";
// "if not errorlevel 1" would also accept a negative status, which is how a
// crashed or interrupted tar ends (0xC0000005, 0xC000013A), so test for 0.
const WINDOWS_EXTRACT: &str = concat!(
    r#"set "DIR=%~n0""#,
    "\r\n",
    r#"mkdir ".\%DIR%"||exit /b"#,
    "\r\n",
    r#"cd ".\%DIR%"||exit /b"#,
    "\r\n",
    r#"for %%I in (".\%~n0.png") do set "PDVZIP_RESTORE_TARGET=%%~fI""#,
    "\r\n",
    r#""%S%\tar.exe" -xf "%~dpnx0""#,
    "\r\n",
    r#"if "%ERRORLEVEL%"=="0" goto :PDVZIP_EXTRACTED"#,
    "\r\n",
    r#"set "STATUS=%ERRORLEVEL%""#,
    "\r\n",
    r#"cd .."#,
    "\r\n",
    r#"rmdir ".\%DIR%" 2>nul"#,
    "\r\n",
    r#"if exist ".\%DIR%\" >&2 echo pdvzip: extraction failed; partial files remain in the extraction folder. Remove it before retrying."#,
    "\r\n",
    r#"exit /b %STATUS%"#,
    "\r\n",
    r#":PDVZIP_EXTRACTED"#,
    "\r\n",
);
// CMD closes the batch file handle before executing each parsed line.
// WINDOWS_RESTORE moves/renames the polyglot first while setlocal
// DisableDelayedExpansion is still active (protecting '!' in paths even under
// cmd /V:ON), then unwinds the batch context with (goto) 2>nul so CMD never
// reopens the moved file and finishes via %ComSpec% to set the exit status.
const WINDOWS_RESTORE: &str = concat!(
    r#":PDVZIP_RESTORE"#,
    "\r\n",
    r#"if exist "%PDVZIP_RESTORE_TARGET%" (>&2 echo pdvzip: PNG restore target already exists.&exit /b 1)"#,
    "\r\n",
    r#"move /-Y "%~f0" "%PDVZIP_RESTORE_TARGET%" <nul >nul&if errorlevel 1 ((goto) 2>nul&"%ComSpec%" /d /c exit 1) else ((goto) 2>nul&"%ComSpec%" /d /c exit %STATUS%)"#,
    "\r\n",
);
const WINDOWS_JAR_RESTORE: &str = concat!(
    r#":PDVZIP_RESTORE"#,
    "\r\n",
    r#"if exist "%~dpn0.png" (>&2 echo pdvzip: PNG restore target already exists.&exit /b 1)"#,
    "\r\n",
    r#"ren "%~f0" "%~n0.png" >nul&if errorlevel 1 ((goto) 2>nul&"%ComSpec%" /d /c exit 1) else ((goto) 2>nul&"%ComSpec%" /d /c exit %STATUS%)"#,
    "\r\n",
);

const LINUX_RUN_EXECUTABLE_BODY: &str = r#"chmod u+x -- "$ITEM"||exit;"$ITEM" {{LINUX_ARGS}};exit;"#;
const LINUX_XDG_OPEN_BODY: &str = r#"if command -v xdg-open >/dev/null 2>&1;then clear 2>/dev/null;xdg-open "$ITEM" >/dev/null 2>&1;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required launcher xdg-open was not found.' >&2;exit 127;fi;exit;"#;
const WINDOWS_START_ITEM_BODY: &str = concat!(
    r#"start "" {{WINDOWS_FILENAME_ARG}}"#,
    "\r\n",
    r#"set "STATUS=%ERRORLEVEL%""#,
    "\r\n",
);

#[derive(Clone, Copy, PartialEq)]
enum LinuxMode {
    ExtractItemNulHash,
    ExtractItemHash,
    ExtractItem,
    ExtractNoItem,
    Jar,
}

#[derive(Clone, Copy, PartialEq)]
enum WindowsMode {
    Standard,
    Powershell,
    Jar,
}

#[derive(Clone, Copy)]
struct ScriptSpec {
    linux_mode: LinuxMode,
    linux_body: &'static str,
    windows_mode: WindowsMode,
    windows_body: &'static str,
}

const fn get_script_spec(file_type: FileType) -> ScriptSpec {
    match file_type {
        FileType::VideoAudio => ScriptSpec {
            linux_mode: LinuxMode::ExtractItemNulHash,
            linux_body: r#"if command -v mpv >$NUL 2>&1;then clear 2>$NUL;mpv --quiet --geometry=50%:50% "$ITEM" >$NUL 2>&1;elif command -v vlc >$NUL 2>&1;then clear 2>$NUL;vlc --play-and-exit --no-video-title-show "$ITEM" >$NUL 2>&1;elif command -v firefox >$NUL 2>&1;then clear 2>$NUL;firefox "$ITEM" >$NUL 2>&1;else clear 2>$NUL;printf '%s\n' 'pdvzip: no supported media player (mpv, vlc, firefox) was found.' >&2;exit 127;fi;exit;"#,
            windows_mode: WindowsMode::Standard,
            windows_body: WINDOWS_START_ITEM_BODY,
        },
        FileType::Pdf => ScriptSpec {
            linux_mode: LinuxMode::ExtractItemHash,
            linux_body: r#"if command -v evince >/dev/null 2>&1;then clear 2>/dev/null;evince "$ITEM" >/dev/null 2>&1;elif command -v firefox >/dev/null 2>&1;then clear 2>/dev/null;firefox "$ITEM" >/dev/null 2>&1;else clear 2>/dev/null;printf '%s\n' 'pdvzip: no supported PDF viewer (evince, firefox) was found.' >&2;exit 127;fi;exit;"#,
            windows_mode: WindowsMode::Standard,
            windows_body: WINDOWS_START_ITEM_BODY,
        },
        FileType::Python => ScriptSpec {
            linux_mode: LinuxMode::ExtractItemHash,
            linux_body: r#"if command -v python3 >/dev/null 2>&1;then clear 2>/dev/null;python3 "$ITEM" {{LINUX_ARGS}};exit;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required runtime python3 was not found.' >&2;exit 127;fi;"#,
            windows_mode: WindowsMode::Standard,
            windows_body: concat!(
                r#""%S%\where.exe" $PATH:python3.exe >nul 2>&1"#,
                "\r\n",
                r#"if not "%ERRORLEVEL%"=="0" (>&2 echo pdvzip: required runtime python3 was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#,
                "\r\n",
                r#"python3.exe {{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#,
                "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#,
                "\r\n",
            ),
        },
        FileType::Javascript => ScriptSpec {
            linux_mode: LinuxMode::ExtractItemHash,
            linux_body: r#"if command -v node >/dev/null 2>&1;then clear 2>/dev/null;node "$ITEM" {{LINUX_ARGS}};exit;else clear 2>/dev/null;printf '%s\n' 'pdvzip: Node.js is required to run this script.' >&2;exit 127;fi;"#,
            windows_mode: WindowsMode::Standard,
            windows_body: concat!(
                r#""%S%\where.exe" $PATH:node.exe >nul 2>&1"#,
                "\r\n",
                r#"if not "%ERRORLEVEL%"=="0" (>&2 echo pdvzip: Node.js is required to run this script.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#,
                "\r\n",
                r#"node.exe {{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#,
                "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#,
                "\r\n",
            ),
        },
        FileType::Powershell => ScriptSpec {
            linux_mode: LinuxMode::ExtractItemHash,
            linux_body: r#"if command -v pwsh >/dev/null 2>&1;then clear 2>/dev/null;pwsh -File "$ITEM" {{LINUX_ARGS}};exit;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required runtime pwsh was not found.' >&2;exit 127;fi;"#,
            windows_mode: WindowsMode::Powershell,
            windows_body: concat!(
                r#""%S%\where.exe" $PATH:pwsh.exe >nul 2>&1&&set "APP=pwsh.exe""#,
                "\r\n",
                r#"if not defined APP ("%S%\where.exe" $PATH:powershell.exe >nul 2>&1&&set "APP=powershell.exe")"#,
                "\r\n",
                r#"if not defined APP (>&2 echo pdvzip: required PowerShell runtime was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#,
                "\r\n",
                r#"%APP% -ExecutionPolicy Bypass -File {{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#,
                "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#,
                "\r\n",
            ),
        },
        FileType::BashShell => ScriptSpec {
            linux_mode: LinuxMode::ExtractItem,
            linux_body: LINUX_RUN_EXECUTABLE_BODY,
            windows_mode: WindowsMode::Standard,
            windows_body: concat!(
                r#"{{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#,
                "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#,
                "\r\n",
                r#"cls"#,
                "\r\n",
            ),
        },
        FileType::WindowsExecutable => ScriptSpec {
            linux_mode: LinuxMode::ExtractNoItem,
            linux_body: r#"clear 2>/dev/null;exit 0;"#,
            windows_mode: WindowsMode::Standard,
            windows_body: concat!(
                r#"{{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#,
                "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#,
                "\r\n",
                r#"echo."#,
                "\r\n",
            ),
        },
        FileType::Folder => ScriptSpec {
            linux_mode: LinuxMode::ExtractItemHash,
            linux_body: LINUX_XDG_OPEN_BODY,
            windows_mode: WindowsMode::Standard,
            windows_body: concat!(
                r#"start "" {{WINDOWS_FILENAME_ARG}}"#,
                "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#,
                "\r\n",
                r#"cls"#,
                "\r\n",
            ),
        },
        FileType::LinuxExecutable => ScriptSpec {
            linux_mode: LinuxMode::ExtractItem,
            linux_body: LINUX_RUN_EXECUTABLE_BODY,
            windows_mode: WindowsMode::Standard,
            windows_body: concat!(r#"cls"#, "\r\n", r#"set "STATUS=0""#, "\r\n",),
        },
        FileType::Jar => ScriptSpec {
            linux_mode: LinuxMode::Jar,
            linux_body: r#"clear 2>/dev/null;hash -r;if command -v java >/dev/null 2>&1;then clear 2>/dev/null;case $0 in [-@]*)J=./$0;;*)J=$0;;esac;java -jar "$J" {{LINUX_ARGS}};exit;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required runtime java was not found.' >&2;exit 127;fi;"#,
            windows_mode: WindowsMode::Jar,
            windows_body: concat!(
                r#""%S%\where.exe" $PATH:java.exe >nul 2>&1"#,
                "\r\n",
                r#"if not "%ERRORLEVEL%"=="0" (>&2 echo pdvzip: required runtime java was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#,
                "\r\n",
                r#"java.exe -jar "%~dpnx0" {{WINDOWS_ARGS}}"#,
                "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#,
                "\r\n",
            ),
        },
        FileType::UnknownFileType => ScriptSpec {
            linux_mode: LinuxMode::ExtractItemHash,
            linux_body: LINUX_XDG_OPEN_BODY,
            windows_mode: WindowsMode::Standard,
            windows_body: concat!(
                r#"start "" {{WINDOWS_FILENAME_ARG}}"#,
                "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#,
                "\r\n",
                r#"echo."#,
                "\r\n",
            ),
        },
    }
}

const PLACEHOLDER_TOKENS: [&str; 4] = [
    TOKEN_LINUX_FILENAME_ARG,
    TOKEN_WINDOWS_FILENAME_ARG,
    TOKEN_LINUX_ARGS,
    TOKEN_WINDOWS_ARGS,
];

struct TemplateSegments {
    parts: [&'static str; 12],
    count: usize,
}

impl TemplateSegments {
    fn new() -> Self {
        Self {
            parts: [""; 12],
            count: 0,
        }
    }

    fn push(&mut self, part: &'static str) {
        self.parts[self.count] = part;
        self.count += 1;
    }

    fn as_slice(&self) -> &[&'static str] {
        &self.parts[..self.count]
    }

    fn total_len(&self) -> usize {
        self.as_slice().iter().map(|part| part.len()).sum()
    }
}

fn collect_template_segments(spec: ScriptSpec) -> TemplateSegments {
    let mut segments = TemplateSegments::new();
    if spec.linux_mode != LinuxMode::Jar {
        if spec.linux_mode != LinuxMode::ExtractNoItem {
            segments.push(LINUX_ITEM_ASSIGN);
        }
        segments.push(LINUX_EXTRACT_SETUP);
        if spec.linux_mode == LinuxMode::ExtractItemNulHash {
            segments.push(LINUX_NUL_ASSIGN);
        }
        segments.push(LINUX_EXTRACT);
        if matches!(spec.linux_mode, LinuxMode::ExtractItemNulHash | LinuxMode::ExtractItemHash) {
            segments.push(LINUX_HASH);
        }
    }
    segments.push(spec.linux_body);
    segments.push(CRLF);
    segments.push(WINDOWS_BASE);
    if spec.windows_mode == WindowsMode::Powershell {
        segments.push(WINDOWS_APP_INIT);
    }
    if spec.windows_mode != WindowsMode::Jar {
        segments.push(WINDOWS_EXTRACT);
    }
    segments.push(spec.windows_body);
    segments.push(if spec.windows_mode == WindowsMode::Jar {
        WINDOWS_JAR_RESTORE
    } else {
        WINDOWS_RESTORE
    });
    segments
}

fn validate_script_input(value: &[u8], field_name: &str) -> ScriptResult<()> {
    // Mirrors C++ std::iscntrl: control characters are bytes 0x00-0x1F and 0x7F.
    if value.iter().any(|byte| *byte < 0x20 || *byte == 0x7f) {
        return Err(format!(
            "Arguments Error: {field_name} contains unsupported control characters."
        ));
    }
    Ok(())
}

// Windows CMD decodes batch scripts using the console's active OEM code page,
// so non-ASCII UTF-8 bytes embedded in Windows arguments or paths would be
// misread on machines with a different code page. Enforce ASCII-only values
// consistently with first-filename validation in archive.rs.
fn validate_windows_script_ascii(value: &[u8], field_name: &str) -> ScriptResult<()> {
    if !value.is_ascii() {
        return Err(format!(
            "Arguments Error: {field_name} must contain ASCII characters only \
             (Windows CMD decodes batch scripts in the active OEM code page)."
        ));
    }
    Ok(())
}

fn reject_windows_command_quotes_bytes(value: &[u8], field_name: &str) -> ScriptResult<()> {
    if value.contains(&b'"') {
        return Err(format!(
            "Script Error: {field_name} contains a literal double quote, which cannot be safely embedded in a Windows command."
        ));
    }
    Ok(())
}

fn make_posix_command_path_bytes(path: &[u8]) -> ScriptResult<Vec<u8>> {
    if path.is_empty() {
        return Err("Script Error: Archive filename is empty.".to_string());
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(path.len().saturating_add(2))
        .map_err(|_| "Script Error: Archive filename is too large.".to_string())?;
    output.extend_from_slice(b"./");
    output.extend_from_slice(path);
    Ok(output)
}

fn make_windows_command_path_bytes(mut path: &[u8]) -> ScriptResult<Vec<u8>> {
    if path.is_empty() {
        return Err("Script Error: Archive filename is empty.".to_string());
    }
    while path.len() > 1 && path.last() == Some(&b'/') {
        path = &path[..path.len() - 1];
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(path.len().saturating_add(2))
        .map_err(|_| "Script Error: Archive filename is too large.".to_string())?;
    output.extend_from_slice(b".\\");
    output.extend(
        path.iter()
            .map(|byte| if *byte == b'/' { b'\\' } else { *byte }),
    );
    Ok(output)
}

#[cfg(test)]
fn make_posix_command_path(path: &str) -> ScriptResult<String> {
    if path.is_empty() {
        return Err("Script Error: Archive filename is empty.".to_string());
    }
    Ok(format!("./{path}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    None,
    Single,
    Double,
}

fn split_posix_arguments(input: &[u8], field_name: &str) -> ScriptResult<Vec<Vec<u8>>> {
    let syntax_error =
        |reason: &str| -> String { format!("Arguments Error: {field_name} {reason}") };

    let mut args = Vec::<Vec<u8>>::new();
    let mut current = Vec::new();
    let mut state = QuoteState::None;
    let mut escaped = false;
    let mut token_started = false;

    for byte in input {
        if state == QuoteState::Single {
            if *byte == b'\'' {
                state = QuoteState::None;
            } else {
                current.push(*byte);
            }
            token_started = true;
            continue;
        }

        if escaped {
            // Only these four bytes consume a backslash inside double quotes.
            if state == QuoteState::Double && !matches!(*byte, b'$' | b'`' | b'"' | b'\\') {
                current.push(b'\\');
            }
            current.push(*byte);
            escaped = false;
            token_started = true;
            continue;
        }

        if state == QuoteState::Double {
            if *byte == b'"' {
                state = QuoteState::None;
            } else if *byte == b'\\' {
                escaped = true;
            } else {
                current.push(*byte);
            }
            token_started = true;
            continue;
        }

        if byte.is_ascii_whitespace() {
            if token_started {
                args.push(std::mem::take(&mut current));
                token_started = false;
            }
            continue;
        }

        match *byte {
            b'\\' => {
                escaped = true;
                token_started = true;
            }
            b'\'' => {
                state = QuoteState::Single;
                token_started = true;
            }
            b'"' => {
                state = QuoteState::Double;
                token_started = true;
            }
            _ => {
                current.push(*byte);
                token_started = true;
            }
        }
    }

    if escaped {
        return Err(syntax_error("end with an unfinished escape sequence."));
    }
    if state != QuoteState::None {
        return Err(syntax_error("contain unmatched quotes."));
    }
    if token_started {
        args.push(current);
    }

    Ok(args)
}

fn split_windows_arguments(input: &[u8], field_name: &str) -> ScriptResult<Vec<Vec<u8>>> {
    let syntax_error =
        |reason: &str| -> String { format!("Arguments Error: {field_name} {reason}") };

    let bytes = input;
    let mut args = Vec::<Vec<u8>>::new();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let mut current = Vec::<u8>::new();
        let mut in_quotes = false;
        let mut backslashes = 0usize;

        while i < bytes.len() {
            let ch = bytes[i];
            if ch == b'\\' {
                backslashes += 1;
                i += 1;
                continue;
            }

            if ch == b'"' {
                if backslashes % 2 == 0 {
                    current.extend(std::iter::repeat_n(b'\\', backslashes / 2));
                    backslashes = 0;

                    if in_quotes && (i + 1) < bytes.len() && bytes[i + 1] == b'"' {
                        current.push(b'"');
                        i += 2;
                        continue;
                    }

                    in_quotes = !in_quotes;
                    i += 1;
                    continue;
                }

                current.extend(std::iter::repeat_n(b'\\', backslashes / 2));
                current.push(b'"');
                backslashes = 0;
                i += 1;
                continue;
            }

            if backslashes > 0 {
                current.extend(std::iter::repeat_n(b'\\', backslashes));
                backslashes = 0;
            }

            if !in_quotes && ch.is_ascii_whitespace() {
                break;
            }

            current.push(ch);
            i += 1;
        }

        if backslashes > 0 {
            current.extend(std::iter::repeat_n(b'\\', backslashes));
        }
        if in_quotes {
            return Err(syntax_error("contain unmatched double quotes."));
        }

        args.push(current);

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
    }

    Ok(args)
}

// CMD reads the Linux script too, on its REM line, and expands % there first: a
// "%~" that names no batch parameter stops the whole launcher. Closing and
// reopening the quotes after each % means nothing to the shell and leaves CMD
// no such sequence.
fn quote_posix_argument_bytes(arg: &[u8]) -> ScriptResult<Vec<u8>> {
    let extra_quotes = arg
        .iter()
        .filter(|byte| matches!(**byte, b'\'' | b'%'))
        .count();
    let capacity = arg
        .len()
        .checked_add(extra_quotes.saturating_mul(3))
        .and_then(|size| size.checked_add(2))
        .ok_or_else(|| "Script Error: POSIX argument size overflow.".to_string())?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(capacity)
        .map_err(|_| "Script Error: POSIX argument is too large.".to_string())?;
    output.push(b'\'');
    for byte in arg {
        if *byte == b'\'' {
            output.extend_from_slice(b"'\\''");
        } else if *byte == b'%' {
            output.extend_from_slice(b"%''");
        } else {
            output.push(*byte);
        }
    }
    output.push(b'\'');
    Ok(output)
}

// A backslash does not escape a quote from cmd.exe's command parser. Keep this
// encoder's contract deliberately narrow until CMD has a safe literal quote
// representation for this context.
fn quote_windows_argument_bytes_for_cmd(arg: &[u8], field_name: &str) -> ScriptResult<Vec<u8>> {
    reject_windows_command_quotes_bytes(arg, field_name)?;
    validate_windows_script_ascii(arg, field_name)?;

    let capacity = arg
        .len()
        .checked_mul(2)
        .and_then(|size| size.checked_add(2))
        .ok_or_else(|| "Script Error: Windows argument size overflow.".to_string())?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(capacity)
        .map_err(|_| "Script Error: Windows argument is too large.".to_string())?;
    output.push(b'"');

    let mut backslashes = 0usize;
    for byte in arg {
        if *byte == b'\\' {
            backslashes += 1;
            continue;
        }
        output.extend(std::iter::repeat_n(b'\\', backslashes));
        backslashes = 0;
        if *byte == b'%' {
            output.extend_from_slice(b"%%");
        } else {
            output.push(*byte);
        }
    }
    output.extend(std::iter::repeat_n(b'\\', backslashes.saturating_mul(2)));
    output.push(b'"');
    Ok(output)
}

fn render_posix_arguments(raw_args: &[u8], field_name: &str) -> ScriptResult<Vec<u8>> {
    let args = split_posix_arguments(raw_args, field_name)?;
    if args.is_empty() {
        return Ok(Vec::new());
    }

    let capacity = raw_args
        .len()
        .checked_add(args.len())
        .ok_or_else(|| "Script Error: POSIX argument size overflow.".to_string())?;
    let mut rendered = Vec::new();
    rendered
        .try_reserve_exact(capacity)
        .map_err(|_| "Script Error: POSIX arguments are too large.".to_string())?;
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            rendered.push(b' ');
        }
        rendered.extend_from_slice(&quote_posix_argument_bytes(arg)?);
    }
    Ok(rendered)
}

fn render_windows_arguments(raw_args: &[u8], field_name: &str) -> ScriptResult<Vec<u8>> {
    let args = split_windows_arguments(raw_args, field_name)?;
    if args.is_empty() {
        return Ok(Vec::new());
    }

    let capacity = raw_args
        .len()
        .checked_mul(2)
        .and_then(|size| size.checked_add(args.len()))
        .ok_or_else(|| "Script Error: Windows argument size overflow.".to_string())?;
    let mut rendered = Vec::new();
    rendered
        .try_reserve_exact(capacity)
        .map_err(|_| "Script Error: Windows arguments are too large.".to_string())?;
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            rendered.push(b' ');
        }
        rendered.extend_from_slice(&quote_windows_argument_bytes_for_cmd(arg, field_name)?);
    }
    Ok(rendered)
}

fn resolve_placeholder(
    index: usize,
    first_filename: &[u8],
    user_args: &UserArguments,
) -> ScriptResult<Vec<u8>> {
    match index {
        0 => {
            validate_script_input(first_filename, "Archive filename")?;
            quote_posix_argument_bytes(&make_posix_command_path_bytes(first_filename)?)
        }
        1 => {
            validate_script_input(first_filename, "Archive filename")?;
            validate_windows_script_ascii(first_filename, "Archive filename")?;
            // quote_windows_argument_bytes_for_cmd rejects literal double quotes
            // internally with the same "Archive filename" field name, so the converted
            // path is validated there — no separate pre-check needed.
            quote_windows_argument_bytes_for_cmd(
                &make_windows_command_path_bytes(first_filename)?,
                "Archive filename",
            )
        }
        2 => {
            validate_script_input(&user_args.linux_args, "Linux arguments")?;
            render_posix_arguments(&user_args.linux_args, "Linux arguments")
        }
        3 => {
            validate_script_input(&user_args.windows_args, "Windows arguments")?;
            validate_windows_script_ascii(&user_args.windows_args, "Windows arguments")?;
            render_windows_arguments(&user_args.windows_args, "Windows arguments")
        }
        _ => Err("Script Error: Unknown placeholder token in extraction script template.".to_string()),
    }
}

fn build_script_text(
    file_type: FileType,
    first_filename: &[u8],
    user_args: &UserArguments,
) -> ScriptResult<Vec<u8>> {
    let segments = collect_template_segments(get_script_spec(file_type));
    let mut cache: [Option<Vec<u8>>; 4] = [None, None, None, None];

    let mut rendered = Vec::new();
    rendered
        .try_reserve(segments.total_len().saturating_add(256))
        .map_err(|_| "Script Error: Extraction script is too large.".to_string())?;

    // Single pass over static template segments only: replacement values are
    // lazily computed once on first use, appended verbatim, and never rescanned,
    // so user input cannot form a placeholder.
    for &segment in segments.as_slice() {
        let segment_bytes = segment.as_bytes();
        let mut position = 0usize;
        while position < segment_bytes.len() {
            match segment_bytes[position..]
                .windows(2)
                .position(|window| window == b"{{")
            {
                None => {
                    rendered.extend_from_slice(&segment_bytes[position..]);
                    break;
                }
                Some(rel_marker) => {
                    let marker = position + rel_marker;
                    rendered.extend_from_slice(&segment_bytes[position..marker]);

                    let rest = &segment_bytes[marker..];
                    let Some((idx, token)) = PLACEHOLDER_TOKENS
                        .iter()
                        .enumerate()
                        .find(|(_, token)| rest.starts_with(token.as_bytes()))
                    else {
                        return Err(
                            "Script Error: Unknown placeholder token in extraction script template."
                                .to_string(),
                        );
                    };

                    if cache[idx].is_none() {
                        cache[idx] = Some(resolve_placeholder(idx, first_filename, user_args)?);
                    }
                    rendered.extend_from_slice(cache[idx].as_deref().unwrap_or_default());
                    position = marker + token.len();
                }
            }
        }
    }
    Ok(rendered)
}

fn update_be_u32(data: &mut [u8], index: usize, value: usize) -> ScriptResult<()> {
    if value > u32::MAX as usize {
        return Err("Script Error: Value exceeds 32-bit range.".to_string());
    }
    if index > data.len() || 4 > (data.len() - index) {
        return Err("Script Error: Index out of bounds while writing 32-bit value.".to_string());
    }

    let value = value as u32;
    data[index..index + 4].copy_from_slice(&value.to_be_bytes());
    Ok(())
}

pub fn build_extraction_script(
    file_type: FileType,
    first_filename: impl AsRef<[u8]>,
    user_args: &UserArguments,
) -> ScriptResult<Vec<u8>> {
    const SCRIPT_INDEX: usize = 0x16;
    const ICCP_CHUNK_NAME_INDEX: usize = 0x04;
    const ICCP_CHUNK_NAME_LENGTH: usize = 4;
    const ICCP_CRC_INDEX_DIFF: usize = 8;
    const { assert!(MAX_SCRIPT_SIZE < 0x0A00) };

    let mut script_vec = vec![
        0x00, 0x00, 0x00, 0x00, 0x69, 0x43, 0x43, 0x50, 0x44, 0x56, 0x5A, 0x49, 0x50, 0x5F, 0x5F,
        0x00, 0x00, 0x0D, 0x52, 0x45, 0x4D, 0x3B, 0x0D, 0x0A, 0x00, 0x00, 0x00, 0x00,
    ];
    script_vec.reserve(script_vec.len() + MAX_SCRIPT_SIZE);

    let script_text = build_script_text(file_type, first_filename.as_ref(), user_args)?;
    script_vec.splice(SCRIPT_INDEX..SCRIPT_INDEX, script_text);

    let mut chunk_data_size = script_vec
        .len()
        .checked_sub(CHUNK_OVERHEAD)
        .ok_or_else(|| "Script Error: Invalid chunk size.".to_string())?;
    update_be_u32(&mut script_vec, 0, chunk_data_size)?;
    if chunk_data_size > MAX_SCRIPT_SIZE {
        return Err("Script Size Error: Extraction script exceeds size limit.".to_string());
    }

    const PAD: &[u8] = b".";
    const PAD_OFFSET: usize = 8;
    const MAX_PAD_ATTEMPTS: usize = 32;

    let mut pad_attempts = 0usize;
    while script_vec[..4]
        .iter()
        .copied()
        .any(is_linux_problem_metacharacter)
    {
        pad_attempts += 1;
        if pad_attempts > MAX_PAD_ATTEMPTS {
            return Err("Script Error: Could not make iCCP chunk length Linux-safe.".to_string());
        }

        let pad_index = chunk_data_size + PAD_OFFSET;
        script_vec.splice(pad_index..pad_index, PAD.iter().copied());
        chunk_data_size = script_vec
            .len()
            .checked_sub(CHUNK_OVERHEAD)
            .ok_or_else(|| "Script Error: Invalid chunk size.".to_string())?;
        update_be_u32(&mut script_vec, 0, chunk_data_size)?;
    }

    if chunk_data_size > MAX_SCRIPT_SIZE {
        return Err("Script Size Error: Extraction script exceeds size limit.".to_string());
    }

    let iccp_chunk_length = chunk_data_size + ICCP_CHUNK_NAME_LENGTH;
    let crc_start = ICCP_CHUNK_NAME_INDEX;
    let crc_end = crc_start + iccp_chunk_length;
    if crc_end > script_vec.len() {
        return Err("Script Error: Invalid CRC range.".to_string());
    }

    let mut hasher = Hasher::new();
    hasher.update(&script_vec[crc_start..crc_end]);
    let crc = hasher.finalize();

    let crc_index = chunk_data_size + ICCP_CRC_INDEX_DIFF;
    update_be_u32(&mut script_vec, crc_index, crc as usize)?;
    Ok(script_vec)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod review_tests;
