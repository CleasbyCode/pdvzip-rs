use crate::binary_utils::is_linux_problem_metacharacter;
use crate::types::{FileType, UserArguments};
use crc32fast::Hasher;

pub type ScriptResult<T> = Result<T, String>;

const CHUNK_FIELDS_COMBINED_LENGTH: usize = 12;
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
const LINUX_EXTRACT: &str = r#"clear 2>/dev/null;mkdir -m 700 -- "$PATH_DIR"||exit;{ S=/proc/self/fd/3;[ -e $S ]||case $0 in -*)S=./$0;;*)S=$0;;esac;UNZIP= UNZIPOPT= unzip -qoV -d "$PATH_DIR" -- "$S";} 3<"$0"||{ E=$?;rmdir -- "$PATH_DIR" 2>/dev/null||printf '%s\n' "pdvzip: extraction failed; partial files remain in $PATH_DIR. Remove it before retrying." >&2;exit $E;};[ -e "$PATH_DIR/$SELF" ]||[ -L "$PATH_DIR/$SELF" ]||mv -nT -- "$0" "$PATH_DIR/$SELF"||exit;cd "$PATH_DIR"||exit;"#;
const LINUX_HASH: &str = r#"hash -r;"#;

// NoDefaultCurrentDirectoryInExePath stops CMD from running a program of the
// same name in the current directory (Downloads, or the extracted archive)
// ahead of the real tar, where or runtime. Set inside setlocal, so it does not
// outlive the script. Archive members are launched by explicit .\ paths, which
// it does not affect.
// where.exe has its own current-directory search, so the runtime checks use
// where $PATH:<name> to look only in PATH, as CMD now does when running it.
const WINDOWS_BASE: &str = concat!(
    r#"#&cls&@echo off&setlocal EnableExtensions DisableDelayedExpansion"#,
    "\r\n",
    r#"set "ERRORLEVEL=""#,
    "\r\n",
    r#"set "NoDefaultCurrentDirectoryInExePath=1""#,
    "\r\n",
);
const WINDOWS_APP_INIT: &str = "set \"APP=\"\r\n";
const WINDOWS_EXTRACT: &str = concat!(
    r#"set "DIR=%~n0""#,
    "\r\n",
    r#"mkdir ".\%DIR%"||exit /b"#,
    "\r\n",
    r#"cd ".\%DIR%"||exit /b"#,
    "\r\n",
    r#"for %%I in (".\%~n0.png") do set "PDVZIP_RESTORE_TARGET=%%~fI""#,
    "\r\n",
    r#"cls&tar -xf "%~dpnx0""#,
    "\r\n",
    r#"if not errorlevel 1 goto :PDVZIP_EXTRACTED"#,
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

const LINUX_RUN_EXECUTABLE_BODY: &str = r#"chmod +x -- "$ITEM"||exit;"$ITEM" {{LINUX_ARGS}};exit;"#;
const LINUX_XDG_OPEN_BODY: &str = r#"if command -v xdg-open >/dev/null 2>&1;then clear 2>/dev/null;xdg-open "$ITEM" >/dev/null 2>&1;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required launcher xdg-open was not found.' >&2;exit 127;fi;exit;"#;
const WINDOWS_START_ITEM_BODY: &str = concat!(
    r#"start "" {{WINDOWS_FILENAME_ARG}}"#,
    "\r\n",
    r#"set "STATUS=%ERRORLEVEL%""#,
    "\r\n",
);

#[derive(Clone, Copy)]
enum LinuxMode {
    ExtractItemNulHash,
    ExtractItemHash,
    ExtractItem,
    ExtractNoItem,
    Jar,
}

#[derive(Clone, Copy)]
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
                r#"where $PATH:python3 >nul 2>&1"#,
                "\r\n",
                r#"if errorlevel 1 (>&2 echo pdvzip: required runtime python3 was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#,
                "\r\n",
                r#"python3 {{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#,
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
                r#"where $PATH:node >nul 2>&1"#,
                "\r\n",
                r#"if errorlevel 1 (>&2 echo pdvzip: Node.js is required to run this script.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#,
                "\r\n",
                r#"node {{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#,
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
                r#"where $PATH:pwsh >nul 2>&1"#,
                "\r\n",
                r#"if not errorlevel 1 set "APP=pwsh""#,
                "\r\n",
                r#"if not defined APP where $PATH:powershell >nul 2>&1"#,
                "\r\n",
                r#"if not defined APP if not errorlevel 1 set "APP=powershell""#,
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
            linux_body: r#"clear 2>/dev/null;hash -r;if command -v java >/dev/null 2>&1;then clear 2>/dev/null;java -jar "$0" {{LINUX_ARGS}};exit;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required runtime java was not found.' >&2;exit 127;fi;"#,
            windows_mode: WindowsMode::Jar,
            windows_body: concat!(
                r#"where $PATH:java >nul 2>&1"#,
                "\r\n",
                r#"if errorlevel 1 (>&2 echo pdvzip: required runtime java was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#,
                "\r\n",
                r#"java -jar "%~dpnx0" {{WINDOWS_ARGS}}"#,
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

    fn contains_token(&self, token: &str) -> bool {
        self.as_slice().iter().any(|part| part.contains(token))
    }

    fn total_len(&self) -> usize {
        self.as_slice().iter().map(|part| part.len()).sum()
    }
}

fn collect_template_segments(spec: ScriptSpec) -> TemplateSegments {
    let mut segments = TemplateSegments::new();
    match spec.linux_mode {
        LinuxMode::ExtractItemNulHash => {
            segments.push(LINUX_ITEM_ASSIGN);
            segments.push(LINUX_EXTRACT_SETUP);
            segments.push(LINUX_NUL_ASSIGN);
            segments.push(LINUX_EXTRACT);
            segments.push(LINUX_HASH);
        }
        LinuxMode::ExtractItemHash => {
            segments.push(LINUX_ITEM_ASSIGN);
            segments.push(LINUX_EXTRACT_SETUP);
            segments.push(LINUX_EXTRACT);
            segments.push(LINUX_HASH);
        }
        LinuxMode::ExtractItem => {
            segments.push(LINUX_ITEM_ASSIGN);
            segments.push(LINUX_EXTRACT_SETUP);
            segments.push(LINUX_EXTRACT);
        }
        LinuxMode::ExtractNoItem => {
            segments.push(LINUX_EXTRACT_SETUP);
            segments.push(LINUX_EXTRACT);
        }
        LinuxMode::Jar => {}
    }
    segments.push(spec.linux_body);
    segments.push(CRLF);
    segments.push(WINDOWS_BASE);
    match spec.windows_mode {
        WindowsMode::Standard => {
            segments.push(WINDOWS_EXTRACT);
            segments.push(spec.windows_body);
            segments.push(WINDOWS_RESTORE);
        }
        WindowsMode::Powershell => {
            segments.push(WINDOWS_APP_INIT);
            segments.push(WINDOWS_EXTRACT);
            segments.push(spec.windows_body);
            segments.push(WINDOWS_RESTORE);
        }
        WindowsMode::Jar => {
            segments.push(spec.windows_body);
            segments.push(WINDOWS_JAR_RESTORE);
        }
    }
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

#[cfg(test)]
fn quote_posix_argument(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn quote_posix_argument_bytes(arg: &[u8]) -> ScriptResult<Vec<u8>> {
    let extra_quotes = arg.iter().filter(|byte| **byte == b'\'').count();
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
        } else {
            output.push(*byte);
        }
    }
    output.push(b'\'');
    Ok(output)
}

#[cfg(test)]
fn quote_windows_argument_for_cmd(arg: &str) -> ScriptResult<String> {
    // A backslash does not escape a quote from cmd.exe's command parser. Keep
    // this encoder's contract deliberately narrow until CMD has a safe literal
    // quote representation for this context.
    reject_windows_command_quotes_bytes(arg.as_bytes(), "Windows command value")?;
    validate_windows_script_ascii(arg.as_bytes(), "Windows command value")?;

    let mut out = String::with_capacity(arg.len() * 2 + 2);
    out.push('"');

    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }

        if backslashes > 0 {
            out.push_str(&"\\".repeat(backslashes));
            backslashes = 0;
        }

        // Prevent percent-expansion in CMD (including inside quoted args).
        if ch == '%' {
            out.push_str("%%");
        } else {
            out.push(ch);
        }
    }

    if backslashes > 0 {
        out.push_str(&"\\".repeat(backslashes * 2));
    }

    out.push('"');
    Ok(out)
}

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

struct PlaceholderReplacement {
    token: &'static str,
    value: Vec<u8>,
}

struct ReplacementTable {
    entries: [PlaceholderReplacement; 4],
    count: usize,
}

impl ReplacementTable {
    fn new() -> Self {
        Self {
            entries: std::array::from_fn(|_| PlaceholderReplacement {
                token: "",
                value: Vec::new(),
            }),
            count: 0,
        }
    }

    fn push(&mut self, token: &'static str, value: Vec<u8>) {
        self.entries[self.count] = PlaceholderReplacement { token, value };
        self.count += 1;
    }

    fn as_slice(&self) -> &[PlaceholderReplacement] {
        &self.entries[..self.count]
    }
}

/// Mirrors C++ `appendRenderedSegment`: scans static template segments for `{{`
/// markers, matches against the known replacement tokens, and substitutes their
/// resolved values. Replacement values are appended verbatim and never
/// rescanned, so user input cannot form a placeholder.
fn append_rendered_segment(
    rendered: &mut Vec<u8>,
    segment: &str,
    replacements: &[PlaceholderReplacement],
) -> ScriptResult<()> {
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

                let mut matched = false;
                for replacement in replacements {
                    let token = replacement.token.as_bytes();
                    if segment_bytes.len() - marker >= token.len()
                        && &segment_bytes[marker..marker + token.len()] == token
                    {
                        rendered.extend_from_slice(&replacement.value);
                        position = marker + token.len();
                        matched = true;
                        break;
                    }
                }

                if !matched {
                    return Err(
                        "Script Error: Unknown placeholder token in extraction script template."
                            .to_string(),
                    );
                }
            }
        }
    }

    Ok(())
}

fn make_placeholder_replacements(
    segments: &TemplateSegments,
    first_filename: &[u8],
    user_args: &UserArguments,
) -> ScriptResult<ReplacementTable> {
    let mut replacements = ReplacementTable::new();

    if segments.contains_token(TOKEN_LINUX_FILENAME_ARG) {
        validate_script_input(first_filename, "Archive filename")?;
        replacements.push(
            TOKEN_LINUX_FILENAME_ARG,
            quote_posix_argument_bytes(&make_posix_command_path_bytes(first_filename)?)?,
        );
    }
    if segments.contains_token(TOKEN_WINDOWS_FILENAME_ARG) {
        validate_script_input(first_filename, "Archive filename")?;
        validate_windows_script_ascii(first_filename, "Archive filename")?;
        // quote_windows_argument_bytes_for_cmd rejects literal double quotes
        // internally with the same "Archive filename" field name, so the converted
        // path is validated there — no separate pre-check needed.
        replacements.push(
            TOKEN_WINDOWS_FILENAME_ARG,
            quote_windows_argument_bytes_for_cmd(
                &make_windows_command_path_bytes(first_filename)?,
                "Archive filename",
            )?,
        );
    }
    if segments.contains_token(TOKEN_LINUX_ARGS) {
        validate_script_input(&user_args.linux_args, "Linux arguments")?;
        replacements.push(
            TOKEN_LINUX_ARGS,
            render_posix_arguments(&user_args.linux_args, "Linux arguments")?,
        );
    }
    if segments.contains_token(TOKEN_WINDOWS_ARGS) {
        validate_script_input(&user_args.windows_args, "Windows arguments")?;
        validate_windows_script_ascii(&user_args.windows_args, "Windows arguments")?;
        replacements.push(
            TOKEN_WINDOWS_ARGS,
            render_windows_arguments(&user_args.windows_args, "Windows arguments")?,
        );
    }

    Ok(replacements)
}

fn build_script_text(
    file_type: FileType,
    first_filename: &[u8],
    user_args: &UserArguments,
) -> ScriptResult<Vec<u8>> {
    let segments = collect_template_segments(get_script_spec(file_type));
    let replacements = make_placeholder_replacements(&segments, first_filename, user_args)?;

    let mut rendered = Vec::new();
    rendered
        .try_reserve(segments.total_len().saturating_add(256))
        .map_err(|_| "Script Error: Extraction script is too large.".to_string())?;
    for &segment in segments.as_slice() {
        append_rendered_segment(&mut rendered, segment, replacements.as_slice())?;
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
        .checked_sub(CHUNK_FIELDS_COMBINED_LENGTH)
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
            .checked_sub(CHUNK_FIELDS_COMBINED_LENGTH)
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
mod tests {
    use super::{MAX_SCRIPT_SIZE, build_extraction_script, build_script_text};
    use super::{make_posix_command_path, quote_posix_argument, quote_windows_argument_for_cmd};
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
        assert_eq!(quote_posix_argument("a'b"), "'a'\\''b'");
        assert_eq!(quote_posix_argument("x y"), "'x y'");
    }

    #[test]
    fn windows_quote_percent_and_bang() {
        assert_eq!(
            quote_windows_argument_for_cmd("a%b").expect("quote"),
            "\"a%%b\""
        );
        assert_eq!(
            quote_windows_argument_for_cmd("a!b").expect("quote"),
            "\"a!b\""
        );
        assert!(quote_windows_argument_for_cmd("safe\"&calc").is_err());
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
            assert!(
                script.contains(
                    "#&cls&@echo off&setlocal EnableExtensions DisableDelayedExpansion\r\n"
                )
            );
            assert!(!script.contains("EnableDelayedExpansion"));
            assert!(script.contains("set \"ERRORLEVEL=\"\r\n"));
            assert!(script.contains("(goto) 2>nul&"));
            // Straight after setlocal, before any command: CMD must not run a
            // where, tar, java or interpreter planted in the current directory.
            assert!(
                script.contains(concat!(
                    "#&cls&@echo off&setlocal EnableExtensions DisableDelayedExpansion\r\n",
                    "set \"ERRORLEVEL=\"\r\n",
                    "set \"NoDefaultCurrentDirectoryInExePath=1\"\r\n",
                )),
                "{filename}"
            );
            assert_eq!(script.matches("NoDefaultCurrentDirectoryInExePath").count(), 1, "{filename}");
            // where.exe searches the current directory itself, so a runtime
            // check must name PATH explicitly.
            assert_eq!(
                script.matches("where ").count(),
                script.matches("where $PATH:").count(),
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
                "cls&tar -xf \"%~dpnx0\"\r\n",
                "if not errorlevel 1 goto :PDVZIP_EXTRACTED\r\n",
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
            r#"java -jar "%~dpnx0" "-u" "john_s" "-a" "42" "-f" "John Smith""#,
            "\r\nset \"STATUS=%ERRORLEVEL%\"\r\n",
            ":PDVZIP_RESTORE\r\n",
            r#"if exist "%~dpn0.png" (>&2 echo pdvzip: PNG restore target already exists.&exit /b 1)"#,
            "\r\n",
            r#"ren "%~f0" "%~n0.png" >nul&if errorlevel 1 ((goto) 2>nul&"%ComSpec%" /d /c exit 1) else ((goto) 2>nul&"%ComSpec%" /d /c exit %STATUS%)"#,
        )));
        assert!(script.contains(
            r#"if errorlevel 1 (>&2 echo pdvzip: required runtime java was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#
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
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn double_quoted_backslashes_follow_posix_rules() {
        for (input, expected) in [
            (
                br#""C:\Users\nick""#.as_slice(),
                br"C:\Users\nick".as_slice(),
            ),
            (br#""\d+\.txt""#, br"\d+\.txt"),
            (br#""\q\ ""#, br"\q\ "),
            (br#""\$\`\"\\""#, br#"$`"\"#),
            (br"'one\two'", br"one\two"),
            (br"one\ two", b"one two"),
            (br#""""#, b""),
        ] {
            assert_eq!(
                split_posix_arguments(input, "test").unwrap(),
                vec![expected.to_vec()]
            );
        }
    }

    #[test]
    fn comment_byte_in_chunk_length_is_padded() {
        for length in 0..256 {
            let args = UserArguments {
                linux_args: vec![b'a'; length],
                ..Default::default()
            };
            let text = build_script_text(FileType::LinuxExecutable, b"runner", &args).unwrap();
            // Profile name, compression marker, and shell prefix/suffix occupy 16 bytes.
            let unpadded_length = text.len() + 16;
            if unpadded_length & 255 != usize::from(b'#') {
                continue;
            }
            let chunk =
                build_extraction_script(FileType::LinuxExecutable, b"runner", &args).unwrap();
            let data_length = u32::from_be_bytes(chunk[..4].try_into().unwrap()) as usize;
            assert_eq!(data_length, unpadded_length + 2);
            assert_eq!(chunk[3], b'%');
            assert!(!is_linux_problem_metacharacter(chunk[3]));
            assert_eq!(data_length + 12, chunk.len());
            assert_eq!(
                crc32fast::hash(&chunk[4..chunk.len() - 4]),
                u32::from_be_bytes(chunk[chunk.len() - 4..].try_into().unwrap())
            );
            return;
        }
        panic!("no comment-byte length fixture found");
    }

    #[test]
    fn chunk_length_byte_avoids_every_problem_byte() {
        // The iCCP length byte that a shell may skim is padded past every
        // problem byte (CMD's CR and Ctrl-Z included), whatever the length.
        for length in 1..=600 {
            let args = UserArguments {
                linux_args: vec![b'a'; length],
                ..Default::default()
            };
            let chunk = build_extraction_script(FileType::Jar, b"program.jar", &args).unwrap();
            assert!(!is_linux_problem_metacharacter(chunk[3]), "argument length {length}");
        }
    }

    #[test]
    fn templates_avoid_bashisms_and_strip_windows_folder_trailing_slash() {
        let cases: [(FileType, &str); 11] = [
            (FileType::VideoAudio, "media.mp4"),
            (FileType::Pdf, "document.pdf"),
            (FileType::Python, "script.py"),
            (FileType::Javascript, "app.js"),
            (FileType::Powershell, "script.ps1"),
            (FileType::BashShell, "script.sh"),
            (FileType::WindowsExecutable, "program.exe"),
            (FileType::Folder, "docs/"),
            (FileType::LinuxExecutable, "program"),
            (FileType::Jar, "META-INF/MANIFEST.MF"),
            (FileType::UnknownFileType, "data.bin"),
        ];
        for (file_type, filename) in cases {
            let text = String::from_utf8(
                build_script_text(file_type, filename.as_bytes(), &UserArguments::default())
                    .unwrap(),
            )
            .unwrap();
            assert!(!text.contains("${0/#"), "{file_type:?} contains bash substitution");
            assert!(!text.contains("&>"), "{file_type:?} contains bash &> redirection");
        }
        let folder_text = String::from_utf8(
            build_script_text(FileType::Folder, b"docs/", &UserArguments::default()).unwrap(),
        )
        .unwrap();
        assert!(folder_text.contains(r#"start "" ".\docs""#), "{folder_text}");
        assert!(!folder_text.contains(r#"".\docs\\""#), "{folder_text}");
    }
}
