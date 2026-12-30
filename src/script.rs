use crate::binary_utils::{ByteOrder, CHUNK_OVERHEAD, is_linux_problem_metacharacter, write_value_at};
use crate::types::{FileType, UserArguments};

pub type ScriptResult<T> = Result<T, String>;

// iCCP data; X-Twitter keeps an iCCP chunk only up to 10 KB.
const MAX_SCRIPT_SIZE: usize = 2500;
const CRLF: &str = "\r\n";

const PLACEHOLDER_TOKENS: [&str; 4] = [
    "{{LINUX_FILENAME_ARG}}",
    "{{WINDOWS_FILENAME_ARG}}",
    "{{LINUX_ARGS}}",
    "{{WINDOWS_ARGS}}",
];

// Shared Linux and Windows extraction fragments (verbatim parity with C++).
const LINUX_ITEM_ASSIGN: &str = r#"ITEM={{LINUX_FILENAME_ARG}};"#;
const LINUX_EXTRACT_SETUP: &str = r#"SELF=${0##*/};DIR=${SELF%.*};case $DIR in ''|.|..|"$SELF")DIR=${SELF}_files;;esac;PATH_DIR=./$DIR;"#;
const LINUX_NUL_ASSIGN: &str = r#"NUL=/dev/null;"#;
const LINUX_EXTRACT: &str = r#"clear 2>/dev/null;mkdir -m 700 -- "$PATH_DIR"||exit;{ S=/proc/self/fd/3;[ -e "$S" ]||case $0 in -*)S=./$0;;*)S=$0;;esac;UNZIP= UNZIPOPT= unzip -qoV -d "$PATH_DIR" -- "$S";} 3<"$0"||{ E=$?;rmdir -- "$PATH_DIR" 2>/dev/null||printf '%s\n' "pdvzip: extraction failed; partial files remain in $PATH_DIR. Remove it before retrying." >&2;exit $E;};chmod -R u+rX -- "$PATH_DIR"||exit;[ -e "$PATH_DIR/$SELF" ]||[ -L "$PATH_DIR/$SELF" ]||mv -nT -- "$0" "$PATH_DIR/$SELF"||exit;cd "$PATH_DIR"||exit;"#;
const LINUX_HASH: &str = r#"hash -r;"#;

const WINDOWS_BASE: &str = concat!(
    r#"@echo off&setlocal EnableExtensions DisableDelayedExpansion&set "NoDefaultCurrentDirectoryInExePath=1"&set "ERRORLEVEL="&set "S=%SystemRoot%\System32"&cls"#, "\r\n",
);
const WINDOWS_APP_INIT: &str = "set \"APP=\"\r\n";
const WINDOWS_EXTRACT: &str = concat!(
    r#"set "DIR=%~n0""#, "\r\n",
    r#"mkdir ".\%DIR%"||exit /b"#, "\r\n",
    r#"cd ".\%DIR%"||exit /b"#, "\r\n",
    r#"for %%I in (".\%~n0.png") do set "PDVZIP_RESTORE_TARGET=%%~fI""#, "\r\n",
    r#""%S%\tar.exe" -xf "%~dpnx0""#, "\r\n",
    r#"if "%ERRORLEVEL%"=="0" goto :PDVZIP_EXTRACTED"#, "\r\n",
    r#"set "STATUS=%ERRORLEVEL%""#, "\r\n",
    r#"cd .."#, "\r\n",
    r#"rmdir ".\%DIR%" 2>nul"#, "\r\n",
    r#"if exist ".\%DIR%\" >&2 echo pdvzip: extraction failed; partial files remain in the extraction folder. Remove it before retrying."#, "\r\n",
    r#"exit /b %STATUS%"#, "\r\n",
    r#":PDVZIP_EXTRACTED"#, "\r\n",
);
const WINDOWS_RESTORE: &str = concat!(
    r#":PDVZIP_RESTORE"#, "\r\n",
    r#"if exist "%PDVZIP_RESTORE_TARGET%" (>&2 echo pdvzip: PNG restore target already exists.&exit /b 1)"#, "\r\n",
    r#"move /-Y "%~f0" "%PDVZIP_RESTORE_TARGET%" <nul >nul&if errorlevel 1 ((goto) 2>nul&"%ComSpec%" /d /c exit 1) else ((goto) 2>nul&"%ComSpec%" /d /c exit %STATUS%)"#, "\r\n",
);
const WINDOWS_JAR_RESTORE: &str = concat!(
    r#":PDVZIP_RESTORE"#, "\r\n",
    r#"if exist "%~dpn0.png" (>&2 echo pdvzip: PNG restore target already exists.&exit /b 1)"#, "\r\n",
    r#"ren "%~f0" "%~n0.png" >nul&if errorlevel 1 ((goto) 2>nul&"%ComSpec%" /d /c exit 1) else ((goto) 2>nul&"%ComSpec%" /d /c exit %STATUS%)"#, "\r\n",
);

const LINUX_RUN_EXECUTABLE_BODY: &str = r#"chmod u+x -- "$ITEM"||exit;"$ITEM" {{LINUX_ARGS}};exit;"#;
const LINUX_XDG_OPEN_BODY: &str = r#"if command -v xdg-open >/dev/null 2>&1;then clear 2>/dev/null;xdg-open "$ITEM" >/dev/null 2>&1;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required launcher xdg-open was not found.' >&2;exit 127;fi;exit;"#;
const WINDOWS_START_ITEM_BODY: &str = concat!(r#"start "" {{WINDOWS_FILENAME_ARG}}"#, "\r\n", r#"set "STATUS=%ERRORLEVEL%""#, "\r\n");

#[derive(Clone, Copy, PartialEq)]
enum LinuxMode { ExtractItemNulHash, ExtractItemHash, ExtractItem, ExtractNoItem, Jar }

#[derive(Clone, Copy, PartialEq)]
enum WindowsMode { Standard, Powershell, Jar }

#[derive(Clone, Copy)]
struct ScriptSpec {
    linux_mode: LinuxMode,
    linux_body: &'static str,
    windows_mode: WindowsMode,
    windows_body: &'static str,
}

const fn spec(
    linux_mode: LinuxMode,
    linux_body: &'static str,
    windows_mode: WindowsMode,
    windows_body: &'static str,
) -> ScriptSpec {
    ScriptSpec { linux_mode, linux_body, windows_mode, windows_body }
}

const fn get_script_spec(file_type: FileType) -> ScriptSpec {
    use LinuxMode as L;
    use WindowsMode as W;
    match file_type {
        FileType::VideoAudio => spec(
            L::ExtractItemNulHash,
            r#"if command -v mpv >$NUL 2>&1;then clear 2>$NUL;mpv --quiet --geometry=50%:50% "$ITEM" >$NUL 2>&1;elif command -v vlc >$NUL 2>&1;then clear 2>$NUL;vlc --play-and-exit --no-video-title-show "$ITEM" >$NUL 2>&1;elif command -v firefox >$NUL 2>&1;then clear 2>$NUL;firefox "$ITEM" >$NUL 2>&1;else clear 2>$NUL;printf '%s\n' 'pdvzip: no supported media player (mpv, vlc, firefox) was found.' >&2;exit 127;fi;exit;"#,
            W::Standard,
            WINDOWS_START_ITEM_BODY,
        ),
        FileType::Pdf => spec(
            L::ExtractItemHash,
            r#"if command -v evince >/dev/null 2>&1;then clear 2>/dev/null;evince "$ITEM" >/dev/null 2>&1;elif command -v firefox >/dev/null 2>&1;then clear 2>/dev/null;firefox "$ITEM" >/dev/null 2>&1;else clear 2>/dev/null;printf '%s\n' 'pdvzip: no supported PDF viewer (evince, firefox) was found.' >&2;exit 127;fi;exit;"#,
            W::Standard,
            WINDOWS_START_ITEM_BODY,
        ),
        FileType::Python => spec(
            L::ExtractItemHash,
            r#"if command -v python3 >/dev/null 2>&1;then clear 2>/dev/null;python3 "$ITEM" {{LINUX_ARGS}};exit;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required runtime python3 was not found.' >&2;exit 127;fi;"#,
            W::Standard,
            concat!(
                r#""%S%\where.exe" $PATH:python3.exe >nul 2>&1"#, "\r\n",
                r#"if not "%ERRORLEVEL%"=="0" (>&2 echo pdvzip: required runtime python3 was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#, "\r\n",
                r#"python3.exe {{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#, "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#, "\r\n",
            ),
        ),
        FileType::Javascript => spec(
            L::ExtractItemHash,
            r#"if command -v node >/dev/null 2>&1;then clear 2>/dev/null;node "$ITEM" {{LINUX_ARGS}};exit;else clear 2>/dev/null;printf '%s\n' 'pdvzip: Node.js is required to run this script.' >&2;exit 127;fi;"#,
            W::Standard,
            concat!(
                r#""%S%\where.exe" $PATH:node.exe >nul 2>&1"#, "\r\n",
                r#"if not "%ERRORLEVEL%"=="0" (>&2 echo pdvzip: Node.js is required to run this script.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#, "\r\n",
                r#"node.exe {{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#, "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#, "\r\n",
            ),
        ),
        FileType::Powershell => spec(
            L::ExtractItemHash,
            r#"if command -v pwsh >/dev/null 2>&1;then clear 2>/dev/null;pwsh -File "$ITEM" {{LINUX_ARGS}};exit;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required runtime pwsh was not found.' >&2;exit 127;fi;"#,
            W::Powershell,
            concat!(
                r#""%S%\where.exe" $PATH:pwsh.exe >nul 2>&1&&set "APP=pwsh.exe""#, "\r\n",
                r#"if not defined APP ("%S%\where.exe" $PATH:powershell.exe >nul 2>&1&&set "APP=powershell.exe")"#, "\r\n",
                r#"if not defined APP (>&2 echo pdvzip: required PowerShell runtime was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#, "\r\n",
                r#"%APP% -ExecutionPolicy Bypass -File {{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#, "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#, "\r\n",
            ),
        ),
        FileType::BashShell => spec(
            L::ExtractItem,
            LINUX_RUN_EXECUTABLE_BODY,
            W::Standard,
            concat!(r#"{{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#, "\r\n", r#"set "STATUS=%ERRORLEVEL%""#, "\r\n", "cls\r\n"),
        ),
        FileType::WindowsExecutable => spec(
            L::ExtractNoItem,
            r#"clear 2>/dev/null;exit 0;"#,
            W::Standard,
            concat!(r#"{{WINDOWS_FILENAME_ARG}} {{WINDOWS_ARGS}}"#, "\r\n", r#"set "STATUS=%ERRORLEVEL%""#, "\r\n", "echo.\r\n"),
        ),
        FileType::Folder => spec(
            L::ExtractItemHash,
            LINUX_XDG_OPEN_BODY,
            W::Standard,
            concat!(r#"start "" {{WINDOWS_FILENAME_ARG}}"#, "\r\n", r#"set "STATUS=%ERRORLEVEL%""#, "\r\n", "cls\r\n"),
        ),
        FileType::LinuxExecutable => spec(
            L::ExtractItem,
            LINUX_RUN_EXECUTABLE_BODY,
            W::Standard,
            concat!("cls\r\n", r#"set "STATUS=0""#, "\r\n"),
        ),
        FileType::Jar => spec(
            L::Jar,
            r#"clear 2>/dev/null;hash -r;if command -v java >/dev/null 2>&1;then clear 2>/dev/null;case $0 in [-@]*)J=./$0;;*)J=$0;;esac;java -jar "$J" {{LINUX_ARGS}};exit;else clear 2>/dev/null;printf '%s\n' 'pdvzip: required runtime java was not found.' >&2;exit 127;fi;"#,
            W::Jar,
            concat!(
                r#""%S%\where.exe" $PATH:java.exe >nul 2>&1"#, "\r\n",
                r#"if not "%ERRORLEVEL%"=="0" (>&2 echo pdvzip: required runtime java was not found.&set "STATUS=127"&goto :PDVZIP_RESTORE)"#, "\r\n",
                r#"java.exe -jar "%~dpnx0" {{WINDOWS_ARGS}}"#, "\r\n",
                r#"set "STATUS=%ERRORLEVEL%""#, "\r\n",
            ),
        ),
        FileType::UnknownFileType => spec(
            L::ExtractItemHash,
            LINUX_XDG_OPEN_BODY,
            W::Standard,
            concat!(r#"start "" {{WINDOWS_FILENAME_ARG}}"#, "\r\n", r#"set "STATUS=%ERRORLEVEL%""#, "\r\n", "echo.\r\n"),
        ),
    }
}

fn collect_template_segments(spec: ScriptSpec) -> ([&'static str; 12], usize) {
    let mut parts = [""; 12];
    let mut n = 0usize;
    let mut push = |s: &'static str| {
        parts[n] = s;
        n += 1;
    };
    if spec.linux_mode != LinuxMode::Jar {
        if spec.linux_mode != LinuxMode::ExtractNoItem {
            push(LINUX_ITEM_ASSIGN);
        }
        push(LINUX_EXTRACT_SETUP);
        if spec.linux_mode == LinuxMode::ExtractItemNulHash {
            push(LINUX_NUL_ASSIGN);
        }
        push(LINUX_EXTRACT);
        if matches!(spec.linux_mode, LinuxMode::ExtractItemNulHash | LinuxMode::ExtractItemHash) {
            push(LINUX_HASH);
        }
    }
    push(spec.linux_body);
    push(CRLF);
    push(WINDOWS_BASE);
    if spec.windows_mode == WindowsMode::Powershell {
        push(WINDOWS_APP_INIT);
    }
    if spec.windows_mode != WindowsMode::Jar {
        push(WINDOWS_EXTRACT);
    }
    push(spec.windows_body);
    push(if spec.windows_mode == WindowsMode::Jar { WINDOWS_JAR_RESTORE } else { WINDOWS_RESTORE });
    (parts, n)
}

fn reserve_vec(capacity: usize, err: &str) -> ScriptResult<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(capacity).map_err(|_| err.to_string())?;
    Ok(out)
}

fn validate_script_input(value: &[u8], field_name: &str) -> ScriptResult<()> {
    if value.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(format!("Arguments Error: {field_name} contains unsupported control characters."));
    }
    Ok(())
}

fn validate_windows_script_ascii(value: &[u8], field_name: &str) -> ScriptResult<()> {
    if !value.is_ascii() {
        return Err(format!(
            "Arguments Error: {field_name} must contain ASCII characters only \
             (Windows CMD decodes batch scripts in the active OEM code page)."
        ));
    }
    Ok(())
}

fn make_posix_command_path_bytes(path: &[u8]) -> ScriptResult<Vec<u8>> {
    if path.is_empty() {
        return Err("Script Error: Archive filename is empty.".into());
    }
    let mut out = reserve_vec(path.len().saturating_add(2), "Script Error: Archive filename is too large.")?;
    out.extend_from_slice(b"./");
    out.extend_from_slice(path);
    Ok(out)
}

fn make_windows_command_path_bytes(mut path: &[u8]) -> ScriptResult<Vec<u8>> {
    if path.is_empty() {
        return Err("Script Error: Archive filename is empty.".into());
    }
    while path.len() > 1 && path.last() == Some(&b'/') {
        path = &path[..path.len() - 1];
    }
    let mut out = reserve_vec(path.len().saturating_add(2), "Script Error: Archive filename is too large.")?;
    out.extend_from_slice(b".\\");
    out.extend(path.iter().map(|&b| if b == b'/' { b'\\' } else { b }));
    Ok(out)
}

#[cfg(test)]
fn make_posix_command_path(path: &str) -> ScriptResult<String> {
    if path.is_empty() {
        return Err("Script Error: Archive filename is empty.".into());
    }
    Ok(format!("./{path}"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuoteState { None, Single, Double }

fn split_posix_arguments(input: &[u8], field_name: &str) -> ScriptResult<Vec<Vec<u8>>> {
    let mut args = Vec::new();
    let mut current = Vec::new();
    let mut state = QuoteState::None;
    let mut escaped = false;
    let mut started = false;

    for &b in input {
        if state == QuoteState::Single {
            if b == b'\'' { state = QuoteState::None; } else { current.push(b); }
            started = true;
        } else if escaped {
            if state == QuoteState::Double && !matches!(b, b'$' | b'`' | b'"' | b'\\') {
                current.push(b'\\');
            }
            current.push(b);
            escaped = false;
            started = true;
        } else if state == QuoteState::Double {
            match b {
                b'"' => state = QuoteState::None,
                b'\\' => escaped = true,
                _ => current.push(b),
            }
            started = true;
        } else if b.is_ascii_whitespace() {
            if started {
                args.push(std::mem::take(&mut current));
                started = false;
            }
        } else {
            match b {
                b'\\' => escaped = true,
                b'\'' => state = QuoteState::Single,
                b'"' => state = QuoteState::Double,
                _ => current.push(b),
            }
            started = true;
        }
    }

    if escaped {
        return Err(format!("Arguments Error: {field_name} end with an unfinished escape sequence."));
    }
    if state != QuoteState::None {
        return Err(format!("Arguments Error: {field_name} contain unmatched quotes."));
    }
    if started {
        args.push(current);
    }
    Ok(args)
}

fn split_windows_arguments(input: &[u8], field_name: &str) -> ScriptResult<Vec<Vec<u8>>> {
    let mut args = Vec::new();
    let mut i = 0usize;
    while i < input.len() {
        while i < input.len() && input[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= input.len() {
            break;
        }
        let mut current = Vec::new();
        let mut in_quotes = false;
        let mut backslashes = 0usize;
        while i < input.len() {
            let ch = input[i];
            if ch == b'\\' {
                backslashes += 1;
                i += 1;
                continue;
            }
            if ch == b'"' {
                current.extend(std::iter::repeat_n(b'\\', backslashes / 2));
                let even = backslashes % 2 == 0;
                backslashes = 0;
                if even {
                    if in_quotes && i + 1 < input.len() && input[i + 1] == b'"' {
                        current.push(b'"');
                        i += 2;
                    } else {
                        in_quotes = !in_quotes;
                        i += 1;
                    }
                } else {
                    current.push(b'"');
                    i += 1;
                }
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
            return Err(format!("Arguments Error: {field_name} contain unmatched double quotes."));
        }
        args.push(current);
    }
    Ok(args)
}

// Close/reopen quotes after '%' so CMD scanning the REM line never sees "%~".
fn quote_posix_argument_bytes(arg: &[u8]) -> ScriptResult<Vec<u8>> {
    let extra = arg.iter().filter(|&&b| matches!(b, b'\'' | b'%')).count();
    let cap = arg
        .len()
        .checked_add(extra.saturating_mul(3))
        .and_then(|n| n.checked_add(2))
        .ok_or_else(|| "Script Error: POSIX argument size overflow.".to_string())?;
    let mut out = reserve_vec(cap, "Script Error: POSIX argument is too large.")?;
    out.push(b'\'');
    for &b in arg {
        match b {
            b'\'' => out.extend_from_slice(b"'\\''"),
            b'%' => out.extend_from_slice(b"%''"),
            _ => out.push(b),
        }
    }
    out.push(b'\'');
    Ok(out)
}

fn quote_windows_argument_bytes_for_cmd(arg: &[u8], field_name: &str) -> ScriptResult<Vec<u8>> {
    if arg.contains(&b'"') {
        return Err(format!(
            "Script Error: {field_name} contains a literal double quote, which cannot be safely embedded in a Windows command."
        ));
    }
    validate_windows_script_ascii(arg, field_name)?;

    let cap = arg
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(2))
        .ok_or_else(|| "Script Error: Windows argument size overflow.".to_string())?;
    let mut out = reserve_vec(cap, "Script Error: Windows argument is too large.")?;
    out.push(b'"');
    let mut backslashes = 0usize;
    for &b in arg {
        if b == b'\\' {
            backslashes += 1;
            continue;
        }
        out.extend(std::iter::repeat_n(b'\\', backslashes));
        backslashes = 0;
        if b == b'%' { out.extend_from_slice(b"%%"); } else { out.push(b); }
    }
    out.extend(std::iter::repeat_n(b'\\', backslashes.saturating_mul(2)));
    out.push(b'"');
    Ok(out)
}

fn render_joined_args(
    args: Vec<Vec<u8>>,
    cap: usize,
    overflow_err: &str,
    mut quote: impl FnMut(&[u8]) -> ScriptResult<Vec<u8>>,
) -> ScriptResult<Vec<u8>> {
    if args.is_empty() {
        return Ok(Vec::new());
    }
    let mut rendered = reserve_vec(cap, overflow_err)?;
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            rendered.push(b' ');
        }
        rendered.extend_from_slice(&quote(arg)?);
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
            quote_windows_argument_bytes_for_cmd(
                &make_windows_command_path_bytes(first_filename)?,
                "Archive filename",
            )
        }
        2 => {
            validate_script_input(&user_args.linux_args, "Linux arguments")?;
            let args = split_posix_arguments(&user_args.linux_args, "Linux arguments")?;
            let cap = user_args
                .linux_args
                .len()
                .checked_add(args.len())
                .ok_or_else(|| "Script Error: POSIX argument size overflow.".to_string())?;
            render_joined_args(args, cap, "Script Error: POSIX arguments are too large.", quote_posix_argument_bytes)
        }
        3 => {
            validate_script_input(&user_args.windows_args, "Windows arguments")?;
            validate_windows_script_ascii(&user_args.windows_args, "Windows arguments")?;
            let args = split_windows_arguments(&user_args.windows_args, "Windows arguments")?;
            let cap = user_args
                .windows_args
                .len()
                .checked_mul(2)
                .and_then(|n| n.checked_add(args.len()))
                .ok_or_else(|| "Script Error: Windows argument size overflow.".to_string())?;
            render_joined_args(args, cap, "Script Error: Windows arguments are too large.", |a| {
                quote_windows_argument_bytes_for_cmd(a, "Windows arguments")
            })
        }
        _ => Err("Script Error: Unknown placeholder token in extraction script template.".into()),
    }
}

fn build_script_text(
    file_type: FileType,
    first_filename: &[u8],
    user_args: &UserArguments,
) -> ScriptResult<Vec<u8>> {
    let (parts, count) = collect_template_segments(get_script_spec(file_type));
    let segments = &parts[..count];
    let total_len: usize = segments.iter().map(|s| s.len()).sum();
    let mut cache: [Option<Vec<u8>>; 4] = [None, None, None, None];
    let mut rendered = Vec::new();
    rendered
        .try_reserve(total_len.saturating_add(256))
        .map_err(|_| "Script Error: Extraction script is too large.".to_string())?;

    // Single pass over static template segments only; user input is never rescanned.
    for &segment in segments {
        let bytes = segment.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let Some(rel) = bytes[pos..].windows(2).position(|w| w == b"{{") else {
                rendered.extend_from_slice(&bytes[pos..]);
                break;
            };
            let marker = pos + rel;
            rendered.extend_from_slice(&bytes[pos..marker]);
            let rest = &bytes[marker..];
            let Some((idx, token)) = PLACEHOLDER_TOKENS
                .iter()
                .enumerate()
                .find(|(_, t)| rest.starts_with(t.as_bytes()))
            else {
                return Err("Script Error: Unknown placeholder token in extraction script template.".into());
            };
            if cache[idx].is_none() {
                cache[idx] = Some(resolve_placeholder(idx, first_filename, user_args)?);
            }
            rendered.extend_from_slice(cache[idx].as_deref().unwrap_or_default());
            pos = marker + token.len();
        }
    }
    Ok(rendered)
}

fn write_be_u32(data: &mut [u8], index: usize, value: usize) -> ScriptResult<()> {
    write_value_at(data, index, value, 4, ByteOrder::Big).map_err(|e| format!("Script Error: {e}"))
}

pub fn build_extraction_script(
    file_type: FileType,
    first_filename: impl AsRef<[u8]>,
    user_args: &UserArguments,
) -> ScriptResult<Vec<u8>> {
    const SCRIPT_INDEX: usize = 0x16;
    const { assert!(MAX_SCRIPT_SIZE < 0x0A00) };

    let mut script_vec = vec![
        0x00, 0x00, 0x00, 0x00, b'i', b'C', b'C', b'P', b'D', b'V', b'Z', b'I', b'P', b'_', b'_',
        0x00, 0x00, 0x0D, b'R', b'E', b'M', b';', 0x0D, 0x0A, 0x00, 0x00, 0x00, 0x00,
    ];
    script_vec.reserve(script_vec.len() + MAX_SCRIPT_SIZE);

    let script_text = build_script_text(file_type, first_filename.as_ref(), user_args)?;
    script_vec.splice(SCRIPT_INDEX..SCRIPT_INDEX, script_text);

    let mut data_size = script_vec
        .len()
        .checked_sub(CHUNK_OVERHEAD)
        .ok_or_else(|| "Script Error: Invalid chunk size.".to_string())?;
    write_be_u32(&mut script_vec, 0, data_size)?;
    if data_size > MAX_SCRIPT_SIZE {
        return Err("Script Size Error: Extraction script exceeds size limit.".into());
    }

    let mut pad_attempts = 0usize;
    while script_vec[..4].iter().copied().any(is_linux_problem_metacharacter) {
        pad_attempts += 1;
        if pad_attempts > 32 {
            return Err("Script Error: Could not make iCCP chunk length Linux-safe.".into());
        }
        script_vec.insert(data_size + 8, b'.');
        data_size += 1;
        write_be_u32(&mut script_vec, 0, data_size)?;
    }
    if data_size > MAX_SCRIPT_SIZE {
        return Err("Script Size Error: Extraction script exceeds size limit.".into());
    }

    let crc = crc32fast::hash(&script_vec[4..8 + data_size]);
    write_be_u32(&mut script_vec, data_size + 8, crc as usize)?;
    Ok(script_vec)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod review_tests;
