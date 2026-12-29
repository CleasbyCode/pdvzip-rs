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
fn percent_is_neutral_in_linux_script() {
    let args = UserArguments {
        linux_args: b"%~q '%PATH%' 50%".to_vec(),
        windows_args: b"%PATH%".to_vec(),
    };
    let text = build_script_text(FileType::Python, b"a%~z.py", &args).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("ITEM='./a%''~z.py';"), "{text}");
    assert!(
        text.contains("python3 \"$ITEM\" '%''~q' '%''PATH%''' '50%''';"),
        "{text}"
    );
    assert!(
        text.contains("python3.exe \".\\a%%~z.py\" \"%%PATH%%\""),
        "{text}"
    );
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
        assert_eq!(data_length, unpadded_length + 7);
        assert_eq!(chunk[3], b'*');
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
