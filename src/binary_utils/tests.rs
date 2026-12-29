use super::{
    ByteOrder, find_zip_eocd_locator, is_linux_problem_metacharacter, read_value_at,
    sanitize_for_display, sanitize_message_for_display, write_value_at,
    zip_central_directory_record_size,
};

#[test]
fn header_problem_bytes_cover_windows_line_breaks() {
    // CMD as well as bash skims the PNG header as script text: a bare CR
    // (in case CMD breaks the line there) and Ctrl-Z (which CMD reads as a
    // line feed) are refused alongside bash's line feed, and so is the %
    // that would pair with one in the Linux script and expand the REM
    // between them away.
    for value in [b'\n', b'\r', 0x1A, b'%'] {
        assert!(is_linux_problem_metacharacter(value), "0x{value:02X}");
    }
}

#[test]
fn display_sanitizing_neutralizes_c0_and_c1_controls() {
    let cases = [
        ("a\u{1b}[2Jb", "a?[2Jb"),
        ("\u{9b}2J", "?2J"),
        ("\u{9d}0;title\u{7}", "?0;title?"),
        ("\u{80}\u{9f}", "??"),
        ("del\u{7f}", "del?"),
        ("caf\u{e9} \u{20ac} \u{65e5}\u{1f642}", "caf\u{e9} \u{20ac} \u{65e5}\u{1f642}"),
        ("\u{a0}nbsp", "\u{a0}nbsp"),
        ("a\u{202e}txt.exe", "a?txt.exe"),
        ("\u{61c}\u{200e}\u{200f}\u{2028}\u{2066}\u{2069}", "??????"),
        (
            "\u{200d}\u{2027}\u{202f}\u{2065}\u{206a}\u{639}",
            "\u{200d}\u{2027}\u{202f}\u{2065}\u{206a}\u{639}",
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(sanitize_for_display(input), expected, "{input:?}");
    }
    for code in (0u32..0x110000).filter_map(char::from_u32) {
        let shown = sanitize_for_display(&code.to_string());
        assert!(
            !shown.chars().any(|ch| {
                let value = ch as u32;
                value < 0x20 || value == 0x7f || (0x80..=0x9f).contains(&value)
            }),
            "U+{:04X}",
            code as u32
        );
    }
    assert_eq!(
        sanitize_message_for_display("line one\n\u{9b}2J\r\nline three"),
        "line one\n?2J?\nline three"
    );
}

#[test]
fn read_and_write_value_at_round_trip() {
    let mut bytes = [0u8; 8];
    write_value_at(&mut bytes, 2, 0xCAFE, 2, ByteOrder::Little).expect("write");
    assert_eq!(bytes[2], 0xFE);
    assert_eq!(bytes[3], 0xCA);
    assert_eq!(
        read_value_at(&bytes, 2, 2, ByteOrder::Little).expect("read"),
        0xCAFE
    );

    write_value_at(&mut bytes, 4, 0x0102_0304, 4, ByteOrder::Big).expect("write");
    assert_eq!(&bytes[4..8], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(
        read_value_at(&bytes, 4, 4, ByteOrder::Big).expect("read"),
        0x0102_0304
    );
}

#[test]
fn bounds_and_length_validation() {
    let mut bytes = [0u8; 2];
    let len = bytes.len();
    assert!(write_value_at(&mut bytes, 0, 1, 3, ByteOrder::Big).is_err());
    assert!(read_value_at(&bytes, 0, 3, ByteOrder::Big).is_err());
    assert!(write_value_at(&mut bytes, len, 1, 2, ByteOrder::Big).is_err());
    assert!(read_value_at(&bytes, len, 2, ByteOrder::Big).is_err());
    assert!(read_value_at(&bytes, 0, 0, ByteOrder::Little).is_err());
    assert!(read_value_at(&bytes, 0, 1, ByteOrder::Little).is_err());
}

#[test]
fn central_record_size_is_checked() {
    assert_eq!(
        zip_central_directory_record_size(10, 2, 4).expect("record size"),
        62
    );
}

#[test]
fn linux_problem_metacharacters_match_native_set() {
    for byte in *b"\n\"#$&'();<>`|" {
        assert!(super::is_linux_problem_metacharacter(byte));
    }
    for byte in [b'A', b'z', b'0', b'/', b'.', b'-', b'_', 0] {
        assert!(!super::is_linux_problem_metacharacter(byte));
    }
}

#[test]
fn eocd_locator_requires_exact_comment_end() {
    let mut archive = vec![0u8; 22];
    archive[0..4].copy_from_slice(b"PK\x05\x06");
    assert_eq!(
        find_zip_eocd_locator(&archive, 0, archive.len()),
        Ok(Some(super::ZipEocdLocator {
            index: 0,
            comment_length: 0,
        }))
    );

    archive.extend_from_slice(b"trailing");
    assert_eq!(find_zip_eocd_locator(&archive, 0, archive.len()), Ok(None));
}

#[test]
fn eocd_locator_rejects_later_signatures_and_zip64_locators() {
    // A second EOCD hidden in the comment of the real one.
    let mut archive = vec![0u8; 22];
    archive[0..4].copy_from_slice(b"PK\x05\x06");
    let comment = [b"PK\x05\x06".as_slice(), &[0u8; 18], b"padding"].concat();
    archive[20..22].copy_from_slice(&(comment.len() as u16).to_le_bytes());
    archive.extend_from_slice(&comment);
    let err = find_zip_eocd_locator(&archive, 0, archive.len()).unwrap_err();
    assert!(err.contains("end-of-central-directory signature"), "{err}");

    // A ZIP64 locator directly before the EOCD.
    let mut archive = vec![0u8; 42];
    archive[0..4].copy_from_slice(b"PK\x06\x07");
    archive[20..24].copy_from_slice(b"PK\x05\x06");
    let err = find_zip_eocd_locator(&archive, 0, archive.len()).unwrap_err();
    assert!(err.contains("ZIP64 locator"), "{err}");
}

#[test]
fn crc32_combine_and_parallel_match_single_pass() {
    let len = 9 * 1024 * 1024 + 13;
    let mut data = vec![0u8; len];
    for (i, byte) in data.iter_mut().enumerate() {
        *byte = ((i.wrapping_mul(131)) ^ (i >> 7)) as u8;
    }
    let expected = crc32fast::hash(&data);
    assert_eq!(super::crc32_parallel(&data), expected);

    let split = 3 * 1024 * 1024 + 17;
    let part1 = crc32fast::hash(&data[..split]);
    let part2 = crc32fast::hash(&data[split..]);
    assert_eq!(super::crc32_combine(part1, part2, data.len() - split), expected);
    assert_eq!(super::crc32_combine(part1, 0, 0), part1);
}

#[test]
fn binary_fields_preserve_both_byte_orders_and_adjacent_bytes() {
    for (order, width, value, expected) in [
        (ByteOrder::Big, 2, 0x1234, &[0x12, 0x34][..]),
        (ByteOrder::Little, 2, 0x1234, &[0x34, 0x12]),
        (ByteOrder::Big, 4, 0x89ab_cdef, &[0x89, 0xab, 0xcd, 0xef]),
        (ByteOrder::Little, 4, 0x89ab_cdef, &[0xef, 0xcd, 0xab, 0x89]),
    ] {
        let mut data = [0xff; 6];
        write_value_at(&mut data, 1, value, width, order).unwrap();
        assert_eq!(&data[1..=width], expected);
        assert_eq!((data[0], data[width + 1]), (0xff, 0xff));
        assert_eq!(read_value_at(&data, 1, width, order).unwrap(), value);
        assert!(read_value_at(&data, usize::MAX, width, order).is_err());
    }
}
