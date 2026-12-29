use std::io::Write;

use crc32fast::Hasher;
use flate2::{Compression, write::ZlibEncoder};
use png::{BitDepth, ColorType, Encoder};

use super::{
    IEND_SIG, INDEXED_PLTE, MIN_DIMS, PngIhdr, TRUECOLOR_RGB, candidate_ihdr_is_linux_safe,
    decode_png_preserving, encode_indexed_preserving, find_linux_safe_resize_target,
    optimize_image, png_inflated_scanline_size, trailing_data_note, read_png_ihdr, resize_image,
};

fn png_chunk(name: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::<u8>::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(data);

    let mut hasher = Hasher::new();
    hasher.update(name);
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
    out
}

fn insert_text_chunk_before_iend(mut png_data: Vec<u8>) -> Vec<u8> {
    let iend_marker = png_data
        .windows(4)
        .rposition(|w| w == b"IEND")
        .expect("IEND should exist");
    let iend_chunk_start = iend_marker - 4;
    let text_chunk = png_chunk(b"tEXt", b"author\0unit-test");
    png_data.splice(iend_chunk_start..iend_chunk_start, text_chunk);
    png_data
}

fn find_chunk(png_data: &[u8], name: &[u8; 4]) -> (usize, usize) {
    let mut start = 8usize;
    while start + 12 <= png_data.len() {
        let length =
            u32::from_be_bytes(png_data[start..start + 4].try_into().expect("chunk length"))
                as usize;
        let end = start + 12 + length;
        assert!(end <= png_data.len(), "well-formed test PNG chunks");
        if &png_data[start + 4..start + 8] == name {
            return (start, end);
        }
        start = end;
    }
    panic!("chunk not found: {}", String::from_utf8_lossy(name));
}

fn replace_idat(png_data: &[u8], compressed: &[u8]) -> Vec<u8> {
    let mut output = png_data[0..8].to_vec();
    let mut start = 8usize;
    let mut wrote_idat = false;
    while start + 12 <= png_data.len() {
        let length =
            u32::from_be_bytes(png_data[start..start + 4].try_into().expect("chunk length"))
                as usize;
        let end = start + 12 + length;
        assert!(end <= png_data.len(), "well-formed test PNG chunks");
        let name: &[u8; 4] = png_data[start + 4..start + 8]
            .try_into()
            .expect("chunk name");
        if name == b"IDAT" {
            if !wrote_idat {
                output.extend_from_slice(&png_chunk(b"IDAT", compressed));
                wrote_idat = true;
            }
        } else {
            output.extend_from_slice(&png_data[start..end]);
        }
        start = end;
        if name == &IEND_SIG {
            break;
        }
    }
    assert!(wrote_idat, "test PNG has IDAT");
    output
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).expect("compress test data");
    encoder.finish().expect("finish test compression")
}

fn high_color_rgb(width: u32, height: u32) -> Vec<u8> {
    let mut rgb = Vec::with_capacity((width * height * 3) as usize);
    for i in 0..width * height {
        rgb.extend_from_slice(&[
            (i & 0xFF) as u8,
            ((i >> 8) & 0xFF) as u8,
            (i.wrapping_mul(37) & 0xFF) as u8,
        ]);
    }
    rgb
}

fn adam7_fixture(width: u32, height: u32, color: u8) -> Vec<u8> {
    const X_START: [u32; 7] = [0, 4, 0, 2, 0, 1, 0];
    const Y_START: [u32; 7] = [0, 0, 4, 0, 2, 0, 1];
    const X_STEP: [u32; 7] = [8, 8, 4, 4, 2, 2, 1];
    const Y_STEP: [u32; 7] = [8, 8, 8, 4, 4, 2, 2];

    let mut raw = Vec::new();
    for pass in 0..7 {
        let mut y = Y_START[pass];
        while y < height {
            raw.push(0); // None filter for each reduced-image row.
            let mut x = X_START[pass];
            while x < width {
                let i = y * width + x;
                let pixel = [
                    (i & 0xFF) as u8,
                    ((i >> 8) & 0xFF) as u8,
                    (i.wrapping_mul(37) & 0xFF) as u8,
                    (i.wrapping_mul(19) & 0xFF) as u8,
                ];
                let channels = match color {
                    INDEXED_PLTE => 1,
                    TRUECOLOR_RGB => 3,
                    _ => 4,
                };
                raw.extend_from_slice(&pixel[..channels]);
                x += X_STEP[pass];
            }
            y += Y_STEP[pass];
        }
    }

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, color, 0, 0, 1]);

    let mut png = super::PNG_SIG.to_vec();
    png.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    if color == INDEXED_PLTE {
        png.extend_from_slice(&png_chunk(b"PLTE", &[0; 768]));
    }
    png.extend_from_slice(&png_chunk(b"IDAT", &zlib_compress(&raw)));
    png.extend_from_slice(&png_chunk(b"IEND", b""));
    png
}

#[test]
fn adam7_scatter_matches_library_for_odd_dimensions() {
    for color in [INDEXED_PLTE, TRUECOLOR_RGB, super::TRUECOLOR_RGBA] {
        for width in 68..84 {
            let png = adam7_fixture(width, 73, color);
            let mut reader = super::strict_png_decoder(&png).read_info().unwrap();
            let mut reference = vec![0; reader.output_buffer_size()];
            reader.next_frame(&mut reference).unwrap();
            let actual = decode_png_preserving(&png).unwrap();
            assert_eq!(actual.pixels, reference, "color {color}, width {width}");
        }
    }
}

#[test]
fn nearest_runs_and_gather_match_pixel_centres() {
    let pixels: Vec<u8> = (0..257 * 75).map(|i| (i * 13) as u8).collect();
    for width in [68, 228, 229, 230, 251, 256, 257] {
        let output = super::resize_interleaved(&pixels, 257, 75, width, 71, 1, true).unwrap();
        for y in 0..71 {
            for x in 0..width {
                let index = (2 * y + 1) * 75 / 142 * 257 + (2 * x + 1) * 257 / (2 * width);
                assert_eq!(output[(y * width + x) as usize], pixels[index as usize]);
            }
        }
    }
}

fn encode_rgb_png(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
    let mut out = Vec::<u8>::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Rgb);
        encoder.set_depth(BitDepth::Eight);
        let mut writer = encoder.write_header().expect("header");
        writer.write_image_data(rgb).expect("data");
    }
    out
}

fn encode_rgb_png_with_trns(width: u32, height: u32, rgb: &[u8], trns: &[u8]) -> Vec<u8> {
    let mut out = Vec::<u8>::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Rgb);
        encoder.set_depth(BitDepth::Eight);
        encoder.set_trns(trns.to_vec());
        let mut writer = encoder.write_header().expect("header");
        writer.write_image_data(rgb).expect("data");
    }
    out
}

fn encode_rgb16_png(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
    let mut out = Vec::<u8>::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Rgb);
        encoder.set_depth(BitDepth::Sixteen);
        let mut writer = encoder.write_header().expect("header");
        writer.write_image_data(rgb).expect("data");
    }
    out
}

fn encode_grayscale_png(width: u32, height: u32, gray: &[u8]) -> Vec<u8> {
    let mut out = Vec::<u8>::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Grayscale);
        encoder.set_depth(BitDepth::Eight);
        let mut writer = encoder.write_header().expect("header");
        writer.write_image_data(gray).expect("data");
    }
    out
}

fn encode_indexed_png(width: u32, height: u32, indices: &[u8], palette: &[u8]) -> Vec<u8> {
    let mut out = Vec::<u8>::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Indexed);
        encoder.set_depth(BitDepth::Eight);
        encoder.set_palette(palette.to_vec());
        let mut writer = encoder.write_header().expect("header");
        writer.write_image_data(indices).expect("data");
    }
    out
}

// Size of the same image from the png crate at zlib level 6, one stream.
fn level6_reference_size(width: u32, height: u32, color: ColorType, data: &[u8]) -> usize {
    let mut out = Vec::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(color);
        encoder.set_depth(BitDepth::Eight);
        encoder.set_compression(png::Compression::Default);
        if color == ColorType::Indexed {
            encoder.set_palette(vec![0; 768]);
            encoder.set_filter(png::FilterType::NoFilter);
        } else {
            encoder.set_adaptive_filter(png::AdaptiveFilterType::Adaptive);
        }
        let mut writer = encoder.write_header().expect("header");
        writer.write_image_data(data).expect("image data");
    }
    out.len()
}

fn assert_near_level6(actual: usize, reference: usize) {
    assert!(
        actual <= reference + reference / 25,
        "{actual} bytes, against {reference} at level 6"
    );
}

// Smooth shapes with a little noise, so filters and matching both matter.
fn textured_pixels(width: u32, height: u32, channels: u32) -> Vec<u8> {
    let mut noise = 1u32;
    let mut pixels = Vec::new();
    for y in 0..height {
        for x in 0..width {
            for channel in 0..channels {
                noise = noise.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                pixels.push(((x * (channel + 1) + y * 2) / 5 + ((noise >> 16) & 1)) as u8);
            }
        }
    }
    pixels
}

fn patterned_indices(width: u32, height: u32) -> Vec<u8> {
    (0..height)
        .flat_map(|y| (0..width).map(move |x| ((x / 50 + y / 31) % 250 + (x * y) % 3) as u8))
        .collect()
}

#[test]
fn indexed_encoding_is_as_small_as_level_6() {
    let indices = patterned_indices(2000, 1500);
    let png = encode_indexed_preserving(2000, 1500, 8, &indices, &[0; 768], None).unwrap();
    let reference = level6_reference_size(2000, 1500, ColorType::Indexed, &indices);
    assert_near_level6(png.len(), reference);
}

#[test]
fn rgb_encoding_is_as_small_as_level_6() {
    let pixels = textured_pixels(900, 900, 3);
    let png = super::encode_rgb_png(900, 900, &pixels, None).unwrap();
    assert_near_level6(png.len(), level6_reference_size(900, 900, ColorType::Rgb, &pixels));
}

#[test]
fn rgba_encoding_is_as_small_as_level_6() {
    let pixels = textured_pixels(900, 900, 4);
    let png = super::encode_rgba_png(900, 900, &pixels).unwrap();
    assert_near_level6(png.len(), level6_reference_size(900, 900, ColorType::Rgba, &pixels));
}

// Images are deflated in blocks of whole rows, 512 KiB each. With 1023 pixels
// and a filter byte per row, 512 rows fill one block exactly.
#[test]
fn encoded_pixels_survive_at_block_boundaries() {
    for height in [1, 511, 512, 513, 1024, 1025, 4000] {
        let mut indices = patterned_indices(1023, height);
        // An incompressible stretch, which deflate stores.
        let mut noise = 1u32;
        for index in indices.iter_mut().skip(300_000).take(400_000) {
            noise = noise.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            *index = (noise >> 16) as u8;
        }
        let encode = || encode_indexed_preserving(1023, height, 8, &indices, &[0; 768], None);
        let png = encode().unwrap();
        assert_eq!(png, encode().unwrap(), "{height} rows: not reproducible");
        // Full decode: checks the Adler-32 and that nothing follows the stream.
        if height >= MIN_DIMS {
            assert_eq!(decode_png_preserving(&png).unwrap().pixels, indices, "{height} rows");
        }
    }
    for (width, height) in [(68, 68), (333, 900), (900, 68), (900, 900)] {
        let rgb = textured_pixels(width, height, 3);
        let png = super::encode_rgb_png(width, height, &rgb, None).unwrap();
        assert_eq!(decode_png_preserving(&png).unwrap().pixels, rgb);
        let rgba = textured_pixels(width, height, 4);
        let png = super::encode_rgba_png(width, height, &rgba).unwrap();
        assert_eq!(decode_png_preserving(&png).unwrap().pixels, rgba);
    }
}

#[test]
fn packed_resize_preserves_indices_and_clears_row_padding() {
    for depth in [1u8, 2, 4] {
        let mask = (1u8 << depth) - 1;
        let src: Vec<u8> = (0..77 * 75).map(|i| (i as u8) & mask).collect();
        let mut packed = super::pack_palette_indices(77, 75, depth, &src).unwrap();
        let stride = packed.len() / 75;
        for row in packed.chunks_exact_mut(stride) {
            row[stride - 1] |= 1; // nonzero input padding
        }
        for w in 68..=77 {
            let pixels = super::resize_interleaved(&src, 77, 75, w, 71, 1, true).unwrap();
            let expected = super::pack_palette_indices(w, 71, depth, &pixels).unwrap();
            let actual = super::resize_packed_indexed(&packed, 77, 75, depth, w, 71).unwrap();
            assert_eq!(actual, expected);
        }
    }
}

#[test]
fn palettizes_low_color_truecolor_images() {
    let width = 100u32;
    let height = 100u32;
    let mut rgb = Vec::<u8>::with_capacity((width * height * 3) as usize);
    for y in 0..height {
        for x in 0..width {
            if (x + y) % 2 == 0 {
                rgb.extend_from_slice(&[255, 0, 0]);
            } else {
                rgb.extend_from_slice(&[0, 0, 255]);
            }
        }
    }

    let mut png = encode_rgb_png(width, height, &rgb);
    optimize_image(&mut png).expect("optimize should succeed");

    let ihdr = read_png_ihdr(&png).expect("ihdr");
    assert_eq!(ihdr.color_type, INDEXED_PLTE);
    assert!(ihdr.width <= width);
    assert!(ihdr.height <= height);
}

#[test]
fn strips_ancillary_chunk_when_not_palettized() {
    let width = 100u32;
    let height = 100u32;
    let mut rgb = Vec::<u8>::with_capacity((width * height * 3) as usize);
    for i in 0..(width * height) {
        let v = (i % 255) as u8;
        rgb.extend_from_slice(&[v, v.wrapping_add(1), v.wrapping_add(2)]);
    }

    let png = encode_rgb_png(width, height, &rgb);
    let mut png_with_text = insert_text_chunk_before_iend(png);
    assert!(png_with_text.windows(4).any(|w| w == b"tEXt"));

    optimize_image(&mut png_with_text).expect("optimize should succeed");
    assert!(!png_with_text.windows(4).any(|w| w == b"tEXt"));
}

#[test]
fn keeps_indexed_images_supported() {
    let width = 96u32;
    let height = 96u32;
    let indices = vec![0u8; (width * height) as usize];
    let palette = vec![0u8, 0u8, 0u8, 255u8, 255u8, 255u8];
    let mut png = encode_indexed_png(width, height, &indices, &palette);

    optimize_image(&mut png).expect("indexed image should optimize");

    let ihdr = read_png_ihdr(&png).expect("ihdr");
    assert_eq!(ihdr.color_type, INDEXED_PLTE);
}

#[test]
fn rejects_unsupported_color_type() {
    let width = 100u32;
    let height = 100u32;
    let gray = vec![200u8; (width * height) as usize];
    let mut png = encode_grayscale_png(width, height, &gray);
    let err = optimize_image(&mut png).expect_err("grayscale should be rejected");
    assert!(err.contains("Unsupported PNG color type"));
}

#[test]
fn rejects_out_of_range_truecolor_dimensions() {
    let width = 1000u32;
    let height = 100u32;
    let mut rgb = Vec::<u8>::with_capacity((width * height * 3) as usize);
    for i in 0..(width * height) {
        let idx = i;
        let r = (idx & 0xFF) as u8;
        let g = ((idx >> 8) & 0xFF) as u8;
        let b = ((idx >> 16) & 0xFF) as u8;
        rgb.extend_from_slice(&[r, g, b]);
    }
    let mut png = encode_rgb_png(width, height, &rgb);
    let err = optimize_image(&mut png).expect_err("dimensions should be rejected");
    assert!(err.contains("Dimensions of cover image are not within the supported range"));
}

#[test]
fn resizes_when_ihdr_contains_problematic_bytes() {
    let width = 96u32;
    let height = 96u32;
    let mut rgb = Vec::<u8>::with_capacity((width * height * 3) as usize);
    for i in 0..(width * height) {
        let idx = i;
        let r = (idx & 0xFF) as u8;
        let g = ((idx >> 8) & 0xFF) as u8;
        let b = ((idx >> 16) & 0xFF) as u8;
        rgb.extend_from_slice(&[r, g, b]);
    }
    let mut png = encode_rgb_png(width, height, &rgb);

    optimize_image(&mut png).expect("image should be resized to avoid IHDR metacharacters");

    let ihdr = read_png_ihdr(&png).expect("ihdr");
    assert_eq!(ihdr.color_type, TRUECOLOR_RGB);
    assert!(ihdr.width < width || ihdr.height < height);
}

#[test]
fn line_feed_high_byte_band_is_resized_out() {
    // 0x0A as a dimension's high byte makes the whole 2560-2815 band unsafe
    // for indexed covers; escaping it needs a delta of up to 256.
    for width in [2560u32, 2687, 2815] {
        assert!(
            !candidate_ihdr_is_linux_safe(width, MIN_DIMS, 8, INDEXED_PLTE),
            "width {width} with a 0x0A high byte must be rejected"
        );
    }
    let current = PngIhdr {
        width: 2815, // 0x0AFF
        height: MIN_DIMS,
        bit_depth: 8,
        color_type: INDEXED_PLTE,
        interlace_method: 0,
    };
    let (width, height) =
        find_linux_safe_resize_target(current).expect("band fixture must find a safe target");
    assert_eq!(height, MIN_DIMS, "only the width axis had room to move");
    assert!(width < 2560, "width must move below the 0x0A band, got {width}");
    assert!(
        candidate_ihdr_is_linux_safe(width, height, 8, INDEXED_PLTE),
        "chosen target must be Linux-safe"
    );
}

#[test]
fn carriage_return_high_byte_band_is_resized_out() {
    // 0x0D (refused for CMD) as a dimension's high byte makes the whole
    // 3328-3583 band unsafe; the worst cases sit at the top of the band with
    // the other axis at the minimum, so only one axis can move.
    for depth in [1u8, 2, 4, 8] {
        for band_width in [3328u32, 3455, 3583] {
            assert!(
                !candidate_ihdr_is_linux_safe(band_width, MIN_DIMS, depth, INDEXED_PLTE),
                "width {band_width} with a 0x0D high byte must be rejected"
            );
        }
        for (width, height) in [(3583u32, MIN_DIMS), (MIN_DIMS, 3583)] {
            let current = PngIhdr {
                width,
                height,
                bit_depth: depth,
                color_type: INDEXED_PLTE,
                interlace_method: 0,
            };
            let (new_width, new_height) = find_linux_safe_resize_target(current)
                .unwrap_or_else(|| panic!("{depth}-bit {width}x{height}: no safe target"));
            assert!(
                new_width.max(new_height) < 3328 && new_width.min(new_height) == MIN_DIMS,
                "{depth}-bit {width}x{height} -> {new_width}x{new_height}"
            );
            assert!(candidate_ihdr_is_linux_safe(new_width, new_height, depth, INDEXED_PLTE));
        }
    }
}

#[test]
fn oversized_truecolor_is_rejected_before_safety_resize() {
    // One pixel over the limit, with a header whose cheapest fix is cutting
    // that one column: (900, height) is safe, (901, height) is not.
    let width = 901u32;
    let height = (MIN_DIMS..900)
        .find(|&h| {
            !candidate_ihdr_is_linux_safe(width, h, 8, TRUECOLOR_RGB)
                && candidate_ihdr_is_linux_safe(width - 1, h, 8, TRUECOLOR_RGB)
        })
        .expect("oversized fixture height");
    let mut png = encode_rgb_png(width, height, &high_color_rgb(width, height));
    let err = optimize_image(&mut png).expect_err("oversized truecolor cover must be refused");
    assert!(err.contains("Incompatible image"), "{err}");
}

#[test]
fn rejects_nonzero_length_iend() {
    let mut png = encode_rgb_png(80, 80, &high_color_rgb(80, 80));
    let (start, end) = find_chunk(&png, b"IEND");
    png.splice(start..end, png_chunk(b"IEND", b"x"));

    let err = optimize_image(&mut png).expect_err("noncanonical IEND must be rejected");
    assert!(err.contains("IEND chunk must have zero length"));
}

#[test]
fn rejects_bad_iend_crc() {
    let mut bad_crc = encode_rgb_png(80, 80, &high_color_rgb(80, 80));
    let (_, iend_end) = find_chunk(&bad_crc, b"IEND");
    bad_crc[iend_end - 1] ^= 1;
    let err = optimize_image(&mut bad_crc).expect_err("bad IEND CRC must be rejected");
    assert!(err.contains("CRC mismatch for IEND"));
}

#[test]
fn trailing_data_after_iend_is_trimmed() {
    // One cover for each way an accepted cover leaves optimize_image():
    // converted to a palette, kept with its own encoding, and resized for a
    // safe header (294 = 0x126: '&' in the width).
    let covers = [
        encode_rgb_png(80, 80, &[7; 80 * 80 * 3]),
        encode_rgb_png(80, 80, &high_color_rgb(80, 80)),
        encode_rgb_png(294, 80, &high_color_rgb(294, 80)),
    ];
    let tails: [&[u8]; 4] = [b"", b"\0", b"PK\x03\x04", &covers[0]];
    for cover in &covers {
        let mut expected = cover.clone();
        optimize_image(&mut expected).unwrap();
        for tail in tails {
            let mut png = [cover.as_slice(), tail].concat();
            assert_eq!(optimize_image(&mut png), Ok(tail.len()));
            assert_eq!(png, expected);
        }
    }
}

#[test]
fn trailing_data_note_groups_digits() {
    assert_eq!(
        trailing_data_note(1),
        "\nNote: Removed 1 byte of trailing data from the cover image.\n"
    );
    for (size, text) in [
        (2, "2"),
        (999, "999"),
        (1000, "1,000"),
        (12_034, "12,034"),
        (4_194_304, "4,194,304"),
    ] {
        assert_eq!(
            trailing_data_note(size),
            format!("\nNote: Removed {text} bytes of trailing data from the cover image.\n")
        );
    }
}

#[test]
fn rejects_malformed_crc_bad_late_and_duplicate_trns() {
    let rgb = high_color_rgb(80, 80);
    let trns = [0, rgb[0], 0, rgb[1], 0, rgb[2]];
    let original = encode_rgb_png_with_trns(80, 80, &rgb, &trns);

    let mut malformed = original.clone();
    let (trns_start, trns_end) = find_chunk(&malformed, b"tRNS");
    malformed.splice(trns_start..trns_end, png_chunk(b"tRNS", &[0, 1, 0, 2, 0]));
    let err = optimize_image(&mut malformed).expect_err("short RGB tRNS must be rejected");
    assert!(err.contains("RGB tRNS must contain exactly one color key"));

    let mut bad_crc = original.clone();
    let (_, trns_end) = find_chunk(&bad_crc, b"tRNS");
    bad_crc[trns_end - 1] ^= 1;
    let err = optimize_image(&mut bad_crc).expect_err("bad tRNS CRC must be rejected");
    assert!(err.contains("CRC mismatch for tRNS"));

    let mut late = original.clone();
    let (trns_start, trns_end) = find_chunk(&late, b"tRNS");
    let trns_chunk = late[trns_start..trns_end].to_vec();
    late.drain(trns_start..trns_end);
    let (iend_start, _) = find_chunk(&late, b"IEND");
    late.splice(iend_start..iend_start, trns_chunk);
    let err = optimize_image(&mut late).expect_err("late tRNS must be rejected");
    assert!(err.contains("tRNS must precede IDAT"));

    let mut duplicate = original;
    let (trns_start, trns_end) = find_chunk(&duplicate, b"tRNS");
    let trns_chunk = duplicate[trns_start..trns_end].to_vec();
    duplicate.splice(trns_end..trns_end, trns_chunk);
    let err = optimize_image(&mut duplicate).expect_err("duplicate tRNS must be rejected");
    assert!(err.contains("Duplicate tRNS"));
}

#[test]
fn rejects_bad_or_duplicate_plte_and_nonconsecutive_idat() {
    let indices = vec![0u8; 80 * 80];
    let palette = [0, 0, 0, 255, 255, 255];
    let indexed = encode_indexed_png(80, 80, &indices, &palette);

    let mut empty_trns = indexed.clone();
    let (idat_start, _) = find_chunk(&empty_trns, b"IDAT");
    empty_trns.splice(idat_start..idat_start, png_chunk(b"tRNS", b""));
    let err = optimize_image(&mut empty_trns).expect_err("empty tRNS must be rejected");
    assert!(err.contains("Indexed tRNS has an invalid length"));

    let mut bad_crc = indexed.clone();
    let (_, plte_end) = find_chunk(&bad_crc, b"PLTE");
    bad_crc[plte_end - 1] ^= 1;
    let err = optimize_image(&mut bad_crc).expect_err("bad PLTE CRC must be rejected");
    assert!(err.contains("CRC mismatch for PLTE"));

    let mut malformed = indexed.clone();
    let (plte_start, plte_end) = find_chunk(&malformed, b"PLTE");
    malformed.splice(plte_start..plte_end, png_chunk(b"PLTE", &[0, 0, 0, 1]));
    let err = optimize_image(&mut malformed).expect_err("malformed PLTE must be rejected");
    assert!(err.contains("PLTE has an invalid length"));

    let mut duplicate = indexed;
    let (plte_start, plte_end) = find_chunk(&duplicate, b"PLTE");
    let plte_chunk = duplicate[plte_start..plte_end].to_vec();
    duplicate.splice(plte_end..plte_end, plte_chunk);
    let err = optimize_image(&mut duplicate).expect_err("duplicate PLTE must be rejected");
    assert!(err.contains("Duplicate PLTE"));

    let mut separated = encode_rgb_png(80, 80, &high_color_rgb(80, 80));
    let (idat_start, idat_end) = find_chunk(&separated, b"IDAT");
    let compressed = separated[idat_start + 8..idat_end - 4].to_vec();
    let split = compressed.len() / 2;
    assert!(split > 0 && split < compressed.len());
    let mut replacement = png_chunk(b"IDAT", &compressed[..split]);
    replacement.extend_from_slice(&png_chunk(b"tEXt", b"note\0valid ancillary"));
    replacement.extend_from_slice(&png_chunk(b"IDAT", &compressed[split..]));
    separated.splice(idat_start..idat_end, replacement);
    let err = optimize_image(&mut separated).expect_err("nonconsecutive IDAT must be rejected");
    assert!(err.contains("IDAT chunks must be consecutive"));
}

#[test]
fn retained_iend_is_canonical_and_final() {
    let mut png =
        insert_text_chunk_before_iend(encode_rgb_png(80, 80, &high_color_rgb(80, 80)));

    optimize_image(&mut png).expect("valid PNG should optimize");
    assert!(png.ends_with(&png_chunk(b"IEND", b"")));
    let (start, end) = find_chunk(&png, b"IEND");
    assert_eq!(end - start, 12);
    assert_eq!(end, png.len());
}

#[test]
fn rgb_transparency_key_becomes_alpha_on_resize() {
    let width = 80;
    let height = 80;
    let rgb = high_color_rgb(width, height);
    let trns = [0, rgb[0], 0, rgb[1], 0, rgb[2]];
    let mut png = encode_rgb_png_with_trns(width, height, &rgb, &trns);

    resize_image(&mut png, width - 1, height).expect("RGB image should resize");
    let decoded = decode_png_preserving(&png).expect("resized RGB should decode");
    assert_eq!(decoded.color_type, super::ParsedColorType::Rgba);
    assert!(decoded.trns.is_none());
    assert!(decoded.pixels[3] > 0 && decoded.pixels[3] < 255);
}

#[test]
fn subbyte_palette_and_one_axis_safety_resize_are_preserved() {
    let width = MIN_DIMS;
    let height = 80;
    assert!(!candidate_ihdr_is_linux_safe(
        width,
        height,
        2,
        INDEXED_PLTE
    ));
    assert!(candidate_ihdr_is_linux_safe(
        width,
        height - 1,
        2,
        INDEXED_PLTE
    ));

    let indices = (0..width * height)
        .map(|i| (i % 4) as u8)
        .collect::<Vec<_>>();
    let palette = [0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255];
    let trns = [0, 85, 170, 255];
    let mut png = encode_indexed_preserving(width, height, 2, &indices, &palette, Some(&trns))
        .expect("encode 2-bit indexed fixture");

    optimize_image(&mut png).expect("one-axis safety resize should succeed");
    let ihdr = read_png_ihdr(&png).expect("resized IHDR");
    assert_eq!((ihdr.width, ihdr.height), (width, height - 1));
    assert_eq!((ihdr.bit_depth, ihdr.color_type), (2, INDEXED_PLTE));
    let decoded = decode_png_preserving(&png).expect("resized indexed image should decode");
    assert_eq!(decoded.palette.as_deref(), Some(palette.as_slice()));
    assert_eq!(decoded.trns.as_deref(), Some(trns.as_slice()));
}

#[test]
fn exact_scanline_sizes_cover_noninterlaced_and_adam7() {
    let base = PngIhdr {
        width: MIN_DIMS,
        height: MIN_DIMS,
        bit_depth: 8,
        color_type: TRUECOLOR_RGB,
        interlace_method: 0,
    };
    assert_eq!(png_inflated_scanline_size(base).expect("size"), 13_940);
    assert_eq!(
        png_inflated_scanline_size(PngIhdr {
            interlace_method: 1,
            ..base
        })
        .expect("Adam7 size"),
        14_000
    );

    let adam7 = adam7_fixture(MIN_DIMS, MIN_DIMS, TRUECOLOR_RGB);
    let decoded = decode_png_preserving(&adam7).expect("bounded Adam7 PNG should decode");
    assert_eq!((decoded.width, decoded.height), (MIN_DIMS, MIN_DIMS));
    assert_eq!(decoded.pixels.len(), (MIN_DIMS * MIN_DIMS * 3) as usize);
}

#[test]
fn oversized_and_short_idat_inflation_are_rejected() {
    let png = encode_rgb_png(MIN_DIMS, MIN_DIMS, &high_color_rgb(MIN_DIMS, MIN_DIMS));
    let expected =
        png_inflated_scanline_size(read_png_ihdr(&png).expect("IHDR")).expect("scanline size");

    let oversized = zlib_compress(&vec![0u8; 4 * 1024 * 1024]);
    let mut bomb = replace_idat(&png, &oversized);
    let err = optimize_image(&mut bomb).expect_err("inflate bomb must be bounded");
    assert!(err.contains("exceeds the IHDR-derived limit"));

    let short = zlib_compress(&vec![0u8; expected - 1]);
    let mut truncated = replace_idat(&png, &short);
    let err = optimize_image(&mut truncated).expect_err("short inflate must be rejected");
    assert!(err.contains("Inflated IDAT size differs"));
}

#[test]
fn idat_data_after_the_zlib_stream_is_rejected() {
    // A pdvzip output carries its ZIP in an IDAT after the image's zlib
    // stream; as in the C++ build, that is not accepted as a cover.
    let indices = (0..MIN_DIMS * MIN_DIMS).map(|i| (i % 7) as u8).collect::<Vec<_>>();
    let palette = (0..7u8).flat_map(|i| [i, 40 * i, 255 - i]).collect::<Vec<_>>();
    let covers = [
        ("truecolor", encode_rgb_png(MIN_DIMS, MIN_DIMS, &high_color_rgb(MIN_DIMS, MIN_DIMS))),
        (
            "indexed",
            encode_indexed_preserving(MIN_DIMS, MIN_DIMS, 8, &indices, &palette, None)
                .expect("indexed fixture"),
        ),
    ];
    for (label, png) in covers {
        let mut accepted = png.clone();
        optimize_image(&mut accepted).unwrap_or_else(|err| panic!("{label}: {err}"));

        let (idat_start, idat_end) = find_chunk(&png, b"IDAT");
        let mut with_tail = png[idat_start + 8..idat_end - 4].to_vec();
        with_tail.extend_from_slice(b"PK\x03\x04");
        let mut same_chunk = replace_idat(&png, &with_tail);

        let (iend_start, _) = find_chunk(&png, b"IEND");
        let mut separate_chunk = png[..iend_start].to_vec();
        separate_chunk.extend_from_slice(&png_chunk(b"IDAT", b"PK\x03\x04 zip data"));
        separate_chunk.extend_from_slice(&png[iend_start..]);

        for (case, cover) in [("same IDAT", &mut same_chunk), ("separate IDAT", &mut separate_chunk)] {
            let err = optimize_image(cover).expect_err("trailing IDAT data must be rejected");
            assert!(
                err.contains("continues after the end of its zlib stream")
                    && err.contains("may already be a pdvzip output"),
                "{label}, {case}: {err}"
            );
        }
    }
}

#[test]
fn rejects_truecolor_16_bit_before_decode() {
    let rgb16 = vec![0u8; (MIN_DIMS * MIN_DIMS * 6) as usize];
    let mut png = encode_rgb16_png(MIN_DIMS, MIN_DIMS, &rgb16);
    let err = optimize_image(&mut png).expect_err("16-bit truecolor is unsupported");
    assert!(err.contains("Unsupported PNG bit depth"));
}

#[test]
fn rgb_trns_masks_and_normalizes_nonzero_upper_bytes() {
    // PNG spec 11.3.1.1: unused upper bytes in 8-bit RGB tRNS must be masked
    // away when decoding and zeroed (with a recalculated CRC) when retaining
    // the original encoding.
    let rgb = high_color_rgb(80, 80);
    let mut masked = encode_rgb_png_with_trns(80, 80, &rgb, &[1, rgb[0], 2, rgb[1], 255, rgb[2]]);
    let mut clean = encode_rgb_png_with_trns(80, 80, &rgb, &[0, rgb[0], 0, rgb[1], 0, rgb[2]]);
    optimize_image(&mut masked).expect("RGB cover with non-zero upper tRNS bytes should succeed");
    optimize_image(&mut clean).expect("RGB cover with clean tRNS bytes should succeed");
    assert_eq!(
        masked, clean,
        "preserved RGB tRNS must zero unused upper bytes and recalculate CRC"
    );
    let decoded = super::decode_png_truecolor(&masked).expect("normalized cover should decode");
    assert_eq!(decoded.channels, 4);
    assert_eq!(decoded.pixels[3], 0);
    assert_eq!(decoded.pixels[7], 255);

    // Non-zero low bytes must be preserved while only the upper bytes are zeroed.
    let mut nz_masked = encode_rgb_png_with_trns(80, 80, &rgb, &[0x01, 0x34, 0x02, 0x56, 0xFF, 0x78]);
    let mut nz_clean = encode_rgb_png_with_trns(80, 80, &rgb, &[0x00, 0x34, 0x00, 0x56, 0x00, 0x78]);
    optimize_image(&mut nz_masked).expect("non-zero low-byte RGB tRNS should succeed");
    optimize_image(&mut nz_clean).expect("clean non-zero low-byte RGB tRNS should succeed");
    assert_eq!(nz_masked, nz_clean);

    // Low-color RGB cover with non-zero upper tRNS bytes converts to palette
    // with the matching color marked transparent (alpha 0).
    let mut low_rgb = vec![0u8; 80 * 80 * 3];
    for i in 0..(80 * 80) {
        let color = if i == 0 {
            [0x34, 0x56, 0x78]
        } else {
            [0x12, 0x78, 0x9A]
        };
        low_rgb[i * 3..i * 3 + 3].copy_from_slice(&color);
    }
    let mut low_masked =
        encode_rgb_png_with_trns(80, 80, &low_rgb, &[0x01, 0x34, 0x02, 0x56, 0xFF, 0x78]);
    optimize_image(&mut low_masked).expect("low-color RGB with masked tRNS should palettize");
    assert_eq!(read_png_ihdr(&low_masked).unwrap().color_type, INDEXED_PLTE);
    let low_decoded = super::decode_png_truecolor(&low_masked).expect("palettized cover should decode");
    assert_eq!(low_decoded.channels, 4);
    assert_eq!(low_decoded.pixels[3], 0);
    assert_eq!(low_decoded.pixels[7], 255);

    // High-color RGB cover needing a safety resize (96x96) promotes to RGBA
    // identically whether or not upper tRNS bytes were set.
    let resize_rgb = high_color_rgb(96, 96);
    let mut resized_masked = encode_rgb_png_with_trns(
        96,
        96,
        &resize_rgb,
        &[1, resize_rgb[0], 2, resize_rgb[1], 255, resize_rgb[2]],
    );
    let mut resized_clean = encode_rgb_png_with_trns(
        96,
        96,
        &resize_rgb,
        &[0, resize_rgb[0], 0, resize_rgb[1], 0, resize_rgb[2]],
    );
    optimize_image(&mut resized_masked).expect("resized RGB with masked tRNS should succeed");
    optimize_image(&mut resized_clean).expect("resized RGB with clean tRNS should succeed");
    assert_eq!(read_png_ihdr(&resized_masked).unwrap().color_type, super::TRUECOLOR_RGBA);
    assert_eq!(resized_masked, resized_clean);
}

#[test]
fn rejects_illegal_png_filter_type() {
    let base_noninterlaced = encode_rgb_png(80, 80, &high_color_rgb(80, 80));
    let expected_noninterlaced =
        png_inflated_scanline_size(read_png_ihdr(&base_noninterlaced).unwrap()).unwrap();
    let row_stride = 1 + 80 * 3;
    for offset in [0usize, row_stride] {
        for bad_filter in [5u8, 255u8] {
            let mut raw = vec![0u8; expected_noninterlaced];
            raw[offset] = bad_filter;
            let mut bad_png = replace_idat(&base_noninterlaced, &zlib_compress(&raw));
            let err = optimize_image(&mut bad_png).expect_err("illegal filter type must be rejected");
            assert!(err.contains("Failed to decode image"), "{err}");
        }
    }

    let base_adam7 = adam7_fixture(80, 80, TRUECOLOR_RGB);
    let expected_adam7 = png_inflated_scanline_size(read_png_ihdr(&base_adam7).unwrap()).unwrap();
    for bad_filter in [5u8, 255u8] {
        let mut raw = vec![0u8; expected_adam7];
        raw[0] = bad_filter;
        let mut bad_png = replace_idat(&base_adam7, &zlib_compress(&raw));
        let err = optimize_image(&mut bad_png).expect_err("illegal Adam7 filter type must be rejected");
        assert!(err.contains("Failed to decode image"), "{err}");
    }
}
