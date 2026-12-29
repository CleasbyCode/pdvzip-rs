use super::*;

#[test]
fn bilinear_filter_uses_alpha_weighted_colors() {
    for (pixels, expected) in [
        ([0, 0, 0, 0, 255, 255, 255, 255], [255, 255, 255, 128]),
        ([255, 0, 0, 64, 0, 0, 255, 192], [64, 0, 191, 128]),
        ([255, 17, 0, 0, 0, 93, 255, 0], [0, 0, 0, 0]),
        ([0, 0, 0, 255, 255, 255, 255, 255], [128, 128, 128, 255]),
    ] {
        assert_eq!(
            resize_interleaved(&pixels, 2, 1, 1, 1, 4, false).unwrap(),
            expected
        );
    }
    let tile = [0, 0, 0, 0, 255, 0, 0, 64, 0, 255, 0, 128, 0, 0, 255, 192];
    assert_eq!(
        resize_interleaved(&tile, 2, 2, 1, 1, 4, false).unwrap(),
        [43, 85, 128, 96]
    );
    assert_eq!(
        resize_interleaved(&[0, 0, 0, 255, 255, 255], 2, 1, 1, 1, 3, false).unwrap(),
        [128, 128, 128]
    );
}

#[test]
fn rgb_color_key_resize_keeps_fractional_coverage() {
    for key in [[0, 0, 0], [12, 34, 56]] {
        let visible = [255, 90, 127];
        let pixels = (0..136 * 68)
            .flat_map(|i| if i % 2 == 0 { key } else { visible })
            .collect::<Vec<_>>();
        let mut png =
            encode_rgb_png(136, 68, &pixels, Some(&[0, key[0], 0, key[1], 0, key[2]])).unwrap();
        resize_image(&mut png, 68, 68).unwrap();
        let decoded = decode_png_preserving(&png).unwrap();
        assert_eq!(decoded.color_type, ParsedColorType::Rgba);
        assert!(decoded.trns.is_none());
        assert!(
            decoded
                .pixels
                .chunks_exact(4)
                .all(|pixel| pixel == [255, 90, 127, 128])
        );
    }
}

#[test]
fn indexed_validation_retains_packed_pixels_at_every_depth() {
    for depth in [1u8, 2, 4, 8] {
        let width = 69;
        let height = 71;
        let indices = (0..width * height)
            .map(|i| (i % 2) as u8)
            .collect::<Vec<_>>();
        let png = encode_indexed_preserving(
            width,
            height,
            depth,
            &indices,
            &[0, 0, 0, 255, 255, 255],
            Some(&[0, 255]),
        )
        .unwrap();
        let native = decode_png_native(&png, false).unwrap();
        assert_eq!(
            native.pixels.len(),
            (width as usize * depth as usize).div_ceil(8) * height as usize
        );
        let unpacked = decode_png_preserving(&png).unwrap();
        assert_eq!(unpacked.pixels, indices);
        let mut optimized = png;
        optimize_image(&mut optimized).unwrap();
        let result = decode_png_preserving(&optimized).unwrap();
        assert_eq!(result.bit_depth, depth);
        assert_eq!(result.palette, unpacked.palette);
        assert_eq!(result.trns, unpacked.trns);
    }
}

#[test]
fn packed_indexed_validation_still_rejects_out_of_palette_indices() {
    // A 2-bit sample of 3 cannot refer to this two-entry palette.
    let png = encode_indexed_preserving(
        68,
        68,
        2,
        &vec![3; 68 * 68],
        &[0, 0, 0, 255, 255, 255],
        None,
    )
    .unwrap();
    assert!(
        decode_png_native(&png, false)
            .unwrap_err()
            .contains("Palette index")
    );
}

#[test]
fn indexed_validation_finds_a_single_out_of_palette_index() {
    // One bad index anywhere is found, not only in the first bytes; the
    // largest valid index next to it is accepted and kept as decoded.
    for depth in [2u8, 4, 8] {
        let entries = (1usize << depth) - 1;
        let palette = (0..entries).flat_map(|i| [i as u8, 0, 255]).collect::<Vec<_>>();
        let (width, height) = (69u32, 70u32);
        let count = (width * height) as usize;
        for pixel in [count - 1, count / 2 + 1] {
            let mut indices = vec![0u8; count];
            indices[pixel] = (entries - 1) as u8;
            let png =
                encode_indexed_preserving(width, height, depth, &indices, &palette, None)
                    .unwrap();
            for unpack in [false, true] {
                let decoded = decode_png_native(&png, unpack).unwrap();
                if depth == 8 || unpack {
                    assert_eq!(decoded.pixels, indices, "{depth}-bit pixel {pixel}");
                }
            }
            indices[pixel] = entries as u8;
            let png =
                encode_indexed_preserving(width, height, depth, &indices, &palette, None)
                    .unwrap();
            for unpack in [false, true] {
                assert!(
                    decode_png_native(&png, unpack)
                        .unwrap_err()
                        .contains("Palette index"),
                    "{depth}-bit pixel {pixel} unpack {unpack}"
                );
            }
        }
    }
}

#[test]
fn safety_resize_predicts_rgba_header_for_rgb_color_keys() {
    let width = (258..=600)
        .find(|width| {
            let current = PngIhdr {
                width: *width,
                height: 68,
                bit_depth: 8,
                color_type: TRUECOLOR_RGB,
                interlace_method: 0,
            };
            !candidate_ihdr_is_linux_safe(*width, 68, 8, TRUECOLOR_RGB)
                && !candidate_ihdr_is_linux_safe(*width, 68, 8, TRUECOLOR_RGBA)
                && find_linux_safe_resize_target(current).is_some_and(|(w, h)| {
                    !candidate_ihdr_is_linux_safe(w, h, 8, TRUECOLOR_RGBA)
                })
        })
        .expect("color-type-dependent header fixture");
    let pixels = (0..width * 68)
        .flat_map(|i| {
            if i % 2 == 0 {
                [0, 0, 0]
            } else {
                [(i % 251 + 1) as u8, ((i / 251) % 251 + 1) as u8, 255]
            }
        })
        .collect::<Vec<_>>();
    let mut png = encode_rgb_png(width, 68, &pixels, Some(&[0; 6])).unwrap();
    optimize_image(&mut png).unwrap();
    assert_eq!(read_png_ihdr(&png).unwrap().color_type, TRUECOLOR_RGBA);
    assert!(!has_problem_character(&png).unwrap());
    let decoded = decode_png_preserving(&png).unwrap();
    assert!(
        decoded
            .pixels
            .chunks_exact(4)
            .any(|pixel| pixel[3] > 0 && pixel[3] < 255)
    );
}

// optimize_image resizes the pixels it already decoded instead of decoding
// the PNG a second time. That must give the same bytes as resizing from the
// encoded file.
#[test]
fn decoded_resize_matches_file_resize() {
    const WIDTH: u32 = 120;
    const HEIGHT: u32 = 100;
    let truecolor = |channels: usize| -> Vec<u8> {
        (0..WIDTH as usize * HEIGHT as usize * channels)
            .map(|i| ((i * 37 + i / 11 * 5) & 0xFF) as u8)
            .collect()
    };
    let rgb = truecolor(3);
    let key = [0, rgb[0], 0, rgb[1], 0, rgb[2]];
    let palette: Vec<u8> = (0..16u8).flat_map(|i| [i * 16, 255 - i * 9, i * 5]).collect();
    let indices: Vec<u8> = (0..WIDTH as usize * HEIGHT as usize)
        .map(|i| ((i * 7 + i / WIDTH as usize * 3) % 16) as u8)
        .collect();
    let cases = [
        ("RGB", encode_rgb_png(WIDTH, HEIGHT, &rgb, None).unwrap()),
        ("RGB+tRNS", encode_rgb_png(WIDTH, HEIGHT, &rgb, Some(&key)).unwrap()),
        ("RGBA", encode_rgba_png(WIDTH, HEIGHT, &truecolor(4)).unwrap()),
        (
            "4-bit indexed",
            encode_indexed_preserving(WIDTH, HEIGHT, 4, &indices, &palette, Some(&[0, 60, 120, 180]))
                .unwrap(),
        ),
    ];
    for (label, png) in cases {
        let mut expected = png.clone();
        resize_image(&mut expected, 101, 87).unwrap();

        // Decode exactly as optimize_image does.
        let decoded = if read_png_ihdr(&png).unwrap().color_type == INDEXED_PLTE {
            Decoded::Native(decode_png_native(&png, false).unwrap())
        } else {
            Decoded::Truecolor(decode_png_truecolor(&png).unwrap())
        };
        let mut actual = Vec::new();
        resize_decoded(&mut actual, decoded.into_resize_input().unwrap(), 101, 87).unwrap();
        assert!(actual == expected, "{label}: decoded resize differs from file resize");
    }
}

// Covers with up to 256 colors (alpha included; an RGB color key counts as
// transparent) become an indexed PNG whose palette lists the colors in
// order of first appearance. A 257th color keeps the cover truecolor.
#[test]
fn palette_conversion_limit() {
    const HEIGHT: u32 = 68;
    const KEY_INDEX: usize = 3;
    for (label, color_type, keyed) in [
        ("RGB", TRUECOLOR_RGB, false),
        ("RGB+tRNS", TRUECOLOR_RGB, true),
        ("RGBA", TRUECOLOR_RGBA, false),
    ] {
        let mut width = MIN_DIMS;
        while !candidate_ihdr_is_linux_safe(width, HEIGHT, 8, INDEXED_PLTE)
            || !candidate_ihdr_is_linux_safe(width, HEIGHT, 8, color_type)
        {
            width += 1;
        }
        let channels = if color_type == TRUECOLOR_RGBA { 4 } else { 3 };
        let color = |i: usize| -> [u8; 4] {
            let alpha = if channels == 4 && i % 5 == 0 { 128 } else { 255 };
            [(i & 0xFF) as u8, (i >> 8) as u8, (i * 7) as u8, alpha]
        };
        for colors in [1usize, 256, 257] {
            let pixel_count = (width * HEIGHT) as usize;
            let pixels: Vec<u8> = (0..pixel_count)
                .flat_map(|i| color(i % colors).into_iter().take(channels))
                .collect();
            let key = color(KEY_INDEX);
            let mut png = if channels == 4 {
                encode_rgba_png(width, HEIGHT, &pixels).unwrap()
            } else {
                let trns = [0, key[0], 0, key[1], 0, key[2]];
                encode_rgb_png(width, HEIGHT, &pixels, keyed.then_some(&trns[..])).unwrap()
            };
            optimize_image(&mut png).unwrap();

            let ihdr = read_png_ihdr(&png).unwrap();
            assert_eq!((ihdr.width, ihdr.height), (width, HEIGHT), "{label} {colors}: resized");
            if colors > 256 {
                assert_eq!(ihdr.color_type, color_type, "{label}: 257 colors not kept truecolor");
                continue;
            }
            assert_eq!((ihdr.color_type, ihdr.bit_depth), (INDEXED_PLTE, 8), "{label} {colors}");
            let decoded = decode_png_preserving(&png).unwrap();
            let palette = decoded.palette.unwrap();
            let trns = decoded.trns.unwrap_or_default();
            assert_eq!(palette.len(), colors * 3, "{label} {colors}: palette size");
            for i in 0..colors {
                let mut expected = color(i);
                if keyed && i == KEY_INDEX {
                    expected[3] = 0;
                }
                let alpha = trns.get(i).copied().unwrap_or(255);
                assert_eq!(
                    [palette[i * 3], palette[i * 3 + 1], palette[i * 3 + 2], alpha],
                    expected,
                    "{label} {colors}: palette entry {i} out of first-appearance order"
                );
            }
            assert!(
                decoded.pixels.iter().enumerate().all(|(i, index)| usize::from(*index) == i % colors),
                "{label} {colors}: pixel maps to the wrong palette index"
            );
        }
    }
}

fn encode_adam7_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    const PASSES: [(u32, u32, u32, u32); 7] = [
        (0, 0, 8, 8),
        (4, 0, 8, 8),
        (0, 4, 4, 8),
        (2, 0, 4, 4),
        (0, 2, 2, 4),
        (1, 0, 2, 2),
        (0, 1, 1, 2),
    ];
    let mut raw = Vec::new();
    for (x0, y0, dx, dy) in PASSES {
        if x0 >= width || y0 >= height {
            continue;
        }
        let mut y = y0;
        while y < height {
            raw.push(0); // filter None
            let mut x = x0;
            while x < width {
                let offset = ((y * width + x) * 4) as usize;
                raw.extend_from_slice(&rgba[offset..offset + 4]);
                x += dx;
            }
            y += dy;
        }
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw).unwrap();
    let compressed = encoder.finish().unwrap();

    let make_chunk = |kind: &[u8; 4], data: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 12);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut hasher = Hasher::new();
        hasher.update(kind);
        hasher.update(data);
        out.extend_from_slice(&hasher.finalize().to_be_bytes());
        out
    };

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, TRUECOLOR_RGBA, 0, 0, 1]);

    let mut png = Vec::new();
    png.extend_from_slice(&PNG_SIG);
    png.extend_from_slice(&make_chunk(&IHDR_SIG, &ihdr));
    png.extend_from_slice(&make_chunk(&IDAT_SIG, &compressed));
    png.extend_from_slice(&make_chunk(&IEND_SIG, &[]));
    png
}

#[test]
fn minimum_interlaced_rgba_deinterlaces_losslessly() {
    const WIDTH: u32 = 68;
    const HEIGHT: u32 = 68;
    let mut pixels = Vec::with_capacity((WIDTH * HEIGHT * 4) as usize);
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            pixels.extend_from_slice(&[
                ((x * 3 + y) & 0xFF) as u8,
                ((y * 3 + x) & 0xFF) as u8,
                ((x ^ y) & 0xFF) as u8,
                255,
            ]);
        }
    }
    let mut png = encode_adam7_rgba_png(WIDTH, HEIGHT, &pixels);
    assert_eq!(read_png_ihdr(&png).unwrap().interlace_method, 1);
    assert!(has_problem_character(&png).unwrap());

    optimize_image(&mut png).expect("68x68 interlaced RGBA must de-interlace losslessly");
    let ihdr = read_png_ihdr(&png).unwrap();
    assert_eq!((ihdr.width, ihdr.height, ihdr.interlace_method), (WIDTH, HEIGHT, 0));
    assert!(!has_problem_character(&png).unwrap());
    let decoded = decode_png_preserving(&png).unwrap();
    assert_eq!(decoded.pixels, pixels);
}

#[test]
fn lossless_rgb_color_key_promotion_at_delta_zero() {
    const WIDTH: u32 = 259;
    const HEIGHT: u32 = 68;
    assert!(!candidate_ihdr_is_linux_safe(WIDTH, HEIGHT, 8, TRUECOLOR_RGB));
    assert!(candidate_ihdr_is_linux_safe(WIDTH, HEIGHT, 8, TRUECOLOR_RGBA));
    let pixels = (0..WIDTH * HEIGHT)
        .flat_map(|i| {
            if i % 2 == 0 {
                [0, 0, 0]
            } else {
                [(i % 251 + 1) as u8, ((i / 251) % 251 + 1) as u8, 255]
            }
        })
        .collect::<Vec<_>>();
    let mut png = encode_rgb_png(WIDTH, HEIGHT, &pixels, Some(&[0; 6])).unwrap();
    optimize_image(&mut png).unwrap();
    let ihdr = read_png_ihdr(&png).unwrap();
    assert_eq!((ihdr.width, ihdr.height, ihdr.color_type), (WIDTH, HEIGHT, TRUECOLOR_RGBA));
    assert!(!has_problem_character(&png).unwrap());
    let decoded = decode_png_preserving(&png).unwrap();
    assert!(decoded.pixels.chunks_exact(4).all(|px| px[3] == 0 || px[3] == 255));
}

#[test]
fn double_band_indexed_resize_target_matches_brute_force_and_optimizes() {
    let brute_force_target = |current: PngIhdr| -> Option<(u32, u32)> {
        let max_w = super::MAX_RESIZE_DELTA.min(current.width - MIN_DIMS);
        let max_h = super::MAX_RESIZE_DELTA.min(current.height - MIN_DIMS);
        for total_delta in 0..=max_w + max_h {
            let first_w = total_delta.saturating_sub(max_h);
            let last_w = total_delta.min(max_w);
            let mut best = None;
            let mut best_dist = u64::MAX;
            for wd in first_w..=last_w {
                let hd = total_delta - wd;
                let cw = current.width - wd;
                let ch = current.height - hd;
                if !candidate_ihdr_is_linux_safe(cw, ch, current.bit_depth, current.color_type)
                {
                    continue;
                }
                let dist = (u64::from(wd) * u64::from(current.height))
                    .abs_diff(u64::from(hd) * u64::from(current.width));
                if best.is_none() || dist < best_dist {
                    best = Some((cw, ch));
                    best_dist = dist;
                }
            }
            if best.is_some() {
                return best;
            }
        }
        None
    };

    for (w, h, depth, ct) in [
        (2815u32, 2815u32, 1u8, INDEXED_PLTE),
        (2815, 100, 8, INDEXED_PLTE),
        (100, 2815, 4, INDEXED_PLTE),
        (3583, 3583, 2, INDEXED_PLTE),
        (68, 2560, 1, INDEXED_PLTE),
        (2560, 68, 1, INDEXED_PLTE),
    ] {
        let ihdr = PngIhdr {
            width: w,
            height: h,
            bit_depth: depth,
            color_type: ct,
            interlace_method: 0,
        };
        assert_eq!(
            find_linux_safe_resize_target(ihdr),
            brute_force_target(ihdr),
            "1D pre-filter mismatch for {w}x{h} depth={depth}"
        );
    }

    // End-to-end optimization of a 2815x2815 1-bit indexed PNG (0x0AFF x 0x0AFF).
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    const WIDTH: u32 = 2815;
    const HEIGHT: u32 = 2815;
    let row_bytes = (WIDTH as usize).div_ceil(8);
    let mut raw = Vec::with_capacity((row_bytes + 1) * HEIGHT as usize);
    for _ in 0..HEIGHT {
        raw.push(0);
        raw.resize(raw.len() + row_bytes, 0x55);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&raw).unwrap();
    let compressed = encoder.finish().unwrap();

    let make_chunk = |kind: &[u8; 4], data: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 12);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut hasher = Hasher::new();
        hasher.update(kind);
        hasher.update(data);
        out.extend_from_slice(&hasher.finalize().to_be_bytes());
        out
    };

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&WIDTH.to_be_bytes());
    ihdr.extend_from_slice(&HEIGHT.to_be_bytes());
    ihdr.extend_from_slice(&[1, INDEXED_PLTE, 0, 0, 0]);
    let mut png = Vec::new();
    png.extend_from_slice(&super::PNG_SIG);
    png.extend_from_slice(&make_chunk(&super::IHDR_SIG, &ihdr));
    png.extend_from_slice(&make_chunk(&super::PLTE_SIG, &[0, 0, 0, 255, 255, 255]));
    png.extend_from_slice(&make_chunk(&super::IDAT_SIG, &compressed));
    png.extend_from_slice(&make_chunk(&IEND_SIG, &[]));

    optimize_image(&mut png).expect("2815x2815 double-band indexed PNG must optimize");
    let out_ihdr = read_png_ihdr(&png).unwrap();
    assert!((2555..=2559).contains(&out_ihdr.width));
    assert!((2555..=2559).contains(&out_ihdr.height));
    assert_eq!((out_ihdr.bit_depth, out_ihdr.color_type), (1, INDEXED_PLTE));
    assert!(!super::has_problem_character(&png).unwrap());
}

#[test]
fn separable_truecolor_resize_matches_2d_reference() {
    let reference = |src: &[u8], w: u32, h: u32, nw: u32, nh: u32, ch: usize| -> Vec<u8> {
        let mut out = vec![0u8; (nw as usize) * (nh as usize) * ch];
        let xr = w as f64 / nw as f64;
        let yr = h as f64 / nh as f64;
        for y in 0..nh {
            let sy = ((y as f64 + 0.5) * yr - 0.5).clamp(0.0, (h - 1) as f64);
            let y0 = sy.floor() as u32;
            let y1 = (y0 + 1).min(h - 1);
            let wy1 = (sy - y0 as f64) as f32;
            let wy0 = 1.0 - wy1;
            for x in 0..nw {
                let sx = ((x as f64 + 0.5) * xr - 0.5).clamp(0.0, (w - 1) as f64);
                let x0 = sx.floor() as u32;
                let x1 = (x0 + 1).min(w - 1);
                let wx1 = (sx - x0 as f64) as f32;
                let wx0 = 1.0 - wx1;
                let p00 = ((y0 as usize) * (w as usize) + x0 as usize) * ch;
                let p10 = ((y0 as usize) * (w as usize) + x1 as usize) * ch;
                let p01 = ((y1 as usize) * (w as usize) + x0 as usize) * ch;
                let p11 = ((y1 as usize) * (w as usize) + x1 as usize) * ch;
                let mut w00 = wx0 * wy0;
                let mut w10 = wx1 * wy0;
                let mut w01 = wx0 * wy1;
                let mut w11 = wx1 * wy1;
                let mut alpha = 1.0f32;
                let dst = ((y as usize) * (nw as usize) + x as usize) * ch;
                if ch == 4 {
                    w00 *= src[p00 + 3] as f32;
                    w10 *= src[p10 + 3] as f32;
                    w01 *= src[p01 + 3] as f32;
                    w11 *= src[p11 + 3] as f32;
                    alpha = (w00 + w10) + (w01 + w11);
                    if alpha < 0.5 {
                        continue;
                    }
                    out[dst + 3] = alpha.round().clamp(0.0, 255.0) as u8;
                }
                for c in 0..3 {
                    let v = (w00 * src[p00 + c] as f32 + w10 * src[p10 + c] as f32)
                        + (w01 * src[p01 + c] as f32 + w11 * src[p11 + c] as f32);
                    out[dst + c] = (v / alpha).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
        out
    };

    const ALPHAS: [u8; 6] = [0, 1, 64, 128, 192, 255];
    for (w, h, nw, nh, ch, mixed_alpha) in [
        (71u32, 136u32, 71u32, 68u32, 3usize, false),
        (71, 136, 71, 68, 4, true),
        (137, 69, 68, 69, 3, false),
        (137, 69, 68, 69, 4, true),
        (103, 97, 81, 73, 3, false),
        (103, 97, 81, 73, 4, false),
        (103, 97, 81, 73, 4, true),
        (101, 99, 100, 98, 4, true),
    ] {
        let mut src = vec![0u8; (w as usize) * (h as usize) * ch];
        for y in 0..h {
            let opaque_row = !mixed_alpha || y % 4 == 0;
            for x in 0..w {
                let off = ((y as usize) * (w as usize) + x as usize) * ch;
                src[off] = ((x * 29 + y * 13) & 0xFF) as u8;
                src[off + 1] = ((x * 7 + y * 41) & 0xFF) as u8;
                src[off + 2] = (((x ^ y) * 17) & 0xFF) as u8;
                if ch == 4 {
                    src[off + 3] = if opaque_row {
                        255
                    } else {
                        ALPHAS[((x + y) as usize) % ALPHAS.len()]
                    };
                }
            }
        }
        let actual = super::resize_interleaved(&src, w, h, nw, nh, ch, false).unwrap();
        let expected = reference(&src, w, h, nw, nh, ch);
        assert_eq!(actual.len(), expected.len());
        for (i, (&a, &e)) in actual.iter().zip(expected.iter()).enumerate() {
            assert!(
                a.abs_diff(e) <= 1,
                "mismatch at byte {i} for {w}x{h}->{nw}x{nh} ch={ch}: got {a}, expected {e}"
            );
        }
    }
}
