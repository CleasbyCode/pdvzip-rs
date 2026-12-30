use std::borrow::Cow;
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(test)]
use crc32fast::Hasher;
use flate2::read::ZlibDecoder;
use flate2::{Compress, Compression, FlushCompress, Status};
use png::{BitDepth, ColorType, DecodeOptions, Decoder, Encoder, Transformations, Writer};

use crate::binary_utils::{CHUNK_OVERHEAD, checked_add, is_linux_problem_metacharacter};

pub type ImageResult<T> = Result<T, String>;

const INDEXED_PLTE: u8 = 3;
const TRUECOLOR_RGB: u8 = 2;
const TRUECOLOR_RGBA: u8 = 6;

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const IHDR_SIG: [u8; 4] = *b"IHDR";
const PLTE_SIG: [u8; 4] = *b"PLTE";
const TRNS_SIG: [u8; 4] = *b"tRNS";
const IDAT_SIG: [u8; 4] = *b"IDAT";
const IEND_SIG: [u8; 4] = *b"IEND";

const MIN_DIMS: u32 = 68;
const MAX_PLTE_DIMS: u32 = 4096;
const MAX_RGB_DIMS: u32 = 900;
const MAX_PALETTE_SIZE: usize = 256;
// Crossing an unsafe 256-value high-byte band (2560..2815, 3328..3583) takes up to 256.
const MAX_RESIZE_DELTA: u32 = 260;

const X_START: [usize; 7] = [0, 4, 0, 2, 0, 1, 0];
const Y_START: [usize; 7] = [0, 0, 4, 0, 2, 0, 1];
const X_STEP: [usize; 7] = [8, 8, 4, 4, 2, 2, 1];
const Y_STEP: [usize; 7] = [8, 8, 8, 4, 4, 2, 2];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PngIhdr {
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    interlace_method: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedColorType { Rgb, Rgba, Indexed, Unsupported }

#[derive(Debug, Clone)]
struct DecodedTruecolor {
    width: u32,
    height: u32,
    has_rgb_color_key: bool,
    channels: usize,
    pixels: Vec<u8>,
}

#[derive(Debug, Clone)]
struct DecodedPreserved {
    width: u32,
    height: u32,
    color_type: ParsedColorType,
    bit_depth: u8,
    packed: bool,
    pixels: Vec<u8>,
    palette: Option<Vec<u8>>,
    trns: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct CoverWarnings {
    pub animation: bool,
    pub orientation: bool,
}

fn read_be_u32(data: &[u8], index: usize) -> ImageResult<u32> {
    let bytes: [u8; 4] = data
        .get(index..index + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| "PNG Error: Truncated 32-bit field.".to_string())?;
    Ok(u32::from_be_bytes(bytes))
}

fn checked_mul(lhs: usize, rhs: usize, context: &str) -> ImageResult<usize> {
    lhs.checked_mul(rhs).ok_or_else(|| context.into())
}

fn vec_with_capacity(capacity: usize, context: &str) -> ImageResult<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(capacity).map_err(|_| context.to_string())?;
    Ok(out)
}

fn zeroed_vec(length: usize, context: &str) -> ImageResult<Vec<u8>> {
    let mut out = vec_with_capacity(length, context)?;
    out.resize(length, 0);
    Ok(out)
}

fn read_png_ihdr(png_data: &[u8]) -> ImageResult<PngIhdr> {
    if png_data.len() < 33 {
        return Err("PNG Error: File too small to contain a valid IHDR chunk.".into());
    }
    if png_data[..8] != PNG_SIG {
        return Err("PNG Error: Invalid signature.".into());
    }
    if png_data[12..16] != IHDR_SIG {
        return Err("PNG Error: First chunk is not IHDR.".into());
    }
    if read_be_u32(png_data, 8)? != 13 {
        return Err("PNG Error: Invalid IHDR data length.".into());
    }
    let (width, height) = (read_be_u32(png_data, 16)?, read_be_u32(png_data, 20)?);
    if width == 0 || height == 0 {
        return Err("PNG Error: Invalid zero image dimension.".into());
    }
    Ok(PngIhdr {
        width,
        height,
        bit_depth: png_data[24],
        color_type: png_data[25],
        interlace_method: png_data[28],
    })
}

fn validate_input_png_for_decode(ihdr: PngIhdr) -> ImageResult<()> {
    let valid_depth = match ihdr.color_type {
        INDEXED_PLTE => matches!(ihdr.bit_depth, 1 | 2 | 4 | 8),
        TRUECOLOR_RGB | TRUECOLOR_RGBA => ihdr.bit_depth == 8,
        _ => return Err("Image File Error: Unsupported PNG color type.".into()),
    };
    if !valid_depth {
        return Err("Image File Error: Unsupported PNG bit depth.".into());
    }
    if ihdr.width < MIN_DIMS || ihdr.height < MIN_DIMS {
        return Err("Image File Error: Cover image dimensions are too small.".into());
    }
    if ihdr.width > MAX_PLTE_DIMS || ihdr.height > MAX_PLTE_DIMS {
        return Err("Image File Error: Cover image dimensions exceed the supported limit.".into());
    }
    Ok(())
}

// PNG eXIf starts with TIFF. Read only the primary IFD orientation tag (0x0112).
fn needs_orientation_transform(exif: &[u8]) -> bool {
    let little = match exif.get(..4) {
        Some(b"II*\0") => true,
        Some(b"MM\0*") => false,
        _ => return false,
    };
    let word = |a: [u8; 2]| if little { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) };
    let dword = |a: [u8; 4]| if little { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) };
    let Some(&[a, b, c, d]) = exif.get(4..8) else { return false };
    let offset = dword([a, b, c, d]) as usize;
    if offset < 8 {
        return false;
    }
    let Some([a, b, entries @ ..]) = exif.get(offset..) else { return false };
    entries.chunks_exact(12).take(usize::from(word([*a, *b]))).any(|e| {
        word([e[0], e[1]]) == 0x0112
            && word([e[2], e[3]]) == 3
            && dword([e[4], e[5], e[6], e[7]]) == 1
            && (2..=8).contains(&word([e[8], e[9]]))
    })
}

// Returns the byte length through IEND.
fn validate_png_chunk_stream(
    png_data: &[u8],
    ihdr: PngIhdr,
    warnings: &mut CoverWarnings,
) -> ImageResult<usize> {
    let mut pos = PNG_SIG.len();
    let mut palette_entries = None::<usize>;
    let (mut saw_trns, mut saw_idat, mut idat_ended) = (false, false, false);

    while pos < png_data.len() {
        if CHUNK_OVERHEAD > png_data.len() - pos {
            return Err("PNG Error: Truncated chunk header.".into());
        }
        let data_len = read_be_u32(png_data, pos)? as usize;
        if data_len > png_data.len() - pos - CHUNK_OVERHEAD {
            return Err(format!("PNG Error: Chunk at offset 0x{pos:X} exceeds file size."));
        }
        let (name_start, data_start) = (pos + 4, pos + 8);
        let (data_end, chunk_end) = (data_start + data_len, data_start + data_len + 4);
        let kind = &png_data[name_start..data_start];
        if !kind.iter().all(u8::is_ascii_alphabetic) {
            return Err(format!("PNG Error: Invalid chunk type at offset 0x{pos:X}."));
        }
        if crc32fast::hash(&png_data[name_start..data_end]) != read_be_u32(png_data, data_end)? {
            return Err(format!("PNG Error: CRC mismatch for {} chunk.", String::from_utf8_lossy(kind)));
        }

        if kind == b"acTL" {
            warnings.animation = true;
        } else if kind == b"eXIf" {
            warnings.orientation |= needs_orientation_transform(&png_data[data_start..data_end]);
        }

        if kind == IHDR_SIG {
            if pos != PNG_SIG.len() || data_len != 13 {
                return Err("PNG Error: IHDR must be the first and only IHDR chunk.".into());
            }
        } else if kind == PLTE_SIG {
            if palette_entries.is_some() {
                return Err("PNG Error: Duplicate PLTE chunk.".into());
            }
            if saw_idat || saw_trns {
                return Err("PNG Error: PLTE must precede tRNS and IDAT.".into());
            }
            if data_len == 0 || data_len % 3 != 0 || data_len > MAX_PALETTE_SIZE * 3 {
                return Err("PNG Error: PLTE has an invalid length.".into());
            }
            let entries = data_len / 3;
            if ihdr.color_type == INDEXED_PLTE && entries > (1usize << ihdr.bit_depth) {
                return Err("PNG Error: PLTE has too many entries for the indexed bit depth.".into());
            }
            palette_entries = Some(entries);
        } else if kind == TRNS_SIG {
            if saw_trns {
                return Err("PNG Error: Duplicate tRNS chunk.".into());
            }
            if saw_idat {
                return Err("PNG Error: tRNS must precede IDAT.".into());
            }
            match ihdr.color_type {
                INDEXED_PLTE => {
                    let entries = palette_entries
                        .ok_or_else(|| "PNG Error: Indexed tRNS must follow PLTE.".to_string())?;
                    if data_len == 0 || data_len > entries {
                        return Err("PNG Error: Indexed tRNS has an invalid length.".into());
                    }
                }
                TRUECOLOR_RGB => {
                    if data_len != 6 {
                        return Err("PNG Error: RGB tRNS must contain exactly one color key.".into());
                    }
                }
                TRUECOLOR_RGBA => return Err("PNG Error: tRNS is not permitted for RGBA images.".into()),
                _ => return Err("PNG Error: tRNS is invalid for this color type.".into()),
            }
            saw_trns = true;
        } else if kind == IDAT_SIG {
            if idat_ended {
                return Err("PNG Error: IDAT chunks must be consecutive.".into());
            }
            if ihdr.color_type == INDEXED_PLTE && palette_entries.is_none() {
                return Err("PNG Error: Indexed image is missing PLTE before IDAT.".into());
            }
            saw_idat = true;
        } else if kind == IEND_SIG {
            if data_len != 0 {
                return Err("PNG Error: IEND chunk must have zero length.".into());
            }
            if !saw_idat {
                return Err("PNG Error: IEND encountered before IDAT.".into());
            }
            return Ok(chunk_end);
        } else if saw_idat {
            idat_ended = true;
        }
        pos = chunk_end;
    }

    Err(if saw_idat { "PNG Error: Missing IEND chunk." } else { "PNG Error: No IDAT chunk found." }.into())
}

fn pass_extent(full: usize, start: usize, step: usize) -> usize {
    full.saturating_sub(start).div_ceil(step)
}

fn filtered_pass_size(w: usize, h: usize, bpp: usize) -> ImageResult<usize> {
    const ERR: &str = "PNG Error: Inflated scanline size overflows the supported address space.";
    if w == 0 || h == 0 {
        return Ok(0);
    }
    let whole = checked_mul(w / 8, bpp, ERR)?;
    let partial = checked_add(checked_mul(w % 8, bpp, ERR)?, 7, ERR)? / 8;
    checked_mul(h, checked_add(checked_add(whole, partial, ERR)?, 1, ERR)?, ERR)
}

fn png_inflated_scanline_size(ihdr: PngIhdr) -> ImageResult<usize> {
    const ERR: &str = "PNG Error: Inflated scanline size overflows the supported address space.";
    let channels = match ihdr.color_type {
        INDEXED_PLTE => 1usize,
        TRUECOLOR_RGB => 3,
        TRUECOLOR_RGBA => 4,
        _ => return Err("PNG Error: Unsupported color type during decoder limit setup.".into()),
    };
    if ihdr.interlace_method > 1 {
        return Err("PNG Error: Unsupported interlace method during decoder limit setup.".into());
    }
    let bpp = checked_mul(channels, usize::from(ihdr.bit_depth), ERR)?;
    let w = usize::try_from(ihdr.width).map_err(|_| "PNG Error: Image width exceeds the supported address space.".to_string())?;
    let h = usize::try_from(ihdr.height).map_err(|_| "PNG Error: Image height exceeds the supported address space.".to_string())?;
    if ihdr.interlace_method == 0 {
        return filtered_pass_size(w, h, bpp);
    }
    (0..7).try_fold(0usize, |total, p| {
        checked_add(
            total,
            filtered_pass_size(pass_extent(w, X_START[p], X_STEP[p]), pass_extent(h, Y_START[p], Y_STEP[p]), bpp)?,
            ERR,
        )
    })
}

fn collect_idat_data(png_data: &[u8]) -> ImageResult<Cow<'_, [u8]>> {
    let mut data = Cow::Borrowed(&[][..]);
    let mut pos = PNG_SIG.len();
    while pos < png_data.len() {
        let len = read_be_u32(png_data, pos)? as usize;
        if &png_data[pos + 4..pos + 8] == IDAT_SIG {
            let slice = &png_data[pos + 8..pos + 8 + len];
            if data.is_empty() {
                data = Cow::Borrowed(slice);
            } else {
                let joined = data.to_mut();
                joined
                    .try_reserve(slice.len())
                    .map_err(|_| "PNG Error: IDAT data exceeds available memory.".to_string())?;
                joined.extend_from_slice(slice);
            }
        }
        pos += CHUNK_OVERHEAD + len;
    }
    Ok(data)
}

fn verify_idat_inflate_size(png_data: &[u8], ihdr: PngIhdr) -> ImageResult<()> {
    let expected = png_inflated_scanline_size(ihdr)?;
    let compressed = collect_idat_data(png_data)?;
    let mut decoder = ZlibDecoder::new(Cursor::new(compressed.as_ref()));
    let mut buf = [0u8; 32 * 1024];
    let mut total = 0usize;

    loop {
        let n = decoder.read(&mut buf).map_err(|e| format!("PNG Error: Failed to inflate IDAT data: {e}"))?;
        if n == 0 {
            break;
        }
        total = checked_add(total, n, "PNG Error: Inflated IDAT size overflows the supported address space.")?;
        if total > expected {
            return Err(format!("PNG Error: Inflated IDAT data exceeds the IHDR-derived limit of {expected} bytes."));
        }
    }
    if total != expected {
        return Err(format!(
            "PNG Error: Inflated IDAT size differs from the IHDR-derived size (expected {expected}, got {total})."
        ));
    }
    if decoder.total_in() != compressed.len() as u64 {
        return Err("PNG Error: IDAT data continues after the end of its zlib stream. The cover image may already be a pdvzip output; use the original PNG instead.".into());
    }
    Ok(())
}

// Compact chunks in place and zero unused RGB tRNS upper bytes (updating CRC if changed).
fn strip_and_copy_chunks(image_file_vec: &mut Vec<u8>, color_type: u8) -> ImageResult<()> {
    let (mut read_pos, mut write_pos) = (PNG_SIG.len(), PNG_SIG.len());
    while read_pos < image_file_vec.len() {
        let len = read_be_u32(image_file_vec, read_pos)? as usize;
        let size = CHUNK_OVERHEAD + len;
        let kind = &image_file_vec[read_pos + 4..read_pos + 8];
        let is_trns = kind == TRNS_SIG;
        if is_trns
            || kind == IHDR_SIG
            || kind == IDAT_SIG
            || kind == IEND_SIG
            || (color_type == INDEXED_PLTE && kind == PLTE_SIG)
        {
            if write_pos != read_pos {
                image_file_vec.copy_within(read_pos..read_pos + size, write_pos);
            }
            if is_trns && color_type == TRUECOLOR_RGB && len == 6 {
                let d = write_pos + 8;
                if (image_file_vec[d] | image_file_vec[d + 2] | image_file_vec[d + 4]) != 0 {
                    image_file_vec[d] = 0;
                    image_file_vec[d + 2] = 0;
                    image_file_vec[d + 4] = 0;
                    let crc = crc32fast::hash(&image_file_vec[write_pos + 4..d + 6]);
                    image_file_vec[d + 6..d + 10].copy_from_slice(&crc.to_be_bytes());
                }
            }
            write_pos += size;
        }
        read_pos += size;
    }
    image_file_vec.truncate(write_pos);
    Ok(())
}

fn has_problem_character(data: &[u8]) -> ImageResult<bool> {
    if data.len() < 0x21 {
        return Err("PNG Error: IHDR chunk is truncated after optimization.".into());
    }
    Ok(data[0x10..0x18]
        .iter()
        .chain(&data[0x1D..0x21])
        .copied()
        .any(is_linux_problem_metacharacter))
}

fn validate_truecolor_dimension_limit(ihdr: PngIhdr) -> ImageResult<()> {
    if ihdr.color_type == INDEXED_PLTE || (ihdr.width <= MAX_RGB_DIMS && ihdr.height <= MAX_RGB_DIMS) {
        return Ok(());
    }
    Err(
        "\nImage File Error: Dimensions of cover image are not within the supported range.\n\n\
         Supported ranges:\n\
          - PNG-32/24 Truecolor: [68 x 68] to [900 x 900]\n\
          - PNG-8 Indexed-Color: [68 x 68] to [4096 x 4096]\n\
         Incompatible image. Aborting."
            .into(),
    )
}

fn map_png_error(err: png::DecodingError) -> String {
    format!("PNG Error: Failed to decode image: {err}")
}

fn map_png_encode_error(err: png::EncodingError) -> String {
    format!("PNG Error: Failed to encode image: {err}")
}

fn strict_png_decoder(png_data: &[u8]) -> Decoder<Cursor<&[u8]>> {
    let mut opts = DecodeOptions::default();
    opts.set_ignore_adler32(false);
    opts.set_ignore_crc(true); // Already verified in validate_png_chunk_stream().
    opts.set_skip_ancillary_crc_failures(false);
    Decoder::new_with_options(Cursor::new(png_data), opts)
}

fn scatter_adam7<const N: usize>(
    reader: &mut png::Reader<Cursor<&[u8]>>,
    out: &mut [u8],
    info: &png::OutputInfo,
) -> ImageResult<()> {
    const INVALID: &str = "PNG Error: Inconsistent Adam7 scanlines.";
    for pass in 0..7 {
        let (dx, x0) = (X_STEP[pass], X_START[pass]);
        let count = pass_extent(info.width as usize, x0, dx);
        if count == 0 {
            continue;
        }
        for (line, y) in (Y_START[pass]..info.height as usize).step_by(Y_STEP[pass]).enumerate() {
            let row = reader.next_interlaced_row().map_err(map_png_error)?.ok_or_else(|| INVALID.to_string())?;
            let expected = png::Adam7Info::new(pass as u8 + 1, line as u32, count as u32);
            if !matches!(row.interlace(), png::InterlaceInfo::Adam7(actual) if *actual == expected)
                || row.data().len() != count * N
            {
                return Err(INVALID.into());
            }
            let start = y * info.line_size;
            let dst = &mut out[start + x0 * N..start + info.line_size];
            if dx == 1 {
                dst.copy_from_slice(row.data());
            } else {
                for (px, src) in dst.chunks_mut(dx * N).zip(row.data().chunks_exact(N)) {
                    px[..N].copy_from_slice(src);
                }
            }
        }
    }
    if reader.next_interlaced_row().map_err(map_png_error)?.is_some() {
        return Err(INVALID.into());
    }
    Ok(())
}

fn read_cover_frame(
    reader: &mut png::Reader<Cursor<&[u8]>>,
    out: &mut [u8],
) -> ImageResult<png::OutputInfo> {
    let (color_type, bit_depth) = reader.output_color_type();
    let header = reader.info();
    if !header.interlaced || bit_depth != BitDepth::Eight || header.animation_control.is_some() {
        return reader.next_frame(out).map_err(map_png_error);
    }
    let info = png::OutputInfo {
        width: header.width,
        height: header.height,
        color_type,
        bit_depth,
        line_size: reader.output_line_size(header.width),
    };
    match color_type {
        ColorType::Indexed => scatter_adam7::<1>(reader, out, &info)?,
        ColorType::Rgb => scatter_adam7::<3>(reader, out, &info)?,
        ColorType::Rgba => scatter_adam7::<4>(reader, out, &info)?,
        _ => return Err("PNG Error: Unsupported Adam7 color type.".into()),
    }
    Ok(info)
}

fn decode_png_truecolor(png_data: &[u8]) -> ImageResult<DecodedTruecolor> {
    let ihdr = read_png_ihdr(png_data)?;
    validate_input_png_for_decode(ihdr)?;
    verify_idat_inflate_size(png_data, ihdr)?;

    let mut decoder = strict_png_decoder(png_data);
    decoder.set_transformations(Transformations::EXPAND);
    let mut reader = decoder.read_info().map_err(map_png_error)?;
    let has_rgb_color_key = reader.info().color_type == ColorType::Rgb && reader.info().trns.is_some();
    let mut buf = zeroed_vec(reader.output_buffer_size(), "PNG Error: Decoded image buffer exceeds available memory.")?;
    let info = read_cover_frame(&mut reader, &mut buf)?;
    let used = info.buffer_size();
    reader.finish().map_err(map_png_error)?;
    buf.truncate(used);

    let channels = match info.color_type {
        ColorType::Rgb if used % 3 == 0 => 3,
        ColorType::Rgb => return Err("PNG Error: Decoded RGB buffer is truncated.".into()),
        ColorType::Rgba => 4,
        _ => return Err("PNG Error: Unexpected non-truecolor output after expansion.".into()),
    };
    let pixel_count = checked_mul(
        usize::try_from(info.width).map_err(|_| "PNG Error: Decoded image width is unsupported.".to_string())?,
        usize::try_from(info.height).map_err(|_| "PNG Error: Decoded image height is unsupported.".to_string())?,
        "PNG Error: Decoded image dimensions overflow.",
    )?;
    if buf.len() != checked_mul(pixel_count, channels, "PNG Error: Decoded truecolor buffer size overflow.")? {
        return Err("PNG Error: Decoded truecolor buffer length mismatch.".into());
    }
    Ok(DecodedTruecolor { width: info.width, height: info.height, has_rgb_color_key, channels, pixels: buf })
}

fn bit_depth_from_u8(bit_depth: u8) -> ImageResult<BitDepth> {
    match bit_depth {
        1 => Ok(BitDepth::One),
        2 => Ok(BitDepth::Two),
        4 => Ok(BitDepth::Four),
        8 => Ok(BitDepth::Eight),
        _ => Err("PNG Error: Unsupported indexed bit depth.".into()),
    }
}

#[cfg(test)]
fn decode_png_preserving(png_data: &[u8]) -> ImageResult<DecodedPreserved> {
    let png_size = validate_png_chunk_stream(png_data, read_png_ihdr(png_data)?, &mut CoverWarnings::default())?;
    assert_eq!(png_size, png_data.len(), "data after IEND");
    decode_png_native(png_data, true)
}

fn decode_png_native(png_data: &[u8], unpack_indices: bool) -> ImageResult<DecodedPreserved> {
    let ihdr = read_png_ihdr(png_data)?;
    validate_input_png_for_decode(ihdr)?;
    verify_idat_inflate_size(png_data, ihdr)?;

    let mut decoder = strict_png_decoder(png_data);
    decoder.set_transformations(Transformations::IDENTITY);
    let mut reader = decoder.read_info().map_err(map_png_error)?;

    let color_type = match reader.info().color_type {
        ColorType::Rgb => ParsedColorType::Rgb,
        ColorType::Rgba => ParsedColorType::Rgba,
        ColorType::Indexed => ParsedColorType::Indexed,
        _ => ParsedColorType::Unsupported,
    };
    let palette = reader.info().palette.as_deref().map(<[u8]>::to_vec);
    let trns = match (color_type, reader.info().trns.as_deref()) {
        (ParsedColorType::Rgb, Some([r, g, b])) => Some(vec![0, *r, 0, *g, 0, *b]),
        (_, Some(v)) => Some(v.to_vec()),
        (_, None) => None,
    };

    let mut encoded = zeroed_vec(reader.output_buffer_size(), "PNG Error: Decoded image buffer exceeds available memory.")?;
    let info = read_cover_frame(&mut reader, &mut encoded)?;
    reader.finish().map_err(map_png_error)?;
    encoded.truncate(info.buffer_size());

    if info.width != ihdr.width || info.height != ihdr.height {
        return Err("PNG Error: Decoded dimensions differ from IHDR.".into());
    }
    let w = usize::try_from(info.width).map_err(|_| "PNG Error: Decoded image width is unsupported.".to_string())?;
    let h = usize::try_from(info.height).map_err(|_| "PNG Error: Decoded image height is unsupported.".to_string())?;
    let pixel_count = checked_mul(w, h, "PNG Error: Decoded image dimensions overflow.")?;

    let pixels = match color_type {
        ParsedColorType::Indexed => {
            let depth = usize::from(ihdr.bit_depth);
            let pal = palette.as_deref().ok_or_else(|| "PNG Error: Indexed image is missing PLTE.".to_string())?;
            if pal.is_empty() || pal.len() % 3 != 0 || pal.len() > MAX_PALETTE_SIZE * 3 {
                return Err("PNG Error: Indexed image has an invalid palette.".into());
            }
            let pal_size = pal.len() / 3;
            if pal_size > (1usize << depth) {
                return Err("PNG Error: Palette has too many entries for its bit depth.".into());
            }
            if trns.as_ref().is_some_and(|a| a.len() > pal_size) {
                return Err("PNG Error: Indexed tRNS exceeds the palette size.".into());
            }
            if encoded.len() != checked_mul(info.line_size, h, "PNG Error: Packed indexed buffer size overflow.")? {
                return Err("PNG Error: Packed indexed buffer length mismatch.".into());
            }
            if pal_size < (1usize << depth) {
                let per_byte = 8 / depth;
                let mut highest = 0u8;
                for slot in 0..per_byte {
                    let shift = 8 - depth * (slot + 1);
                    let mask = (((1u16 << depth) - 1) << shift) as u8;
                    let used = (w + per_byte - 1 - slot) / per_byte;
                    let slot_max = encoded
                        .chunks_exact(info.line_size)
                        .map(|row| row[..used].iter().fold(0u8, |m, &b| m.max(b & mask)))
                        .fold(0u8, u8::max);
                    highest = highest.max(slot_max >> shift);
                }
                if usize::from(highest) >= pal_size {
                    return Err("PNG Error: Palette index exceeds PLTE size.".into());
                }
            }
            if unpack_indices {
                let mut unpacked = vec_with_capacity(pixel_count, "PNG Error: Unpacked indexed image exceeds available memory.")?;
                let mask = ((1u16 << depth) - 1) as u8;
                for row in encoded.chunks_exact(info.line_size) {
                    unpacked.extend((0..w).map(|x| {
                        let bit = x * depth;
                        (row[bit / 8] >> (8 - depth - bit % 8)) & mask
                    }));
                }
                unpacked
            } else {
                encoded
            }
        }
        ParsedColorType::Rgb | ParsedColorType::Rgba => {
            let ch = if color_type == ParsedColorType::Rgb { 3 } else { 4 };
            if encoded.len() != checked_mul(pixel_count, ch, "PNG Error: Decoded truecolor buffer size overflow.")? {
                return Err("PNG Error: Decoded truecolor buffer length mismatch.".into());
            }
            if color_type == ParsedColorType::Rgb && trns.as_ref().is_some_and(|k| k.len() != 6) {
                return Err("PNG Error: RGB tRNS must contain exactly one color key.".into());
            }
            encoded
        }
        ParsedColorType::Unsupported => return Err("Image File Error: Unsupported PNG color type.".into()),
    };

    Ok(DecodedPreserved {
        width: info.width,
        height: info.height,
        color_type,
        bit_depth: ihdr.bit_depth,
        packed: color_type == ParsedColorType::Indexed && ihdr.bit_depth < 8 && !unpack_indices,
        pixels,
        palette,
        trns,
    })
}

#[cfg(test)]
#[test]
fn invalid_encoder_parameters() {
    for (width, height) in [(0, 1), (1, 0), (u32::MAX, 1)] {
        assert!(encode_rgb_png(width, height, &[], None).is_err());
        assert!(encode_indexed_raw_rows(width, height, 1, &[], &[0; 3], None).is_err());
    }
    for depth in [1, 2, 4] {
        let palette = vec![0; 3 * ((1 << depth) + 1)];
        assert!(encode_indexed_raw_rows(1, 1, depth, &[0], &palette, None).is_err());
    }
    assert!(encode_indexed_raw_rows(1, 1, 255, &[0], &[0; 3], None).is_err());
}

fn validate_dimensions(width: u32, height: u32) -> ImageResult<()> {
    if width == 0 || height == 0 || width > i32::MAX as u32 || height > i32::MAX as u32 {
        return Err("PNG Error: Invalid image dimensions.".into());
    }
    Ok(())
}

fn validate_pixel_buffer(width: u32, height: u32, channels: usize, pixels: &[u8]) -> ImageResult<usize> {
    validate_dimensions(width, height)?;
    let pixel_count = checked_mul(
        usize::try_from(width).map_err(|_| "Image Error: Image width is unsupported.".to_string())?,
        usize::try_from(height).map_err(|_| "Image Error: Image height is unsupported.".to_string())?,
        "Image Error: Image dimensions overflow.",
    )?;
    if pixels.len() != checked_mul(pixel_count, channels, "Image Error: Image buffer size overflow.")? {
        return Err("Image Error: Image buffer length mismatch.".into());
    }
    Ok(pixel_count)
}

fn append_filtered_row(output: &mut Vec<u8>, row: &[u8], previous: &[u8], bpp: usize, scratch: &mut [u8]) {
    let paeth = |left: u8, up: u8, corner: u8| {
        let (a, b, c) = (i16::from(left), i16::from(up), i16::from(corner));
        let (pa, pb, pc) = ((b - c).abs(), (a - c).abs(), (a + b - 2 * c).abs());
        if pa <= pb && pa <= pc { left } else if pb <= pc { up } else { corner }
    };
    let start = output.len();
    let mut best = u64::MAX;
    for filter in 0..=4u8 {
        let (first, rest) = scratch.split_at_mut(bpp);
        for (i, out) in first.iter_mut().enumerate() {
            let up = previous[i];
            *out = row[i].wrapping_sub(match filter { 2 | 4 => up, 3 => up / 2, _ => 0 });
        }
        let cells = rest.iter_mut().zip(row[bpp..].iter().zip(row).zip(previous[bpp..].iter().zip(previous)));
        match filter {
            0 => cells.for_each(|(o, ((x, _), _))| *o = *x),
            1 => cells.for_each(|(o, ((x, l), _))| *o = x.wrapping_sub(*l)),
            2 => cells.for_each(|(o, ((x, _), (u, _)))| *o = x.wrapping_sub(*u)),
            3 => cells.for_each(|(o, ((x, l), (u, _)))| *o = x.wrapping_sub(((u16::from(*l) + u16::from(*u)) / 2) as u8)),
            _ => cells.for_each(|(o, ((x, l), (u, c)))| *o = x.wrapping_sub(paeth(*l, *u, *c))),
        }
        let sum = scratch.iter().map(|&b| u64::from((b as i8).unsigned_abs())).sum();
        if sum < best {
            best = sum;
            output.truncate(start);
            output.push(filter);
            output.extend_from_slice(scratch);
        }
    }
}

struct DeflatedBlock {
    data: Vec<u8>,
    adler: u32,
    input_size: usize,
}

fn deflate_block(input: &[u8], is_last: bool) -> ImageResult<DeflatedBlock> {
    const CTX: &str = "PNG Error: Compressed image data exceeds available memory.";
    let mut comp = Compress::new(Compression::new(6), false);
    let mut data = vec_with_capacity(input.len() / 4 + 1024, CTX)?;
    let flush = if is_last { FlushCompress::Finish } else { FlushCompress::Sync };
    loop {
        let consumed = comp.total_in() as usize;
        let status = comp
            .compress_vec(&input[consumed..], &mut data, flush)
            .map_err(|e| format!("PNG Error: Failed to compress image data: {e}"))?;
        let done = if is_last {
            status == Status::StreamEnd
        } else {
            comp.total_in() as usize == input.len() && data.len() < data.capacity()
        };
        if done {
            break;
        }
        data.try_reserve(data.capacity()).map_err(|_| CTX.to_string())?;
    }
    Ok(DeflatedBlock { data, adler: simd_adler32::adler32(&input), input_size: input.len() })
}

fn adler32_combine(first: u32, second: u32, second_size: usize) -> u32 {
    const BASE: u64 = 65_521;
    let (a1, b1) = (u64::from(first & 0xFFFF), u64::from(first >> 16));
    let (a2, b2) = (u64::from(second & 0xFFFF), u64::from(second >> 16));
    let a = (a1 + a2 + BASE - 1) % BASE;
    let b = (b1 + b2 + (second_size as u64 % BASE) * (a1 + BASE - 1)) % BASE;
    (b << 16 | a) as u32
}

fn write_idat(writer: &mut Writer<&mut Vec<u8>>, pixels: &[u8], height: u32, filter_bpp: usize) -> ImageResult<()> {
    const CTX: &str = "PNG Error: Image data exceeds available memory.";
    let rows = height as usize;
    if rows == 0 || pixels.is_empty() || pixels.len() % rows != 0 {
        return Err("Image Error: Image buffer length mismatch.".into());
    }
    let row_size = pixels.len() / rows;
    let rows_per_block = (512 * 1024 / (row_size + 1)).max(1);
    let block_count = rows.div_ceil(rows_per_block);

    let compress_block = |index: usize| -> ImageResult<DeflatedBlock> {
        let first = index * rows_per_block;
        let end = (first + rows_per_block).min(rows);
        let mut filtered = vec_with_capacity((end - first) * (row_size + 1), CTX)?;
        let zero_row = if filter_bpp != 0 && first == 0 { zeroed_vec(row_size, CTX)? } else { Vec::new() };
        let mut scratch = if filter_bpp == 0 { Vec::new() } else { zeroed_vec(row_size, CTX)? };
        for r in first..end {
            let start = r * row_size;
            let row = &pixels[start..start + row_size];
            if filter_bpp == 0 {
                filtered.push(0);
                filtered.extend_from_slice(row);
            } else {
                let prev = if r == 0 { &zero_row } else { &pixels[start - row_size..start] };
                append_filtered_row(&mut filtered, row, prev, filter_bpp, &mut scratch);
            }
        }
        deflate_block(&filtered, end == rows)
    };

    let next_block = AtomicUsize::new(0);
    let run_worker = || -> ImageResult<Vec<(usize, DeflatedBlock)>> {
        let mut done = Vec::new();
        loop {
            let idx = next_block.fetch_add(1, Ordering::Relaxed);
            if idx >= block_count {
                return Ok(done);
            }
            done.push((idx, compress_block(idx)?));
        }
    };
    let threads = std::thread::available_parallelism().map_or(1, usize::from).min(8).min(block_count);
    let mut blocks = std::thread::scope(|scope| {
        let handles: Vec<_> = (1..threads)
            .map_while(|_| std::thread::Builder::new().spawn_scoped(scope, run_worker).ok())
            .collect();
        let mut blocks = run_worker()?;
        for h in handles {
            blocks.extend(h.join().map_err(|_| "PNG Error: Image compression failed.".to_string())??);
        }
        Ok::<_, String>(blocks)
    })?;
    blocks.sort_unstable_by_key(|(i, _)| *i);

    let comp_size: usize = blocks.iter().map(|(_, b)| b.data.len()).sum();
    let mut idat = vec_with_capacity(comp_size + 6, CTX)?;
    idat.extend_from_slice(&[0x78, 0x9C]);
    let mut adler = 1u32;
    for (_, block) in &blocks {
        idat.extend_from_slice(&block.data);
        adler = adler32_combine(adler, block.adler, block.input_size);
    }
    idat.extend_from_slice(&adler.to_be_bytes());
    writer.write_chunk(png::chunk::IDAT, &idat).map_err(map_png_encode_error)
}

fn encode_truecolor_png(
    width: u32,
    height: u32,
    color_type: ColorType,
    channels: usize,
    pixels: &[u8],
    trns: Option<&[u8]>,
) -> ImageResult<Vec<u8>> {
    validate_pixel_buffer(width, height, channels, pixels)?;
    if trns.is_some_and(|k| k.len() != 6) {
        return Err("PNG Error: RGB tRNS must contain exactly one color key.".into());
    }
    let mut out = Vec::new();
    {
        let mut enc = Encoder::new(&mut out, width, height);
        enc.set_color(color_type);
        enc.set_depth(BitDepth::Eight);
        if let Some(key) = trns {
            enc.set_trns(key.to_vec());
        }
        let mut writer = enc.write_header().map_err(map_png_encode_error)?;
        write_idat(&mut writer, pixels, height, channels)?;
    }
    Ok(out)
}

fn encode_rgb_png(width: u32, height: u32, rgb: &[u8], trns: Option<&[u8]>) -> ImageResult<Vec<u8>> {
    encode_truecolor_png(width, height, ColorType::Rgb, 3, rgb, trns)
}

fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> ImageResult<Vec<u8>> {
    encode_truecolor_png(width, height, ColorType::Rgba, 4, rgba, None)
}

struct PaletteImage {
    indices: Vec<u8>,
    palette: Vec<u8>,
    trns: Option<Vec<u8>>,
}

struct PaletteIndexTable {
    keys: [u32; Self::TABLE_SIZE],
    values: [u8; Self::TABLE_SIZE],
    occupied: [bool; Self::TABLE_SIZE],
    hash_salt: u32,
    hash_mul: u32,
}

impl PaletteIndexTable {
    const TABLE_SIZE: usize = 512;
    const TABLE_MASK: usize = Self::TABLE_SIZE - 1;

    fn new() -> Self {
        use std::hash::BuildHasher as _;
        const { assert!(Self::TABLE_SIZE.is_power_of_two() && Self::TABLE_SIZE > MAX_PALETTE_SIZE); }
        let seed = std::collections::hash_map::RandomState::new().hash_one(0u64);
        Self {
            keys: [0; Self::TABLE_SIZE],
            values: [0; Self::TABLE_SIZE],
            occupied: [false; Self::TABLE_SIZE],
            hash_salt: seed as u32,
            hash_mul: ((seed >> 32) as u32) | 1,
        }
    }

    #[inline]
    fn find_or_insert(&mut self, key: u32, count: &mut usize) -> Option<u8> {
        let mut h = (key ^ self.hash_salt).wrapping_mul(self.hash_mul);
        h ^= h >> 16;
        h = h.wrapping_mul(0x7feb_352d);
        h ^= h >> 15;
        h = h.wrapping_mul(0x846c_a68b);
        let mut slot = ((h ^ (h >> 16)) as usize) & Self::TABLE_MASK;
        loop {
            if !self.occupied[slot] {
                if *count == MAX_PALETTE_SIZE {
                    return None;
                }
                let index = *count as u8;
                self.occupied[slot] = true;
                self.keys[slot] = key;
                self.values[slot] = index;
                *count += 1;
                return Some(index);
            }
            if self.keys[slot] == key {
                return Some(self.values[slot]);
            }
            slot = (slot + 1) & Self::TABLE_MASK;
        }
    }
}

fn palettize(width: u32, height: u32, pixels: &[u8], channels: usize) -> ImageResult<Option<PaletteImage>> {
    let pixel_count = validate_pixel_buffer(width, height, channels, pixels)?;
    let mut table = PaletteIndexTable::new();
    let mut palette_rgba = [[0u8; 4]; MAX_PALETTE_SIZE];
    let mut palette_len = 0usize;

    let row_width = usize::try_from(width).map_err(|_| "Image Error: Image width is unsupported.".to_string())?;
    let row_bytes = checked_mul(row_width, channels, "Image Error: Scanline size overflow.")?;
    let mut indices = vec_with_capacity(pixel_count, "Image Error: Indexed image exceeds available memory.")?;

    let (mut prev_key, mut prev_idx, mut have_prev) = (0u32, 0u8, false);
    let mut prev_row: Option<&[u8]> = None;

    for row in pixels.chunks_exact(row_bytes) {
        if prev_row == Some(row) {
            indices.extend_from_within(indices.len() - row_width..);
            continue;
        }
        for px in row.chunks_exact(channels) {
            let rgba = [px[0], px[1], px[2], if channels == 4 { px[3] } else { 0xff }];
            let key = u32::from_ne_bytes(rgba);
            if !have_prev || key != prev_key {
                let before = palette_len;
                let Some(idx) = table.find_or_insert(key, &mut palette_len) else {
                    return Ok(None);
                };
                if palette_len != before {
                    palette_rgba[before] = rgba;
                }
                prev_key = key;
                prev_idx = idx;
                have_prev = true;
            }
            indices.push(prev_idx);
        }
        prev_row = Some(row);
    }

    let mut palette = vec_with_capacity(
        checked_mul(palette_len, 3, "Image Error: Palette size overflow.")?,
        "Image Error: Palette exceeds available memory.",
    )?;
    let mut trns = vec_with_capacity(palette_len, "Image Error: Transparency palette exceeds available memory.")?;
    let mut last_non_opaque = None;
    for (i, c) in palette_rgba[..palette_len].iter().enumerate() {
        palette.extend_from_slice(&c[..3]);
        trns.push(c[3]);
        if c[3] != 0xFF {
            last_non_opaque = Some(i);
        }
    }
    Ok(Some(PaletteImage {
        indices,
        palette,
        trns: last_non_opaque.map(|i| { trns.truncate(i + 1); trns }),
    }))
}

fn pack_palette_indices(width: u32, height: u32, bit_depth: u8, indices: &[u8]) -> ImageResult<Vec<u8>> {
    validate_pixel_buffer(width, height, 1, indices)?;
    if !matches!(bit_depth, 1 | 2 | 4 | 8) {
        return Err("PNG Error: Unsupported indexed bit depth.".into());
    }
    let depth = usize::from(bit_depth);
    let w = usize::try_from(width).map_err(|_| "Image Error: Indexed width is unsupported.".to_string())?;
    let h = usize::try_from(height).map_err(|_| "Image Error: Indexed height is unsupported.".to_string())?;
    let row_bytes = checked_add(checked_mul(w, depth, "Image Error: Packed indexed row size overflow.")?, 7, "Image Error: Packed indexed row size overflow.")? / 8;
    let mut packed = zeroed_vec(
        checked_mul(row_bytes, h, "Image Error: Packed indexed image size overflow.")?,
        "Image Error: Packed indexed image exceeds available memory.",
    )?;
    let max_index = (1u16 << depth) - 1;
    for y in 0..h {
        let (in_row, out_row) = (y * w, y * row_bytes);
        for x in 0..w {
            let idx = indices[in_row + x];
            if u16::from(idx) > max_index {
                return Err("PNG Error: Palette index exceeds the indexed bit depth.".into());
            }
            let bit = checked_mul(x, depth, "Image Error: Packed indexed bit offset overflow.")?;
            packed[out_row + bit / 8] |= idx << (8 - depth - bit % 8);
        }
    }
    Ok(packed)
}

fn encode_indexed_raw_rows(
    width: u32,
    height: u32,
    bit_depth: u8,
    packed_rows: &[u8],
    palette: &[u8],
    trns: Option<&[u8]>,
) -> ImageResult<Vec<u8>> {
    validate_dimensions(width, height)?;
    let png_depth = bit_depth_from_u8(bit_depth)?;
    let stride = (width as usize).div_ceil(8 / usize::from(bit_depth));
    validate_pixel_buffer(stride as u32, height, 1, packed_rows)?;
    if palette.is_empty() || palette.len() % 3 != 0 || palette.len() > MAX_PALETTE_SIZE * 3 {
        return Err("PNG Error: Indexed image has an invalid palette.".into());
    }
    if palette.len() / 3 > (1usize << usize::from(bit_depth)) {
        return Err("PNG Error: Palette has too many entries for its bit depth.".into());
    }
    if trns.is_some_and(|a| a.len() > palette.len() / 3) {
        return Err("PNG Error: Indexed tRNS exceeds the palette size.".into());
    }

    let mut out = Vec::new();
    {
        let mut enc = Encoder::new(&mut out, width, height);
        enc.set_color(ColorType::Indexed);
        enc.set_depth(png_depth);
        enc.set_palette(palette.to_vec());
        if let Some(alpha) = trns {
            enc.set_trns(alpha.to_vec());
        }
        let mut writer = enc.write_header().map_err(map_png_encode_error)?;
        write_idat(&mut writer, packed_rows, height, 0)?;
    }
    Ok(out)
}

fn encode_indexed_preserving(
    width: u32,
    height: u32,
    bit_depth: u8,
    indices: &[u8],
    palette: &[u8],
    trns: Option<&[u8]>,
) -> ImageResult<Vec<u8>> {
    let packed = if bit_depth == 8 {
        validate_pixel_buffer(width, height, 1, indices)?;
        Cow::Borrowed(indices)
    } else {
        Cow::Owned(pack_palette_indices(width, height, bit_depth, indices)?)
    };
    encode_indexed_raw_rows(width, height, bit_depth, &packed, palette, trns)
}

#[derive(Clone, Copy)]
struct ResizeAxisSample {
    lower: usize,
    upper: usize,
    lower_weight: f32,
    upper_weight: f32,
}

fn nearest_coordinates(source: u32, target: u32) -> impl Iterator<Item = usize> {
    let (src, denom) = (u64::from(source), 2 * u64::from(target));
    (0..target).map(move |i| (((2 * u64::from(i) + 1) * src) / denom) as usize)
}

fn build_resize_axis_samples(source: u32, target: u32) -> Vec<ResizeAxisSample> {
    let (ratio, max_coord, max_idx) = (source as f64 / target as f64, (source - 1) as f64, (source - 1) as usize);
    (0..target)
        .map(|i| {
            let pos = ((i as f64 + 0.5) * ratio - 0.5).clamp(0.0, max_coord);
            let lower = pos.floor() as usize;
            let uw = (pos - lower as f64) as f32;
            ResizeAxisSample { lower, upper: (lower + 1).min(max_idx), lower_weight: 1.0 - uw, upper_weight: uw }
        })
        .collect()
}

struct CachedHorizontalRow {
    source_y: usize,
    all_opaque: bool,
    data: Vec<[f32; 4]>,
}

fn compute_horizontal_row_rgb(out: &mut CachedHorizontalRow, src: &[u8], width: usize, source_y: usize, xs: &[ResizeAxisSample]) {
    let row = &src[source_y * width * 3..(source_y + 1) * width * 3];
    out.source_y = source_y;
    out.all_opaque = true;
    if xs.len() == width {
        for (dst, px) in out.data.iter_mut().zip(row.chunks_exact(3)) {
            *dst = [px[0] as f32, px[1] as f32, px[2] as f32, 0.0];
        }
        return;
    }
    for (dst, s) in out.data.iter_mut().zip(xs) {
        let (l, r, lw, rw) = (s.lower * 3, s.upper * 3, s.lower_weight, s.upper_weight);
        *dst = [
            lw * row[l] as f32 + rw * row[r] as f32,
            lw * row[l + 1] as f32 + rw * row[r + 1] as f32,
            lw * row[l + 2] as f32 + rw * row[r + 2] as f32,
            0.0,
        ];
    }
}

fn compute_horizontal_row_rgba(out: &mut CachedHorizontalRow, src: &[u8], width: usize, source_y: usize, xs: &[ResizeAxisSample]) {
    let row = &src[source_y * width * 4..(source_y + 1) * width * 4];
    out.source_y = source_y;
    let mut alpha_and = 0xFFu8;
    if xs.len() == width {
        for (dst, px) in out.data.iter_mut().zip(row.chunks_exact(4)) {
            alpha_and &= px[3];
            let a = px[3] as f32;
            *dst = [px[0] as f32 * a, px[1] as f32 * a, px[2] as f32 * a, a];
        }
        out.all_opaque = alpha_and == 0xFF;
        return;
    }
    for (dst, s) in out.data.iter_mut().zip(xs) {
        let (l, r) = (s.lower * 4, s.upper * 4);
        let (la, ra) = (row[l + 3], row[r + 3]);
        alpha_and &= la & ra;
        let (lw, rw) = (s.lower_weight * la as f32, s.upper_weight * ra as f32);
        *dst = [
            lw * row[l] as f32 + rw * row[r] as f32,
            lw * row[l + 1] as f32 + rw * row[r + 1] as f32,
            lw * row[l + 2] as f32 + rw * row[r + 2] as f32,
            lw + rw,
        ];
    }
    out.all_opaque = alpha_and == 0xFF;
}

#[inline]
fn round_clamped_u8(value: f32) -> u8 {
    (f64::from(value.clamp(0.0, 255.0)) + 0.5) as u8
}

fn resize_truecolor_separable(
    src: &[u8],
    width: usize,
    channels: usize,
    xs: &[ResizeAxisSample],
    ys: &[ResizeAxisSample],
    out: &mut Vec<u8>,
) {
    let nw = xs.len();
    let mut cache = [
        CachedHorizontalRow { source_y: usize::MAX, all_opaque: true, data: vec![[0.0; 4]; nw] },
        CachedHorizontalRow { source_y: usize::MAX, all_opaque: true, data: vec![[0.0; 4]; nw] },
    ];
    let ensure_row = |c: &mut [CachedHorizontalRow; 2], target_y: usize, keep_y: usize| -> usize {
        if c[0].source_y == target_y { return 0; }
        if c[1].source_y == target_y { return 1; }
        let slot = usize::from(c[0].source_y == keep_y);
        if channels == 4 {
            compute_horizontal_row_rgba(&mut c[slot], src, width, target_y, xs);
        } else {
            compute_horizontal_row_rgb(&mut c[slot], src, width, target_y, xs);
        }
        slot
    };

    const INV_255: f32 = 1.0 / 255.0;
    for ysamp in ys {
        let single = ysamp.upper_weight == 0.0 || ysamp.lower == ysamp.upper;
        let (ti, bi) = if single {
            let i = ensure_row(&mut cache, ysamp.lower, ysamp.lower);
            (i, i)
        } else {
            (ensure_row(&mut cache, ysamp.lower, ysamp.upper), ensure_row(&mut cache, ysamp.upper, ysamp.lower))
        };
        let (top, bot, wy0, wy1) = (&cache[ti], &cache[bi], ysamp.lower_weight, ysamp.upper_weight);

        if channels == 3 {
            if single {
                for p in &top.data {
                    out.extend_from_slice(&[round_clamped_u8(p[0]), round_clamped_u8(p[1]), round_clamped_u8(p[2])]);
                }
            } else {
                for (t, b) in top.data.iter().zip(&bot.data) {
                    out.extend_from_slice(&[
                        round_clamped_u8(wy0 * t[0] + wy1 * b[0]),
                        round_clamped_u8(wy0 * t[1] + wy1 * b[1]),
                        round_clamped_u8(wy0 * t[2] + wy1 * b[2]),
                    ]);
                }
            }
        } else if top.all_opaque && (single || bot.all_opaque) {
            if single {
                for p in &top.data {
                    out.extend_from_slice(&[
                        round_clamped_u8(p[0] * INV_255),
                        round_clamped_u8(p[1] * INV_255),
                        round_clamped_u8(p[2] * INV_255),
                        255,
                    ]);
                }
            } else {
                for (t, b) in top.data.iter().zip(&bot.data) {
                    out.extend_from_slice(&[
                        round_clamped_u8((wy0 * t[0] + wy1 * b[0]) * INV_255),
                        round_clamped_u8((wy0 * t[1] + wy1 * b[1]) * INV_255),
                        round_clamped_u8((wy0 * t[2] + wy1 * b[2]) * INV_255),
                        255,
                    ]);
                }
            }
        } else {
            for x in 0..nw {
                let [r, g, b, a] = if single {
                    top.data[x]
                } else {
                    let (t, b) = (top.data[x], bot.data[x]);
                    [wy0 * t[0] + wy1 * b[0], wy0 * t[1] + wy1 * b[1], wy0 * t[2] + wy1 * b[2], wy0 * t[3] + wy1 * b[3]]
                };
                if a < 0.5 {
                    out.extend_from_slice(&[0, 0, 0, 0]);
                } else {
                    let inv = 1.0 / a;
                    out.extend_from_slice(&[
                        round_clamped_u8(r * inv),
                        round_clamped_u8(g * inv),
                        round_clamped_u8(b * inv),
                        round_clamped_u8(a),
                    ]);
                }
            }
        }
    }
}

fn resize_interleaved(
    src: &[u8],
    width: u32,
    height: u32,
    new_width: u32,
    new_height: u32,
    channels: usize,
    nearest: bool,
) -> ImageResult<Vec<u8>> {
    if width == 0 || height == 0 || new_width == 0 || new_height == 0 || channels == 0 {
        return Err("Image Error: Resize dimensions and channel count must be nonzero.".into());
    }
    validate_pixel_buffer(width, height, channels, src)?;
    let out_pixels = checked_mul(
        usize::try_from(new_width).map_err(|_| "Image Error: Resize width is unsupported.".to_string())?,
        usize::try_from(new_height).map_err(|_| "Image Error: Resize height is unsupported.".to_string())?,
        "Image Error: Resized image dimensions overflow.",
    )?;
    let mut out = vec_with_capacity(
        checked_mul(out_pixels, channels, "Image Error: Resized image buffer size overflow.")?,
        "Image Error: Resized image exceeds available memory.",
    )?;

    let src_width = width as usize;
    if nearest {
        let ys = nearest_coordinates(height, new_height);
        let stride = src_width * channels;
        if new_width == width {
            for y in ys {
                out.extend_from_slice(&src[y * stride..(y + 1) * stride]);
            }
        } else {
            let xs: Vec<_> = nearest_coordinates(width, new_width).collect();
            if channels == 1 && new_width < width && width - new_width < new_width / 8 {
                let mut runs = Vec::with_capacity((width - new_width + 1) as usize);
                let (mut start, mut end) = (xs[0], xs[0] + 1);
                for &x in &xs[1..] {
                    if x != end {
                        runs.push(start..end);
                        start = x;
                    }
                    end = x + 1;
                }
                runs.push(start..end);
                for y in ys {
                    let row = &src[y * stride..(y + 1) * stride];
                    for run in &runs {
                        out.extend_from_slice(&row[run.clone()]);
                    }
                }
                return Ok(out);
            }
            for y in ys {
                let row = &src[y * stride..(y + 1) * stride];
                if channels == 1 {
                    out.extend(xs.iter().map(|&x| row[x]));
                } else {
                    for &x in &xs {
                        out.extend_from_slice(&row[x * channels..(x + 1) * channels]);
                    }
                }
            }
        }
        return Ok(out);
    }

    if channels != 3 && channels != 4 {
        return Err("Image Error: Unsupported channel count for bilinear resize.".into());
    }
    let xs = build_resize_axis_samples(width, new_width);
    let ys = build_resize_axis_samples(height, new_height);
    resize_truecolor_separable(src, src_width, channels, &xs, &ys, &mut out);
    Ok(out)
}

#[cfg(test)]
fn resize_image(image_file_vec: &mut Vec<u8>, new_width: u32, new_height: u32) -> ImageResult<()> {
    let decoded = decode_png_preserving(image_file_vec)?;
    if (new_width, new_height) == (decoded.width, decoded.height) {
        return validate_resize_target(&decoded, new_width, new_height);
    }
    resize_decoded(image_file_vec, decoded, new_width, new_height)
}

fn validate_resize_target(decoded: &DecodedPreserved, nw: u32, nh: u32) -> ImageResult<()> {
    if nw < MIN_DIMS || nh < MIN_DIMS {
        return Err("Image Error: Resize target dimensions are below the minimum.".into());
    }
    if nw > decoded.width || nh > decoded.height {
        return Err("Image Error: Resize target must not exceed source dimensions.".into());
    }
    Ok(())
}

fn resize_decoded(
    image_file_vec: &mut Vec<u8>,
    mut decoded: DecodedPreserved,
    new_width: u32,
    new_height: u32,
) -> ImageResult<()> {
    validate_resize_target(&decoded, new_width, new_height)?;
    let same_size = (new_width, new_height) == (decoded.width, decoded.height);

    if decoded.color_type == ParsedColorType::Indexed && decoded.packed {
        let pal = decoded.palette.as_deref().ok_or_else(|| "PNG Error: Indexed image is missing PLTE.".to_string())?;
        let rows = if same_size {
            decoded.pixels
        } else {
            let r = resize_packed_indexed(&decoded.pixels, decoded.width, decoded.height, decoded.bit_depth, new_width, new_height)?;
            drop(decoded.pixels);
            r
        };
        *image_file_vec = encode_indexed_raw_rows(new_width, new_height, decoded.bit_depth, &rows, pal, decoded.trns.as_deref())?;
        return Ok(());
    }

    if decoded.color_type == ParsedColorType::Rgb {
        if let Some(key) = &decoded.trns {
            let cap = checked_mul(decoded.pixels.len() / 3, 4, "PNG Error: RGBA conversion size overflow.")?;
            let mut rgba = vec_with_capacity(cap, "PNG Error: RGBA conversion exceeds available memory.")?;
            let key = [key[1], key[3], key[5]];
            for px in decoded.pixels.chunks_exact(3) {
                rgba.extend_from_slice(px);
                rgba.push(if px == key { 0 } else { 255 });
            }
            decoded.pixels = rgba;
            decoded.color_type = ParsedColorType::Rgba;
            decoded.trns = None;
        }
    }

    let channels = match decoded.color_type {
        ParsedColorType::Indexed => 1,
        ParsedColorType::Rgb => 3,
        ParsedColorType::Rgba => 4,
        ParsedColorType::Unsupported => return Err("Image File Error: Unsupported PNG color type.".into()),
    };
    let resized = if same_size {
        validate_pixel_buffer(decoded.width, decoded.height, channels, &decoded.pixels)?;
        decoded.pixels
    } else {
        resize_interleaved(&decoded.pixels, decoded.width, decoded.height, new_width, new_height, channels, decoded.color_type == ParsedColorType::Indexed)?
    };

    *image_file_vec = match decoded.color_type {
        ParsedColorType::Indexed => encode_indexed_preserving(
            new_width,
            new_height,
            decoded.bit_depth,
            &resized,
            decoded.palette.as_deref().ok_or_else(|| "PNG Error: Indexed image is missing PLTE.".to_string())?,
            decoded.trns.as_deref(),
        )?,
        ParsedColorType::Rgb => encode_rgb_png(new_width, new_height, &resized, decoded.trns.as_deref())?,
        ParsedColorType::Rgba => encode_rgba_png(new_width, new_height, &resized)?,
        ParsedColorType::Unsupported => unreachable!(),
    };
    Ok(())
}

fn dimension_bytes_are_linux_safe(dimension: u32) -> bool {
    !dimension.to_be_bytes().into_iter().any(is_linux_problem_metacharacter)
}

fn candidate_ihdr_crc_is_linux_safe(width: u32, height: u32, bit_depth: u8, color_type: u8) -> bool {
    let mut ihdr = [0u8; 17];
    ihdr[0..4].copy_from_slice(&IHDR_SIG);
    ihdr[4..8].copy_from_slice(&width.to_be_bytes());
    ihdr[8..12].copy_from_slice(&height.to_be_bytes());
    ihdr[12] = bit_depth;
    ihdr[13] = color_type;
    !crc32fast::hash(&ihdr).to_be_bytes().into_iter().any(is_linux_problem_metacharacter)
}

fn candidate_ihdr_is_linux_safe(width: u32, height: u32, bit_depth: u8, color_type: u8) -> bool {
    dimension_bytes_are_linux_safe(width)
        && dimension_bytes_are_linux_safe(height)
        && candidate_ihdr_crc_is_linux_safe(width, height, bit_depth, color_type)
}

fn find_linux_safe_resize_target(current: PngIhdr) -> Option<(u32, u32)> {
    if candidate_ihdr_is_linux_safe(current.width, current.height, current.bit_depth, current.color_type) {
        return Some((current.width, current.height));
    }
    let scan_safe = |dim: u32| -> Option<(u32, [bool; (MAX_RESIZE_DELTA + 1) as usize], u32)> {
        let max_d = MAX_RESIZE_DELTA.min(dim - MIN_DIMS);
        let mut safe = [false; (MAX_RESIZE_DELTA + 1) as usize];
        let mut min_d = None;
        for d in 0..=max_d {
            if dimension_bytes_are_linux_safe(dim - d) {
                safe[d as usize] = true;
                min_d.get_or_insert(d);
            }
        }
        Some((max_d, safe, min_d?))
    };
    let (max_w, safe_w, min_w) = scan_safe(current.width)?;
    let (max_h, safe_h, min_h) = scan_safe(current.height)?;

    for total in (min_w + min_h).max(1)..=(max_w + max_h) {
        let (lo, hi) = (min_w.max(total.saturating_sub(max_h)), (total - min_h).min(max_w));
        let mut best = None;
        let mut best_dist = u64::MAX;
        for wd in lo..=hi {
            let hd = total - wd;
            if !safe_w[wd as usize] || !safe_h[hd as usize] {
                continue;
            }
            let (cw, ch) = (current.width - wd, current.height - hd);
            if !candidate_ihdr_crc_is_linux_safe(cw, ch, current.bit_depth, current.color_type) {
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
}

fn resize_packed_indexed(
    packed: &[u8],
    width: u32,
    height: u32,
    bit_depth: u8,
    new_width: u32,
    new_height: u32,
) -> ImageResult<Vec<u8>> {
    if !matches!(bit_depth, 1 | 2 | 4)
        || width == 0 || new_width == 0 || height == 0 || new_height == 0
        || new_width > width || new_height > height
    {
        return Err("Image Error: Invalid packed resize parameters.".into());
    }
    let depth = usize::from(bit_depth);
    let per_byte = 8 / depth;
    let (row_bytes, dst_bytes) = ((width as usize).div_ceil(per_byte), (new_width as usize).div_ceil(per_byte));
    if packed.len() != checked_mul(row_bytes, height as usize, "Image Error: Packed image size overflow.")? {
        return Err("PNG Error: Packed indexed buffer length mismatch.".into());
    }
    let mut out = vec_with_capacity(
        checked_mul(dst_bytes, new_height as usize, "Image Error: Resize overflow.")?,
        "Image Error: Resized image exceeds available memory.",
    )?;
    let ys = nearest_coordinates(height, new_height);
    if width == new_width {
        let padding = (per_byte - width as usize % per_byte) % per_byte * depth;
        for y in ys {
            out.extend_from_slice(&packed[y * row_bytes..(y + 1) * row_bytes]);
            *out.last_mut().unwrap() &= u8::MAX << padding;
        }
    } else {
        let mask = (1u8 << depth) - 1;
        let xs: Vec<_> = nearest_coordinates(width, new_width)
            .map(|x| (x / per_byte, 8 - depth - (x % per_byte) * depth))
            .collect();
        for y in ys {
            let row = &packed[y * row_bytes..(y + 1) * row_bytes];
            for group in xs.chunks(per_byte) {
                let mut byte = 0u8;
                for &(off, shift) in group {
                    byte = (byte << depth) | ((row[off] >> shift) & mask);
                }
                out.push(byte << ((per_byte - group.len()) * depth));
            }
        }
    }
    Ok(out)
}

fn linux_safe_resize_target(mut current: PngIhdr, has_rgb_color_key: bool) -> ImageResult<(u32, u32)> {
    if current.color_type == TRUECOLOR_RGB && has_rgb_color_key {
        current.color_type = TRUECOLOR_RGBA;
    }
    find_linux_safe_resize_target(current).ok_or_else(|| {
        "Image Error: Could not eliminate problem characters from IHDR within the resize iteration limit."
            .into()
    })
}

fn require_linux_safe_ihdr(image_file_vec: &[u8]) -> ImageResult<()> {
    if has_problem_character(image_file_vec)? {
        return Err(
            "Image Error: Post-resize IHDR still contains problem characters. Encoder produced an unexpected IHDR layout."
                .into(),
        );
    }
    Ok(())
}

pub fn trailing_data_note(removed_bytes: usize) -> String {
    let mut count = removed_bytes.to_string();
    let mut pos = count.len();
    while pos > 3 {
        pos -= 3;
        count.insert(pos, ',');
    }
    let unit = if removed_bytes == 1 { "byte" } else { "bytes" };
    format!("\nNote: Removed {count} {unit} of trailing data from the cover image.\n")
}

pub fn optimize_image(image_file_vec: &mut Vec<u8>) -> ImageResult<usize> {
    optimize_image_with_warnings(image_file_vec, &mut CoverWarnings::default())
}

pub fn optimize_image_with_warnings(
    image_file_vec: &mut Vec<u8>,
    warnings: &mut CoverWarnings,
) -> ImageResult<usize> {
    *warnings = CoverWarnings::default();
    let ihdr = read_png_ihdr(image_file_vec)?;
    validate_input_png_for_decode(ihdr)?;
    let png_size = validate_png_chunk_stream(image_file_vec, ihdr, warnings)?;
    let trailing_bytes = image_file_vec.len() - png_size;
    image_file_vec.truncate(png_size);

    let (decoded, has_rgb_color_key) = match ihdr.color_type {
        TRUECOLOR_RGB | TRUECOLOR_RGBA => {
            let decoded = decode_png_truecolor(image_file_vec)?;
            let (w, h) = (decoded.width, decoded.height);
            if let Some(pal) = palettize(w, h, &decoded.pixels, decoded.channels)? {
                drop(decoded);
                let pal_ihdr = PngIhdr { width: w, height: h, bit_depth: 8, color_type: INDEXED_PLTE, interlace_method: 0 };
                let (nw, nh) = linux_safe_resize_target(pal_ihdr, false)?;
                let indices = if (nw, nh) == (w, h) {
                    pal.indices
                } else {
                    resize_interleaved(&pal.indices, w, h, nw, nh, 1, true)?
                };
                *image_file_vec = encode_indexed_preserving(nw, nh, 8, &indices, &pal.palette, pal.trns.as_deref())?;
                require_linux_safe_ihdr(image_file_vec)?;
                return Ok(trailing_bytes);
            }
            let key = decoded.has_rgb_color_key;
            (Decoded::Truecolor(decoded), key)
        }
        INDEXED_PLTE => (Decoded::Native(decode_png_native(image_file_vec, false)?), false),
        _ => unreachable!("input validation rejects unsupported PNG color types"),
    };

    validate_truecolor_dimension_limit(ihdr)?;
    if !has_problem_character(image_file_vec)? {
        drop(decoded);
        strip_and_copy_chunks(image_file_vec, ihdr.color_type)?;
        return Ok(trailing_bytes);
    }
    let (nw, nh) = linux_safe_resize_target(ihdr, has_rgb_color_key)?;
    resize_decoded(image_file_vec, decoded.into_resize_input()?, nw, nh)?;
    require_linux_safe_ihdr(image_file_vec)?;
    Ok(trailing_bytes)
}

enum Decoded {
    Truecolor(DecodedTruecolor),
    Native(DecodedPreserved),
}

impl Decoded {
    fn into_resize_input(self) -> ImageResult<DecodedPreserved> {
        Ok(match self {
            Decoded::Native(native) => native,
            Decoded::Truecolor(tc) => DecodedPreserved {
                width: tc.width,
                height: tc.height,
                color_type: if tc.channels == 4 { ParsedColorType::Rgba } else { ParsedColorType::Rgb },
                bit_depth: 8,
                packed: false,
                pixels: tc.pixels,
                palette: None,
                trns: None,
            },
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod review_tests;
