use std::borrow::Cow;
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicUsize, Ordering};

use crc32fast::Hasher;
use flate2::read::ZlibDecoder;
use flate2::{Compress, Compression, FlushCompress, Status};
use png::{BitDepth, ColorType, DecodeOptions, Decoder, Encoder, Transformations, Writer};

use crate::binary_utils::{CHUNK_OVERHEAD, is_linux_problem_metacharacter};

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

const WIDTH_START: usize = 0x10;
const HEIGHT_END: usize = 0x18;
const CRC_START: usize = 0x1D;
const CRC_END: usize = 0x21;

const PNG_SIGNATURE_SIZE: usize = PNG_SIG.len();
const LENGTH_FIELD_SIZE: usize = 4;
const TYPE_FIELD_SIZE: usize = 4;

const MIN_DIMS: u32 = 68;
const MAX_PLTE_DIMS: u32 = 4096;
const MAX_RGB_DIMS: u32 = 900;
const MAX_PALETTE_SIZE: usize = 256;
// A problem byte in a dimension's high byte makes a whole 256-value band of
// that dimension unsafe (0x0A and 0x0D are the only such bytes reachable,
// giving the bands 2560-2815 and 3328-3583 for indexed covers up to 4096).
// Crossing a band takes a delta of up to 256, so the budget must exceed it;
// the bands are far enough apart that one crossing is enough.
const MAX_RESIZE_DELTA: u32 = 260;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PngIhdr {
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    interlace_method: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedColorType {
    Rgb,
    Rgba,
    Indexed,
    Unsupported,
}

// Truecolor pixels as decoded for palette conversion: 3 channels for RGB
// without a color key, otherwise 4 (an RGB color key expanded to alpha 0).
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

fn read_be_u32(data: &[u8], index: usize) -> ImageResult<u32> {
    if index > data.len() || 4 > (data.len() - index) {
        return Err("PNG Error: Truncated 32-bit field.".to_string());
    }
    Ok(u32::from_be_bytes([
        data[index],
        data[index + 1],
        data[index + 2],
        data[index + 3],
    ]))
}

fn read_png_ihdr(png_data: &[u8]) -> ImageResult<PngIhdr> {
    const MIN_IHDR_TOTAL_SIZE: usize = 33;
    const IHDR_LENGTH_INDEX: usize = 8;
    const IHDR_NAME_INDEX: usize = 12;
    const WIDTH_INDEX: usize = 16;
    const HEIGHT_INDEX: usize = 20;
    const BIT_DEPTH_INDEX: usize = 24;
    const COLOR_TYPE_INDEX: usize = 25;
    const INTERLACE_METHOD_INDEX: usize = 28;
    const IHDR_EXPECTED_DATA_LEN: usize = 13;

    if png_data.len() < MIN_IHDR_TOTAL_SIZE {
        return Err("PNG Error: File too small to contain a valid IHDR chunk.".to_string());
    }
    if png_data[0..PNG_SIG.len()] != PNG_SIG {
        return Err("PNG Error: Invalid signature.".to_string());
    }
    if png_data[IHDR_NAME_INDEX..IHDR_NAME_INDEX + IHDR_SIG.len()] != IHDR_SIG {
        return Err("PNG Error: First chunk is not IHDR.".to_string());
    }

    let ihdr_data_len = read_be_u32(png_data, IHDR_LENGTH_INDEX)? as usize;
    if ihdr_data_len != IHDR_EXPECTED_DATA_LEN {
        return Err("PNG Error: Invalid IHDR data length.".to_string());
    }

    let width = read_be_u32(png_data, WIDTH_INDEX)?;
    let height = read_be_u32(png_data, HEIGHT_INDEX)?;
    if width == 0 || height == 0 {
        return Err("PNG Error: Invalid zero image dimension.".to_string());
    }

    Ok(PngIhdr {
        width,
        height,
        bit_depth: png_data[BIT_DEPTH_INDEX],
        color_type: png_data[COLOR_TYPE_INDEX],
        interlace_method: png_data[INTERLACE_METHOD_INDEX],
    })
}

fn validate_input_png_for_decode(ihdr: PngIhdr) -> ImageResult<()> {
    let supported_color_type = matches!(
        ihdr.color_type,
        INDEXED_PLTE | TRUECOLOR_RGB | TRUECOLOR_RGBA
    );
    if !supported_color_type {
        return Err("Image File Error: Unsupported PNG color type.".to_string());
    }

    let supported_bit_depth = match ihdr.color_type {
        INDEXED_PLTE => matches!(ihdr.bit_depth, 1 | 2 | 4 | 8),
        TRUECOLOR_RGB | TRUECOLOR_RGBA => ihdr.bit_depth == 8,
        _ => false,
    };
    if !supported_bit_depth {
        return Err("Image File Error: Unsupported PNG bit depth.".to_string());
    }

    if ihdr.width < MIN_DIMS || ihdr.height < MIN_DIMS {
        return Err("Image File Error: Cover image dimensions are too small.".to_string());
    }
    if ihdr.width > MAX_PLTE_DIMS || ihdr.height > MAX_PLTE_DIMS {
        return Err(
            "Image File Error: Cover image dimensions exceed the supported limit.".to_string(),
        );
    }

    Ok(())
}

#[derive(Default)]
pub struct CoverWarnings {
    pub animation: bool,
    pub orientation: bool,
}

// PNG eXIf starts with TIFF. Read only the primary image directory.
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
    for entry in entries.chunks_exact(12).take(usize::from(word([*a, *b]))) {
        if word([entry[0], entry[1]]) == 0x0112 && word([entry[2], entry[3]]) == 3
            && dword([entry[4], entry[5], entry[6], entry[7]]) == 1
        {
            return (2..=8).contains(&word([entry[8], entry[9]]));
        }
    }
    false
}

// Returns the size of the PNG through its IEND chunk; anything after that is
// not part of the image.
fn validate_png_chunk_stream(
    png_data: &[u8],
    ihdr: PngIhdr,
    warnings: &mut CoverWarnings,
) -> ImageResult<usize> {
    let mut chunk_start = PNG_SIGNATURE_SIZE;
    let mut palette_entries = None::<usize>;
    let mut saw_trns = false;
    let mut saw_idat = false;
    let mut idat_sequence_ended = false;

    while chunk_start < png_data.len() {
        if CHUNK_OVERHEAD > png_data.len() - chunk_start {
            return Err("PNG Error: Truncated chunk header.".to_string());
        }

        let data_length = read_be_u32(png_data, chunk_start)? as usize;
        if data_length > png_data.len() - chunk_start - CHUNK_OVERHEAD {
            return Err(format!(
                "PNG Error: Chunk at offset 0x{chunk_start:X} exceeds file size."
            ));
        }

        let name_start = chunk_start + LENGTH_FIELD_SIZE;
        let data_start = name_start + TYPE_FIELD_SIZE;
        let data_end = data_start + data_length;
        let chunk_end = data_end + LENGTH_FIELD_SIZE;
        let chunk_type = &png_data[name_start..data_start];
        if !chunk_type.iter().all(u8::is_ascii_alphabetic) {
            return Err(format!(
                "PNG Error: Invalid chunk type at offset 0x{chunk_start:X}."
            ));
        }

        let mut hasher = Hasher::new();
        hasher.update(chunk_type);
        hasher.update(&png_data[data_start..data_end]);
        let stored_crc = read_be_u32(png_data, data_end)?;
        if hasher.finalize() != stored_crc {
            return Err(format!(
                "PNG Error: CRC mismatch for {} chunk.",
                String::from_utf8_lossy(chunk_type)
            ));
        }

        if chunk_type == b"acTL" {
            warnings.animation = true;
        } else if chunk_type == b"eXIf" {
            warnings.orientation |= needs_orientation_transform(&png_data[data_start..data_end]);
        }
        if chunk_equals(chunk_type, &IHDR_SIG) {
            if chunk_start != PNG_SIGNATURE_SIZE || data_length != 13 {
                return Err("PNG Error: IHDR must be the first and only IHDR chunk.".to_string());
            }
        } else if chunk_equals(chunk_type, &PLTE_SIG) {
            if palette_entries.is_some() {
                return Err("PNG Error: Duplicate PLTE chunk.".to_string());
            }
            if saw_idat || saw_trns {
                return Err("PNG Error: PLTE must precede tRNS and IDAT.".to_string());
            }
            if data_length == 0 || data_length % 3 != 0 || data_length > MAX_PALETTE_SIZE * 3 {
                return Err("PNG Error: PLTE has an invalid length.".to_string());
            }
            let entries = data_length / 3;
            if ihdr.color_type == INDEXED_PLTE && entries > (1usize << ihdr.bit_depth) {
                return Err(
                    "PNG Error: PLTE has too many entries for the indexed bit depth.".to_string(),
                );
            }
            palette_entries = Some(entries);
        } else if chunk_equals(chunk_type, &TRNS_SIG) {
            if saw_trns {
                return Err("PNG Error: Duplicate tRNS chunk.".to_string());
            }
            if saw_idat {
                return Err("PNG Error: tRNS must precede IDAT.".to_string());
            }
            match ihdr.color_type {
                INDEXED_PLTE => {
                    let entries = palette_entries
                        .ok_or_else(|| "PNG Error: Indexed tRNS must follow PLTE.".to_string())?;
                    if data_length == 0 || data_length > entries {
                        return Err("PNG Error: Indexed tRNS has an invalid length.".to_string());
                    }
                }
                TRUECOLOR_RGB => {
                    if data_length != 6 {
                        return Err(
                            "PNG Error: RGB tRNS must contain exactly one color key.".to_string()
                        );
                    }
                }
                TRUECOLOR_RGBA => {
                    return Err("PNG Error: tRNS is not permitted for RGBA images.".to_string());
                }
                _ => return Err("PNG Error: tRNS is invalid for this color type.".to_string()),
            }
            saw_trns = true;
        } else if chunk_equals(chunk_type, &IDAT_SIG) {
            if idat_sequence_ended {
                return Err("PNG Error: IDAT chunks must be consecutive.".to_string());
            }
            if ihdr.color_type == INDEXED_PLTE && palette_entries.is_none() {
                return Err("PNG Error: Indexed image is missing PLTE before IDAT.".to_string());
            }
            saw_idat = true;
        } else if chunk_equals(chunk_type, &IEND_SIG) {
            if data_length != 0 {
                return Err("PNG Error: IEND chunk must have zero length.".to_string());
            }
            if !saw_idat {
                return Err("PNG Error: IEND encountered before IDAT.".to_string());
            }
            return Ok(chunk_end);
        } else if saw_idat {
            idat_sequence_ended = true;
        }

        chunk_start = chunk_end;
    }

    if !saw_idat {
        return Err("PNG Error: No IDAT chunk found.".to_string());
    }
    Err("PNG Error: Missing IEND chunk.".to_string())
}

fn checked_mul(lhs: usize, rhs: usize, context: &str) -> ImageResult<usize> {
    lhs.checked_mul(rhs).ok_or_else(|| context.to_string())
}

fn checked_add(lhs: usize, rhs: usize, context: &str) -> ImageResult<usize> {
    lhs.checked_add(rhs).ok_or_else(|| context.to_string())
}

fn zeroed_vec(length: usize, context: &str) -> ImageResult<Vec<u8>> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| context.to_string())?;
    output.resize(length, 0);
    Ok(output)
}

fn vec_with_capacity(capacity: usize, context: &str) -> ImageResult<Vec<u8>> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(capacity)
        .map_err(|_| context.to_string())?;
    Ok(output)
}

fn filtered_pass_size(
    pass_width: usize,
    pass_height: usize,
    bits_per_pixel: usize,
) -> ImageResult<usize> {
    const OVERFLOW: &str =
        "PNG Error: Inflated scanline size overflows the supported address space.";

    if pass_width == 0 || pass_height == 0 {
        return Ok(0);
    }

    // ceil(pass_width * bits_per_pixel / 8), arranged to avoid multiplying the
    // full width by the bit count before division.
    let whole_bytes = checked_mul(pass_width / 8, bits_per_pixel, OVERFLOW)?;
    let remaining_bits = checked_mul(pass_width % 8, bits_per_pixel, OVERFLOW)?;
    let partial_bytes = checked_add(remaining_bits, 7, OVERFLOW)? / 8;
    let pixel_bytes = checked_add(whole_bytes, partial_bytes, OVERFLOW)?;
    let filtered_row_bytes = checked_add(pixel_bytes, 1, OVERFLOW)?;
    checked_mul(pass_height, filtered_row_bytes, OVERFLOW)
}

const X_START: [usize; 7] = [0, 4, 0, 2, 0, 1, 0];
const Y_START: [usize; 7] = [0, 0, 4, 0, 2, 0, 1];
const X_STEP: [usize; 7] = [8, 8, 4, 4, 2, 2, 1];
const Y_STEP: [usize; 7] = [8, 8, 8, 4, 4, 2, 2];

fn pass_extent(full: usize, start: usize, step: usize) -> usize {
    full.saturating_sub(start).div_ceil(step)
}

fn png_inflated_scanline_size(ihdr: PngIhdr) -> ImageResult<usize> {
    const OVERFLOW: &str =
        "PNG Error: Inflated scanline size overflows the supported address space.";

    let channels = match ihdr.color_type {
        INDEXED_PLTE => 1usize,
        TRUECOLOR_RGB => 3usize,
        TRUECOLOR_RGBA => 4usize,
        _ => return Err("PNG Error: Unsupported color type during decoder limit setup.".into()),
    };
    if ihdr.interlace_method > 1 {
        return Err("PNG Error: Unsupported interlace method during decoder limit setup.".into());
    }

    let bits_per_pixel = checked_mul(channels, usize::from(ihdr.bit_depth), OVERFLOW)?;
    let width = usize::try_from(ihdr.width)
        .map_err(|_| "PNG Error: Image width exceeds the supported address space.".to_string())?;
    let height = usize::try_from(ihdr.height)
        .map_err(|_| "PNG Error: Image height exceeds the supported address space.".to_string())?;

    if ihdr.interlace_method == 0 {
        return filtered_pass_size(width, height, bits_per_pixel);
    }

    let mut total = 0usize;
    for pass in 0..X_START.len() {
        let pass_width = pass_extent(width, X_START[pass], X_STEP[pass]);
        let pass_height = pass_extent(height, Y_START[pass], Y_STEP[pass]);
        total = checked_add(
            total,
            filtered_pass_size(pass_width, pass_height, bits_per_pixel)?,
            OVERFLOW,
        )?;
    }
    Ok(total)
}

// The chunks must already have passed validate_png_chunk_stream().
fn collect_idat_data(png_data: &[u8]) -> ImageResult<Cow<'_, [u8]>> {
    let mut data = Cow::Borrowed(&[][..]);
    let mut chunk_start = PNG_SIGNATURE_SIZE;
    while chunk_start < png_data.len() {
        let data_length = read_be_u32(png_data, chunk_start)? as usize;
        let data_start = chunk_start + LENGTH_FIELD_SIZE + TYPE_FIELD_SIZE;
        if chunk_equals(&png_data[chunk_start + LENGTH_FIELD_SIZE..data_start], &IDAT_SIG) {
            let slice = &png_data[data_start..data_start + data_length];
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
        chunk_start += CHUNK_OVERHEAD + data_length;
    }
    Ok(data)
}

// The chunks must already have passed validate_png_chunk_stream().
fn verify_idat_inflate_size(png_data: &[u8], ihdr: PngIhdr) -> ImageResult<()> {
    let expected = png_inflated_scanline_size(ihdr)?;
    let compressed = collect_idat_data(png_data)?;
    let compressed_len = compressed.len();
    let mut decoder = ZlibDecoder::new(Cursor::new(compressed.as_ref()));
    let mut buffer = [0u8; 32 * 1024];
    let mut total = 0usize;

    loop {
        let read = decoder
            .read(&mut buffer)
            .map_err(|err| format!("PNG Error: Failed to inflate IDAT data: {err}"))?;
        if read == 0 {
            break;
        }
        total = checked_add(
            total,
            read,
            "PNG Error: Inflated IDAT size overflows the supported address space.",
        )?;
        if total > expected {
            return Err(format!(
                "PNG Error: Inflated IDAT data exceeds the IHDR-derived limit of {expected} bytes."
            ));
        }
    }

    if total != expected {
        return Err(format!(
            "PNG Error: Inflated IDAT size differs from the IHDR-derived size (expected {expected}, got {total})."
        ));
    }
    // The decoder stops at the end of the zlib stream. Anything after it, such
    // as the ZIP that a pdvzip output carries in its last IDAT, is refused, as
    // the C++ build does.
    if decoder.total_in() != compressed_len as u64 {
        return Err("PNG Error: IDAT data continues after the end of its zlib stream. The cover image may already be a pdvzip output; use the original PNG instead.".to_string());
    }
    Ok(())
}

fn color_type_from_ihdr(value: u8) -> ParsedColorType {
    match value {
        TRUECOLOR_RGB => ParsedColorType::Rgb,
        TRUECOLOR_RGBA => ParsedColorType::Rgba,
        INDEXED_PLTE => ParsedColorType::Indexed,
        _ => ParsedColorType::Unsupported,
    }
}

fn chunk_equals(bytes: &[u8], sig: &[u8; 4]) -> bool {
    bytes.len() == 4 && bytes == sig
}

// The chunks must already have passed validate_png_chunk_stream().
// Normalizes any RGB tRNS chunk by zeroing its three unused upper bytes so
// third-party decoders that do not mask them still match the 8-bit key.
fn strip_and_copy_chunks(image_file_vec: &mut Vec<u8>, color_type: u8) -> ImageResult<()> {
    // In-place compaction: walk chunks once and shift kept chunks toward the
    // front without allocating a second image-sized buffer.
    let mut read_pos = PNG_SIGNATURE_SIZE;
    let mut write_pos = PNG_SIGNATURE_SIZE;
    while read_pos < image_file_vec.len() {
        let data_length = read_be_u32(image_file_vec, read_pos)? as usize;
        let chunk_size = CHUNK_OVERHEAD + data_length;
        let name_index = read_pos + LENGTH_FIELD_SIZE;
        let chunk_type = &image_file_vec[name_index..name_index + TYPE_FIELD_SIZE];
        let is_trns = chunk_equals(chunk_type, &TRNS_SIG);
        let keep_chunk = is_trns
            || [&IHDR_SIG, &IDAT_SIG, &IEND_SIG]
                .into_iter()
                .any(|kept| chunk_equals(chunk_type, kept))
            || (color_type == INDEXED_PLTE && chunk_equals(chunk_type, &PLTE_SIG));
        if keep_chunk {
            if write_pos != read_pos {
                image_file_vec.copy_within(read_pos..read_pos + chunk_size, write_pos);
            }
            if is_trns && color_type == TRUECOLOR_RGB && data_length == 6 {
                let data_start = write_pos + LENGTH_FIELD_SIZE + TYPE_FIELD_SIZE;
                if image_file_vec[data_start] != 0
                    || image_file_vec[data_start + 2] != 0
                    || image_file_vec[data_start + 4] != 0
                {
                    image_file_vec[data_start] = 0;
                    image_file_vec[data_start + 2] = 0;
                    image_file_vec[data_start + 4] = 0;
                    let crc_start = data_start + data_length;
                    let mut hasher = Hasher::new();
                    hasher.update(&image_file_vec[write_pos + LENGTH_FIELD_SIZE..crc_start]);
                    image_file_vec[crc_start..crc_start + LENGTH_FIELD_SIZE]
                        .copy_from_slice(&hasher.finalize().to_be_bytes());
                }
            }
            write_pos += chunk_size;
        }
        read_pos += chunk_size;
    }
    image_file_vec.truncate(write_pos);
    Ok(())
}

fn has_problem_character(image_file_vec: &[u8]) -> ImageResult<bool> {
    if image_file_vec.len() < CRC_END {
        return Err("PNG Error: IHDR chunk is truncated after optimization.".to_string());
    }

    let check_range = |start: usize, end: usize| -> bool {
        image_file_vec[start..end]
            .iter()
            .copied()
            .any(is_linux_problem_metacharacter)
    };

    Ok(check_range(WIDTH_START, HEIGHT_END) || check_range(CRC_START, CRC_END))
}

// validate_input_png_for_decode has already enforced [MIN_DIMS, MAX_PLTE_DIMS]
// and accepted only indexed, RGB and RGBA color types. Only images that stay
// truecolor after the palette-conversion attempt have the tighter 900x900 cap.
fn validate_truecolor_dimension_limit(ihdr: PngIhdr) -> ImageResult<()> {
    if ihdr.color_type == INDEXED_PLTE
        || (ihdr.width <= MAX_RGB_DIMS && ihdr.height <= MAX_RGB_DIMS)
    {
        return Ok(());
    }

    Err(
        "\nImage File Error: Dimensions of cover image are not within the supported range.\n\n\
         Supported ranges:\n\
          - PNG-32/24 Truecolor: [68 x 68] to [900 x 900]\n\
          - PNG-8 Indexed-Color: [68 x 68] to [4096 x 4096]\n\
         Incompatible image. Aborting."
            .to_string(),
    )
}

fn map_png_error(err: png::DecodingError) -> String {
    format!("PNG Error: Failed to decode image: {err}")
}

fn map_png_encode_error(err: png::EncodingError) -> String {
    format!("PNG Error: Failed to encode image: {err}")
}

// Called only after validate_png_chunk_stream() has verified every chunk CRC on
// the same bytes, so skip the duplicate CRC pass inside the png crate while
// keeping Adler-32 strict.
fn strict_png_decoder(png_data: &[u8]) -> Decoder<Cursor<&[u8]>> {
    let mut options = DecodeOptions::default();
    options.set_ignore_adler32(false);
    options.set_ignore_crc(true);
    options.set_skip_ancillary_crc_failures(false);
    Decoder::new_with_options(Cursor::new(png_data), options)
}

// The png crate unfilters and transforms each row. Scatter complete pixels
// with a constant width, copying the contiguous last pass one row at a time.
fn scatter_adam7<const N: usize>(
    reader: &mut png::Reader<Cursor<&[u8]>>,
    out: &mut [u8],
    info: &png::OutputInfo,
) -> ImageResult<()> {
    const INVALID: &str = "PNG Error: Inconsistent Adam7 scanlines.";
    for pass in 0..7 {
        let dx = X_STEP[pass];
        let x0 = X_START[pass];
        let count = pass_extent(info.width as usize, x0, dx);
        if count == 0 {
            continue;
        }
        let rows = (Y_START[pass]..info.height as usize).step_by(Y_STEP[pass]);
        for (line, y) in rows.enumerate() {
            let row = reader.next_interlaced_row().map_err(map_png_error)?
                .ok_or_else(|| INVALID.to_string())?;
            let expected = png::Adam7Info::new(pass as u8 + 1, line as u32, count as u32);
            if !matches!(row.interlace(), png::InterlaceInfo::Adam7(actual) if *actual == expected)
                || row.data().len() != count * N
            {
                return Err(INVALID.to_string());
            }
            let start = y * info.line_size;
            let dst = &mut out[start + x0 * N..start + info.line_size];
            if dx == 1 {
                dst.copy_from_slice(row.data());
            } else {
                for (pixel, src) in dst.chunks_mut(dx * N).zip(row.data().chunks_exact(N)) {
                    pixel[..N].copy_from_slice(src);
                }
            }
        }
    }
    if reader.next_interlaced_row().map_err(map_png_error)?.is_some() {
        return Err(INVALID.to_string());
    }
    Ok(())
}

fn read_cover_frame(
    reader: &mut png::Reader<Cursor<&[u8]>>,
    out: &mut [u8],
) -> ImageResult<png::OutputInfo> {
    let (color_type, bit_depth) = reader.output_color_type();
    let header = reader.info();
    // Keep packed bit assembly and APNG subframe geometry in the decoder.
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

// The chunks must already have passed validate_png_chunk_stream().
fn decode_png_truecolor(png_data: &[u8]) -> ImageResult<DecodedTruecolor> {
    let ihdr = read_png_ihdr(png_data)?;
    validate_input_png_for_decode(ihdr)?;
    verify_idat_inflate_size(png_data, ihdr)?;

    let mut decoder = strict_png_decoder(png_data);
    decoder.set_transformations(Transformations::EXPAND);

    let mut reader = decoder.read_info().map_err(map_png_error)?;
    let has_rgb_color_key =
        reader.info().color_type == ColorType::Rgb && reader.info().trns.is_some();
    let mut buf = zeroed_vec(
        reader.output_buffer_size(),
        "PNG Error: Decoded image buffer exceeds available memory.",
    )?;
    let out_info = read_cover_frame(&mut reader, &mut buf)?;
    let used = out_info.buffer_size();
    reader.finish().map_err(map_png_error)?;
    buf.truncate(used);

    // Keep key-free RGB as three channels; expanding it to opaque RGBA would
    // only cost a second image-sized buffer.
    let (channels, pixels) = match out_info.color_type {
        ColorType::Rgb => {
            if used % 3 != 0 {
                return Err("PNG Error: Decoded RGB buffer is truncated.".to_string());
            }
            (3, buf)
        }
        ColorType::Rgba => (4, buf),
        ColorType::Grayscale | ColorType::GrayscaleAlpha | ColorType::Indexed => {
            return Err("PNG Error: Unexpected non-truecolor output after expansion.".to_string());
        }
    };

    let pixel_count = checked_mul(
        usize::try_from(out_info.width)
            .map_err(|_| "PNG Error: Decoded image width is unsupported.".to_string())?,
        usize::try_from(out_info.height)
            .map_err(|_| "PNG Error: Decoded image height is unsupported.".to_string())?,
        "PNG Error: Decoded image dimensions overflow.",
    )?;
    let expected_len = checked_mul(
        pixel_count,
        channels,
        "PNG Error: Decoded truecolor buffer size overflow.",
    )?;
    if pixels.len() != expected_len {
        return Err("PNG Error: Decoded truecolor buffer length mismatch.".to_string());
    }

    Ok(DecodedTruecolor {
        width: out_info.width,
        height: out_info.height,
        has_rgb_color_key,
        channels,
        pixels,
    })
}

fn bit_depth_from_u8(bit_depth: u8) -> ImageResult<BitDepth> {
    match bit_depth {
        1 => Ok(BitDepth::One),
        2 => Ok(BitDepth::Two),
        4 => Ok(BitDepth::Four),
        8 => Ok(BitDepth::Eight),
        _ => Err("PNG Error: Unsupported indexed bit depth.".to_string()),
    }
}

// Test reference: the decode-then-resize path optimize_image avoids.
#[cfg(test)]
fn decode_png_preserving(png_data: &[u8]) -> ImageResult<DecodedPreserved> {
    let png_size = validate_png_chunk_stream(png_data, read_png_ihdr(png_data)?, &mut CoverWarnings::default())?;
    assert_eq!(png_size, png_data.len(), "data after IEND");
    decode_png_native(png_data, true)
}

// Validation uses native packed indices; resizing requests unpacked indices.
// The chunks must already have passed validate_png_chunk_stream().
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
    // png normalizes an 8-bit RGB color key from its six-byte on-disk form to
    // three raw sample bytes. Convert it back so re-encoding preserves tRNS.
    let trns = match (color_type, reader.info().trns.as_deref()) {
        (ParsedColorType::Rgb, Some([red, green, blue])) => {
            Some(vec![0, *red, 0, *green, 0, *blue])
        }
        (_, Some(value)) => Some(value.to_vec()),
        (_, None) => None,
    };

    let mut encoded_pixels = zeroed_vec(
        reader.output_buffer_size(),
        "PNG Error: Decoded image buffer exceeds available memory.",
    )?;
    let out_info = read_cover_frame(&mut reader, &mut encoded_pixels)?;
    reader.finish().map_err(map_png_error)?;
    encoded_pixels.truncate(out_info.buffer_size());

    if out_info.width != ihdr.width || out_info.height != ihdr.height {
        return Err("PNG Error: Decoded dimensions differ from IHDR.".to_string());
    }

    let width = usize::try_from(out_info.width)
        .map_err(|_| "PNG Error: Decoded image width is unsupported.".to_string())?;
    let height = usize::try_from(out_info.height)
        .map_err(|_| "PNG Error: Decoded image height is unsupported.".to_string())?;
    let pixel_count = checked_mul(
        width,
        height,
        "PNG Error: Decoded image dimensions overflow.",
    )?;

    let pixels = match color_type {
        ParsedColorType::Indexed => {
            let depth = usize::from(ihdr.bit_depth);
            let palette = palette
                .as_deref()
                .ok_or_else(|| "PNG Error: Indexed image is missing PLTE.".to_string())?;
            if palette.is_empty() || palette.len() % 3 != 0 || palette.len() > MAX_PALETTE_SIZE * 3 {
                return Err("PNG Error: Indexed image has an invalid palette.".to_string());
            }
            if palette.len() / 3 > (1usize << depth) {
                return Err(
                    "PNG Error: Palette has too many entries for its bit depth.".to_string()
                );
            }
            if trns
                .as_ref()
                .is_some_and(|alpha| alpha.len() > palette.len() / 3)
            {
                return Err("PNG Error: Indexed tRNS exceeds the palette size.".to_string());
            }

            let expected_packed = checked_mul(
                out_info.line_size,
                height,
                "PNG Error: Packed indexed buffer size overflow.",
            )?;
            if encoded_pixels.len() != expected_packed {
                return Err("PNG Error: Packed indexed buffer length mismatch.".to_string());
            }

            let palette_size = palette.len() / 3;
            if palette_size < 1usize << depth {
                // Some representable index has no entry. Take the maximum of
                // each index position in a byte separately, which vectorizes.
                let per_byte = 8 / depth;
                let mut highest = 0u8;
                for slot in 0..per_byte {
                    let shift = 8 - depth * (slot + 1);
                    let mask = (((1u16 << depth) - 1) << shift) as u8;
                    // Bytes of a row with an index here, not just padding.
                    let used = (width + per_byte - 1 - slot) / per_byte;
                    let slot_highest = encoded_pixels
                        .chunks_exact(out_info.line_size)
                        .map(|row| row[..used].iter().fold(0u8, |max, byte| max.max(byte & mask)))
                        .fold(0u8, u8::max);
                    highest = highest.max(slot_highest >> shift);
                }
                if usize::from(highest) >= palette_size {
                    return Err("PNG Error: Palette index exceeds PLTE size.".to_string());
                }
            }
            if unpack_indices {
                let mut unpacked = vec_with_capacity(
                    pixel_count,
                    "PNG Error: Unpacked indexed image exceeds available memory.",
                )?;
                let mask = ((1u16 << depth) - 1) as u8;
                for row in encoded_pixels.chunks_exact(out_info.line_size) {
                    unpacked.extend((0..width).map(|x| {
                        let bit = x * depth;
                        (row[bit / 8] >> (8 - depth - bit % 8)) & mask
                    }));
                }
                unpacked
            } else {
                encoded_pixels
            }
        }
        ParsedColorType::Rgb | ParsedColorType::Rgba => {
            let channels = if color_type == ParsedColorType::Rgb {
                3
            } else {
                4
            };
            let expected = checked_mul(
                pixel_count,
                channels,
                "PNG Error: Decoded truecolor buffer size overflow.",
            )?;
            if encoded_pixels.len() != expected {
                return Err("PNG Error: Decoded truecolor buffer length mismatch.".to_string());
            }
            if color_type == ParsedColorType::Rgb && trns.as_ref().is_some_and(|key| key.len() != 6)
            {
                return Err("PNG Error: RGB tRNS must contain exactly one color key.".to_string());
            }
            encoded_pixels
        }
        ParsedColorType::Unsupported => {
            return Err("Image File Error: Unsupported PNG color type.".to_string());
        }
    };

    let packed = color_type == ParsedColorType::Indexed && ihdr.bit_depth < 8 && !unpack_indices;
    Ok(DecodedPreserved {
        width: out_info.width,
        height: out_info.height,
        color_type,
        bit_depth: ihdr.bit_depth,
        packed,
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
        return Err("PNG Error: Invalid image dimensions.".to_string());
    }
    Ok(())
}

fn validate_pixel_buffer(
    width: u32,
    height: u32,
    channels: usize,
    pixels: &[u8],
) -> ImageResult<usize> {
    validate_dimensions(width, height)?;
    let pixel_count = checked_mul(
        usize::try_from(width)
            .map_err(|_| "Image Error: Image width is unsupported.".to_string())?,
        usize::try_from(height)
            .map_err(|_| "Image Error: Image height is unsupported.".to_string())?,
        "Image Error: Image dimensions overflow.",
    )?;
    let expected = checked_mul(
        pixel_count,
        channels,
        "Image Error: Image buffer size overflow.",
    )?;
    if pixels.len() != expected {
        return Err("Image Error: Image buffer length mismatch.".to_string());
    }
    Ok(pixel_count)
}

/// Writes `row` to `output` with the PNG filter whose bytes have the smallest
/// sum of absolute values, after that filter's type byte. `previous` is the
/// unfiltered row above, all zero for the first row.
fn append_filtered_row(output: &mut Vec<u8>, row: &[u8], previous: &[u8], bpp: usize, scratch: &mut [u8]) {
    let paeth = |left: u8, up: u8, corner: u8| {
        let (a, b, c) = (i16::from(left), i16::from(up), i16::from(corner));
        let (pa, pb, pc) = ((b - c).abs(), (a - c).abs(), (a + b - 2 * c).abs());
        if pa <= pb && pa <= pc {
            left
        } else if pb <= pc {
            up
        } else {
            corner
        }
    };
    let start = output.len();
    let mut best = u64::MAX;
    for filter in 0..=4u8 {
        let (first, rest) = scratch.split_at_mut(bpp);
        for (index, out) in first.iter_mut().enumerate() {
            let up = previous[index];
            *out = row[index].wrapping_sub(match filter {
                2 | 4 => up,
                3 => up / 2,
                _ => 0,
            });
        }
        let inputs = row[bpp..].iter().zip(row).zip(previous[bpp..].iter().zip(previous));
        let cells = rest.iter_mut().zip(inputs);
        // One loop per filter, so that each can be vectorized.
        match filter {
            0 => cells.for_each(|(out, ((x, _), _))| *out = *x),
            1 => cells.for_each(|(out, ((x, left), _))| *out = x.wrapping_sub(*left)),
            2 => cells.for_each(|(out, ((x, _), (up, _)))| *out = x.wrapping_sub(*up)),
            3 => cells.for_each(|(out, ((x, left), (up, _)))| {
                *out = x.wrapping_sub(((u16::from(*left) + u16::from(*up)) / 2) as u8);
            }),
            _ => cells.for_each(|(out, ((x, left), (up, corner)))| {
                *out = x.wrapping_sub(paeth(*left, *up, *corner));
            }),
        }
        let sum = scratch.iter().map(|&byte| u64::from((byte as i8).unsigned_abs())).sum();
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

/// Raw DEFLATE at level 6. Every block but the last ends on a byte boundary, so
/// that the blocks of one image can be joined.
fn deflate_block(input: &[u8], is_last: bool) -> ImageResult<DeflatedBlock> {
    const CONTEXT: &str = "PNG Error: Compressed image data exceeds available memory.";
    let mut compressor = Compress::new(Compression::new(6), false);
    let mut data = vec_with_capacity(input.len() / 4 + 1024, CONTEXT)?;
    let flush = if is_last { FlushCompress::Finish } else { FlushCompress::Sync };
    loop {
        let consumed = compressor.total_in() as usize;
        let status = compressor
            .compress_vec(&input[consumed..], &mut data, flush)
            .map_err(|err| format!("PNG Error: Failed to compress image data: {err}"))?;
        // A flush is complete once it leaves output space unused.
        let is_complete = if is_last {
            status == Status::StreamEnd
        } else {
            compressor.total_in() as usize == input.len() && data.len() < data.capacity()
        };
        if is_complete {
            break;
        }
        data.try_reserve(data.capacity())
            .map_err(|_| CONTEXT.to_string())?;
    }
    Ok(DeflatedBlock {
        data,
        adler: simd_adler32::adler32(&input),
        input_size: input.len(),
    })
}

/// The Adler-32 of two joined inputs, from the checksum of each.
fn adler32_combine(first: u32, second: u32, second_size: usize) -> u32 {
    const BASE: u64 = 65_521;
    let (a1, b1) = (u64::from(first & 0xFFFF), u64::from(first >> 16));
    let (a2, b2) = (u64::from(second & 0xFFFF), u64::from(second >> 16));
    let size = second_size as u64 % BASE;
    let a = (a1 + a2 + BASE - 1) % BASE;
    let b = (b1 + b2 + size * (a1 + BASE - 1)) % BASE;
    (b << 16 | a) as u32
}

/// Filters and compresses the image, then writes it as one IDAT chunk. The png
/// crate's default encoder favours speed: its files are up to several times
/// larger. Blocks of whole rows are compressed independently on several threads.
/// They depend only on the image, so the output is the same for any thread count.
/// `filter_bpp` is the bytes per pixel for row filters, or 0 to leave the rows
/// unfiltered, as suits palette indices.
fn write_idat(
    writer: &mut Writer<&mut Vec<u8>>,
    pixels: &[u8],
    height: u32,
    filter_bpp: usize,
) -> ImageResult<()> {
    const BLOCK_SIZE: usize = 512 * 1024;
    const MAX_THREADS: usize = 8;
    const ZLIB_HEADER: [u8; 2] = [0x78, 0x9C]; // 32 KiB window, default level
    const CONTEXT: &str = "PNG Error: Image data exceeds available memory.";

    let rows = height as usize;
    if rows == 0 || pixels.is_empty() || pixels.len() % rows != 0 {
        return Err("Image Error: Image buffer length mismatch.".to_string());
    }
    let row_size = pixels.len() / rows;
    let rows_per_block = (BLOCK_SIZE / (row_size + 1)).max(1);
    let block_count = rows.div_ceil(rows_per_block);

    let compress_block = |index: usize| -> ImageResult<DeflatedBlock> {
        let first_row = index * rows_per_block;
        let end_row = (first_row + rows_per_block).min(rows);
        let mut filtered = vec_with_capacity((end_row - first_row) * (row_size + 1), CONTEXT)?;
        // Packed palette rows already contain padding. They need only the filter byte.
        let zero_row = if filter_bpp != 0 && first_row == 0 {
            zeroed_vec(row_size, CONTEXT)?
        } else {
            Vec::new()
        };
        let mut scratch = if filter_bpp == 0 { Vec::new() } else { zeroed_vec(row_size, CONTEXT)? };
        for row_index in first_row..end_row {
            let start = row_index * row_size;
            let row = &pixels[start..start + row_size];
            if filter_bpp == 0 {
                filtered.push(0);
                filtered.extend_from_slice(row);
            } else {
                let previous = if row_index == 0 { &zero_row } else { &pixels[start - row_size..start] };
                append_filtered_row(&mut filtered, row, previous, filter_bpp, &mut scratch);
            }
        }
        deflate_block(&filtered, end_row == rows)
    };

    let next_block = AtomicUsize::new(0);
    let run_worker = || -> ImageResult<Vec<(usize, DeflatedBlock)>> {
        let mut finished = Vec::new();
        loop {
            let index = next_block.fetch_add(1, Ordering::Relaxed);
            if index >= block_count {
                return Ok(finished);
            }
            finished.push((index, compress_block(index)?));
        }
    };
    let thread_count = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_THREADS)
        .min(block_count);
    let mut blocks = std::thread::scope(|scope| {
        // If a thread cannot start, the others share its work.
        let handles: Vec<_> = (1..thread_count)
            .map_while(|_| std::thread::Builder::new().spawn_scoped(scope, run_worker).ok())
            .collect();
        let mut blocks = run_worker()?;
        for handle in handles {
            let finished = handle
                .join()
                .map_err(|_| "PNG Error: Image compression failed.".to_string())?;
            blocks.extend(finished?);
        }
        Ok::<_, String>(blocks)
    })?;
    blocks.sort_unstable_by_key(|(index, _)| *index);

    let compressed_size: usize = blocks.iter().map(|(_, block)| block.data.len()).sum();
    let mut idat = vec_with_capacity(compressed_size + 6, CONTEXT)?;
    idat.extend_from_slice(&ZLIB_HEADER);
    let mut adler = 1;
    for (_, block) in &blocks {
        idat.extend_from_slice(&block.data);
        adler = adler32_combine(adler, block.adler, block.input_size);
    }
    idat.extend_from_slice(&adler.to_be_bytes());
    writer.write_chunk(png::chunk::IDAT, &idat).map_err(map_png_encode_error)
}

fn encode_rgb_png(
    width: u32,
    height: u32,
    rgb: &[u8],
    trns: Option<&[u8]>,
) -> ImageResult<Vec<u8>> {
    validate_pixel_buffer(width, height, 3, rgb)?;
    if trns.is_some_and(|key| key.len() != 6) {
        return Err("PNG Error: RGB tRNS must contain exactly one color key.".to_string());
    }
    let mut out = Vec::<u8>::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Rgb);
        encoder.set_depth(BitDepth::Eight);
        if let Some(key) = trns {
            encoder.set_trns(key.to_vec());
        }
        let mut writer = encoder.write_header().map_err(map_png_encode_error)?;
        write_idat(&mut writer, rgb, height, 3)?;
    }
    Ok(out)
}

fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> ImageResult<Vec<u8>> {
    validate_pixel_buffer(width, height, 4, rgba)?;
    let mut out = Vec::<u8>::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Rgba);
        encoder.set_depth(BitDepth::Eight);
        let mut writer = encoder.write_header().map_err(map_png_encode_error)?;
        write_idat(&mut writer, rgba, height, 4)?;
    }
    Ok(out)
}

// An 8-bit palette image built from RGBA pixels, not yet encoded, so a safety
// resize can run on the indices before the only encode.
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
        const {
            assert!(Self::TABLE_SIZE.is_power_of_two() && Self::TABLE_SIZE > MAX_PALETTE_SIZE);
        }
        let seed = std::collections::hash_map::RandomState::new().hash_one(0u64);
        Self {
            keys: [0; Self::TABLE_SIZE],
            values: [0; Self::TABLE_SIZE],
            occupied: [false; Self::TABLE_SIZE],
            hash_salt: seed as u32,
            hash_mul: ((seed >> 32) as u32) | 1,
        }
    }

    // Per-instance random salt and odd multiplier prevent offline collision DoS.
    #[inline]
    fn hash(&self, mut key: u32) -> usize {
        key ^= self.hash_salt;
        key = key.wrapping_mul(self.hash_mul);
        key ^= key >> 16;
        key = key.wrapping_mul(0x7feb_352d);
        key ^= key >> 15;
        key = key.wrapping_mul(0x846c_a68b);
        key ^= key >> 16;
        (key as usize) & Self::TABLE_MASK
    }

    #[inline]
    fn find_or_insert(&mut self, key: u32, count: &mut usize) -> Option<u8> {
        let mut slot = self.hash(key);
        // The table is larger than the palette, so a free slot exists.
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

// Map RGB or RGBA pixels to 8-bit palette indices in one pass, numbering
// colors (alpha included) in order of first appearance. Stops at the first
// color past 256 and returns None: such an image stays truecolor.
fn palettize(
    width: u32,
    height: u32,
    pixels: &[u8],
    channels: usize,
) -> ImageResult<Option<PaletteImage>> {
    let pixel_count = validate_pixel_buffer(width, height, channels, pixels)?;
    let mut color_to_index = PaletteIndexTable::new();
    let mut palette_rgba = [[0u8; 4]; MAX_PALETTE_SIZE];
    let mut palette_len = 0usize;

    let row_width = usize::try_from(width)
        .map_err(|_| "Image Error: Image width is unsupported.".to_string())?;
    let row_bytes = checked_mul(row_width, channels, "Image Error: Scanline size overflow.")?;

    let mut indices = vec_with_capacity(
        pixel_count,
        "Image Error: Indexed image exceeds available memory.",
    )?;

    let mut previous_key = 0u32;
    let mut previous_idx = 0u8;
    let mut have_previous_key = false;
    let mut prev_row: Option<&[u8]> = None;

    for row in pixels.chunks_exact(row_bytes) {
        // Reuse already-computed palette indices when a scanline repeats the
        // previous one verbatim (common in screenshots, logos, diagrams, and
        // flat-color illustrations).
        if prev_row == Some(row) {
            indices.extend_from_within(indices.len() - row_width..);
            prev_row = Some(row);
            continue;
        }

        for px in row.chunks_exact(channels) {
            let alpha = if channels == 4 { px[3] } else { 0xff };
            let rgba = [px[0], px[1], px[2], alpha];
            let key = u32::from_ne_bytes(rgba);

            // Runs of one color are common in images with few colors.
            if !have_previous_key || key != previous_key {
                let before = palette_len;
                let Some(idx) = color_to_index.find_or_insert(key, &mut palette_len) else {
                    return Ok(None);
                };
                if palette_len != before {
                    palette_rgba[before] = rgba;
                }
                previous_key = key;
                previous_idx = idx;
                have_previous_key = true;
            }

            indices.push(previous_idx);
        }
        prev_row = Some(row);
    }

    let palette_capacity =
        checked_mul(palette_len, 3, "Image Error: Palette size overflow.")?;
    let mut palette = vec_with_capacity(
        palette_capacity,
        "Image Error: Palette exceeds available memory.",
    )?;
    let mut trns = vec_with_capacity(
        palette_len,
        "Image Error: Transparency palette exceeds available memory.",
    )?;
    let mut last_non_opaque = None::<usize>;

    for (i, color) in palette_rgba[..palette_len].iter().enumerate() {
        palette.extend_from_slice(&[color[0], color[1], color[2]]);
        trns.push(color[3]);
        if color[3] != 0xFF {
            last_non_opaque = Some(i);
        }
    }

    let trns = last_non_opaque.map(|last_idx| {
        trns.truncate(last_idx + 1);
        trns
    });
    Ok(Some(PaletteImage {
        indices,
        palette,
        trns,
    }))
}

fn pack_palette_indices(
    width: u32,
    height: u32,
    bit_depth: u8,
    indices: &[u8],
) -> ImageResult<Vec<u8>> {
    validate_pixel_buffer(width, height, 1, indices)?;
    let depth = usize::from(bit_depth);
    if !matches!(bit_depth, 1 | 2 | 4 | 8) {
        return Err("PNG Error: Unsupported indexed bit depth.".to_string());
    }

    let width = usize::try_from(width)
        .map_err(|_| "Image Error: Indexed width is unsupported.".to_string())?;
    let height = usize::try_from(height)
        .map_err(|_| "Image Error: Indexed height is unsupported.".to_string())?;
    let row_bits = checked_mul(
        width,
        depth,
        "Image Error: Packed indexed row size overflow.",
    )?;
    let row_bytes = checked_add(
        row_bits,
        7,
        "Image Error: Packed indexed row size overflow.",
    )? / 8;
    let packed_len = checked_mul(
        row_bytes,
        height,
        "Image Error: Packed indexed image size overflow.",
    )?;
    let mut packed = zeroed_vec(
        packed_len,
        "Image Error: Packed indexed image exceeds available memory.",
    )?;
    let max_index = (1u16 << depth) - 1;

    for y in 0..height {
        let input_row = y * width;
        let output_row = y * row_bytes;
        for x in 0..width {
            let index = indices[input_row + x];
            if u16::from(index) > max_index {
                return Err("PNG Error: Palette index exceeds the indexed bit depth.".to_string());
            }
            let bit_offset =
                checked_mul(x, depth, "Image Error: Packed indexed bit offset overflow.")?;
            let shift = 8usize - depth - (bit_offset % 8);
            packed[output_row + bit_offset / 8] |= index << shift;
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
        return Err("PNG Error: Indexed image has an invalid palette.".to_string());
    }
    let depth = usize::from(bit_depth);
    if palette.len() / 3 > (1usize << depth) {
        return Err("PNG Error: Palette has too many entries for its bit depth.".to_string());
    }
    if trns.is_some_and(|alpha| alpha.len() > palette.len() / 3) {
        return Err("PNG Error: Indexed tRNS exceeds the palette size.".to_string());
    }

    let mut out = Vec::<u8>::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Indexed);
        encoder.set_depth(png_depth);
        encoder.set_palette(palette.to_vec());
        if let Some(alpha) = trns {
            encoder.set_trns(alpha.to_vec());
        }
        let mut writer = encoder.write_header().map_err(map_png_encode_error)?;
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
    // 8-bit indices are already in PNG row layout.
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
    // Exact integer equivalent of ((i + 0.5) * (source / target) - 0.5).round()
    // for 1 <= target <= source.
    let src = u64::from(source);
    let denom = 2 * u64::from(target);
    (0..target).map(move |i| (((2 * u64::from(i) + 1) * src) / denom) as usize)
}

fn build_resize_axis_samples(source_size: u32, target_size: u32) -> Vec<ResizeAxisSample> {
    const SAMPLE_OFFSET: f64 = 0.5;
    let ratio = source_size as f64 / target_size as f64;
    let max_coord = (source_size - 1) as f64;
    let max_idx = (source_size - 1) as usize;

    let mut samples = Vec::with_capacity(target_size as usize);
    for i in 0..target_size {
        let src_pos = ((i as f64 + SAMPLE_OFFSET) * ratio - SAMPLE_OFFSET).clamp(0.0, max_coord);
        let lower = src_pos.floor() as usize;
        let upper_weight = (src_pos - lower as f64) as f32;
        samples.push(ResizeAxisSample {
            lower,
            upper: (lower + 1).min(max_idx),
            lower_weight: 1.0 - upper_weight,
            upper_weight,
        });
    }
    samples
}

struct CachedHorizontalRow {
    source_y: usize,
    all_opaque: bool,
    data: Vec<[f32; 4]>,
}

fn compute_horizontal_row_rgb(
    out: &mut CachedHorizontalRow,
    src: &[u8],
    width: usize,
    source_y: usize,
    x_samples: &[ResizeAxisSample],
) {
    let row = &src[source_y * width * 3..(source_y + 1) * width * 3];
    out.source_y = source_y;
    out.all_opaque = true;

    if x_samples.len() == width {
        for (dst, px) in out.data.iter_mut().zip(row.chunks_exact(3)) {
            *dst = [px[0] as f32, px[1] as f32, px[2] as f32, 0.0];
        }
        return;
    }

    for (dst, sample) in out.data.iter_mut().zip(x_samples.iter()) {
        let l = sample.lower * 3;
        let r = sample.upper * 3;
        let lw = sample.lower_weight;
        let rw = sample.upper_weight;
        *dst = [
            lw * row[l] as f32 + rw * row[r] as f32,
            lw * row[l + 1] as f32 + rw * row[r + 1] as f32,
            lw * row[l + 2] as f32 + rw * row[r + 2] as f32,
            0.0,
        ];
    }
}

fn compute_horizontal_row_rgba(
    out: &mut CachedHorizontalRow,
    src: &[u8],
    width: usize,
    source_y: usize,
    x_samples: &[ResizeAxisSample],
) {
    let row = &src[source_y * width * 4..(source_y + 1) * width * 4];
    out.source_y = source_y;
    let mut alpha_and = 0xFFu8;

    if x_samples.len() == width {
        for (dst, px) in out.data.iter_mut().zip(row.chunks_exact(4)) {
            alpha_and &= px[3];
            let a = px[3] as f32;
            *dst = [px[0] as f32 * a, px[1] as f32 * a, px[2] as f32 * a, a];
        }
        out.all_opaque = alpha_and == 0xFF;
        return;
    }

    for (dst, sample) in out.data.iter_mut().zip(x_samples.iter()) {
        let l = sample.lower * 4;
        let r = sample.upper * 4;
        let la = row[l + 3];
        let ra = row[r + 3];
        alpha_and &= la & ra;
        let lw = sample.lower_weight * la as f32;
        let rw = sample.upper_weight * ra as f32;
        *dst = [
            lw * row[l] as f32 + rw * row[r] as f32,
            lw * row[l + 1] as f32 + rw * row[r + 1] as f32,
            lw * row[l + 2] as f32 + rw * row[r + 2] as f32,
            lw + rw,
        ];
    }
    out.all_opaque = alpha_and == 0xFF;
}

// Bit-exact match for value.round().clamp(0.0, 255.0) as u8 across every
// representable IEEE-754 f32 without calling libm roundf.
#[inline]
fn round_clamped_u8(value: f32) -> u8 {
    (f64::from(value.clamp(0.0, 255.0)) + 0.5) as u8
}

fn resize_truecolor_separable(
    src: &[u8],
    width: usize,
    channels: usize,
    x_samples: &[ResizeAxisSample],
    y_samples: &[ResizeAxisSample],
    out: &mut Vec<u8>,
) {
    let new_width = x_samples.len();
    let mut row_cache = [
        CachedHorizontalRow {
            source_y: usize::MAX,
            all_opaque: true,
            data: vec![[0.0f32; 4]; new_width],
        },
        CachedHorizontalRow {
            source_y: usize::MAX,
            all_opaque: true,
            data: vec![[0.0f32; 4]; new_width],
        },
    ];

    let ensure_row =
        |cache: &mut [CachedHorizontalRow; 2], target_y: usize, keep_y: usize| -> usize {
            if cache[0].source_y == target_y {
                return 0;
            }
            if cache[1].source_y == target_y {
                return 1;
            }
            let slot_idx = usize::from(cache[0].source_y == keep_y);
            if channels == 4 {
                compute_horizontal_row_rgba(&mut cache[slot_idx], src, width, target_y, x_samples);
            } else {
                compute_horizontal_row_rgb(&mut cache[slot_idx], src, width, target_y, x_samples);
            }
            slot_idx
        };

    const INV_255: f32 = 1.0 / 255.0;
    for y_sample in y_samples {
        let single_row = y_sample.upper_weight == 0.0 || y_sample.lower == y_sample.upper;
        let (top_idx, bottom_idx) = if single_row {
            let idx = ensure_row(&mut row_cache, y_sample.lower, y_sample.lower);
            (idx, idx)
        } else {
            let t = ensure_row(&mut row_cache, y_sample.lower, y_sample.upper);
            let b = ensure_row(&mut row_cache, y_sample.upper, y_sample.lower);
            (t, b)
        };

        let top = &row_cache[top_idx];
        let bottom = &row_cache[bottom_idx];
        let wy0 = y_sample.lower_weight;
        let wy1 = y_sample.upper_weight;

        if channels == 3 {
            if single_row {
                for px in &top.data {
                    out.extend_from_slice(&[
                        round_clamped_u8(px[0]),
                        round_clamped_u8(px[1]),
                        round_clamped_u8(px[2]),
                    ]);
                }
            } else {
                for (t, b) in top.data.iter().zip(bottom.data.iter()) {
                    out.extend_from_slice(&[
                        round_clamped_u8(wy0 * t[0] + wy1 * b[0]),
                        round_clamped_u8(wy0 * t[1] + wy1 * b[1]),
                        round_clamped_u8(wy0 * t[2] + wy1 * b[2]),
                    ]);
                }
            }
        } else {
            let row_opaque = top.all_opaque && (single_row || bottom.all_opaque);
            if row_opaque {
                if single_row {
                    for px in &top.data {
                        out.extend_from_slice(&[
                            round_clamped_u8(px[0] * INV_255),
                            round_clamped_u8(px[1] * INV_255),
                            round_clamped_u8(px[2] * INV_255),
                            255,
                        ]);
                    }
                } else {
                    for (t, b) in top.data.iter().zip(bottom.data.iter()) {
                        out.extend_from_slice(&[
                            round_clamped_u8((wy0 * t[0] + wy1 * b[0]) * INV_255),
                            round_clamped_u8((wy0 * t[1] + wy1 * b[1]) * INV_255),
                            round_clamped_u8((wy0 * t[2] + wy1 * b[2]) * INV_255),
                            255,
                        ]);
                    }
                }
            } else {
                for x in 0..new_width {
                    let (r, g, b, a) = if single_row {
                        let t = top.data[x];
                        (t[0], t[1], t[2], t[3])
                    } else {
                        let t = top.data[x];
                        let b = bottom.data[x];
                        (
                            wy0 * t[0] + wy1 * b[0],
                            wy0 * t[1] + wy1 * b[1],
                            wy0 * t[2] + wy1 * b[2],
                            wy0 * t[3] + wy1 * b[3],
                        )
                    };
                    if a < 0.5 {
                        out.extend_from_slice(&[0, 0, 0, 0]);
                    } else {
                        let inv_a = 1.0 / a;
                        out.extend_from_slice(&[
                            round_clamped_u8(r * inv_a),
                            round_clamped_u8(g * inv_a),
                            round_clamped_u8(b * inv_a),
                            round_clamped_u8(a),
                        ]);
                    }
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
        return Err(
            "Image Error: Resize dimensions and channel count must be nonzero.".to_string(),
        );
    }
    validate_pixel_buffer(width, height, channels, src)?;

    let output_pixels = checked_mul(
        usize::try_from(new_width)
            .map_err(|_| "Image Error: Resize width is unsupported.".to_string())?,
        usize::try_from(new_height)
            .map_err(|_| "Image Error: Resize height is unsupported.".to_string())?,
        "Image Error: Resized image dimensions overflow.",
    )?;
    let output_len = checked_mul(
        output_pixels,
        channels,
        "Image Error: Resized image buffer size overflow.",
    )?;
    let mut out = vec_with_capacity(
        output_len,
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
            // At most one new run per removed column. Gather fragmented rows.
            if channels == 1 && new_width < width && width - new_width < new_width / 8 {
                let mut runs = Vec::with_capacity((width - new_width + 1) as usize);
                let mut start = xs[0];
                let mut end = start + 1;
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
        return Err("Image Error: Unsupported channel count for bilinear resize.".to_string());
    }
    let x_samples = build_resize_axis_samples(width, new_width);
    let y_samples = build_resize_axis_samples(height, new_height);
    resize_truecolor_separable(src, src_width, channels, &x_samples, &y_samples, &mut out);
    Ok(out)
}

// Test reference: the decode-then-resize path optimize_image avoids.
#[cfg(test)]
fn resize_image(image_file_vec: &mut Vec<u8>, new_width: u32, new_height: u32) -> ImageResult<()> {
    let decoded = decode_png_preserving(image_file_vec)?;
    if new_width == decoded.width && new_height == decoded.height {
        // Nothing to resample — keep the current encoding untouched.
        validate_resize_target(&decoded, new_width, new_height)?;
        return Ok(());
    }
    resize_decoded(image_file_vec, decoded, new_width, new_height)
}

fn validate_resize_target(decoded: &DecodedPreserved, new_width: u32, new_height: u32) -> ImageResult<()> {
    if new_width < MIN_DIMS || new_height < MIN_DIMS {
        return Err("Image Error: Resize target dimensions are below the minimum.".to_string());
    }
    if new_width > decoded.width || new_height > decoded.height {
        return Err("Image Error: Resize target must not exceed source dimensions.".to_string());
    }
    Ok(())
}

// Resample pixels that are already decoded (unpacked indices, RGB or RGBA) and
// re-encode them into image_file_vec. Spares callers that hold the pixels a
// second decode of the PNG.
fn resize_decoded(
    image_file_vec: &mut Vec<u8>,
    mut decoded: DecodedPreserved,
    new_width: u32,
    new_height: u32,
) -> ImageResult<()> {
    validate_resize_target(&decoded, new_width, new_height)?;

    // Directly resample or re-encode packed 1/2/4-bit indexed pixels without
    // allocating an intermediate 1-byte-per-pixel unpacked source buffer.
    if decoded.color_type == ParsedColorType::Indexed && decoded.packed {
        let palette = decoded
            .palette
            .as_deref()
            .ok_or_else(|| "PNG Error: Indexed image is missing PLTE.".to_string())?;
        if (new_width, new_height) == (decoded.width, decoded.height) {
            *image_file_vec = encode_indexed_raw_rows(
                new_width,
                new_height,
                decoded.bit_depth,
                &decoded.pixels,
                palette,
                decoded.trns.as_deref(),
            )?;
        } else {
            let resized = resize_packed_indexed(
                &decoded.pixels,
                decoded.width,
                decoded.height,
                decoded.bit_depth,
                new_width,
                new_height,
            )?;
            drop(decoded.pixels);
            *image_file_vec = encode_indexed_raw_rows(
                new_width,
                new_height,
                decoded.bit_depth,
                &resized,
                palette,
                decoded.trns.as_deref(),
            )?;
        }
        return Ok(());
    }

    // RGB color keys cannot represent the partial coverage created by filtering.
    if decoded.color_type == ParsedColorType::Rgb {
        if let Some(key) = &decoded.trns {
            let capacity = checked_mul(
                decoded.pixels.len() / 3,
                4,
                "PNG Error: RGBA conversion size overflow.",
            )?;
            let mut rgba = vec_with_capacity(
                capacity,
                "PNG Error: RGBA conversion exceeds available memory.",
            )?;
            let key = [key[1], key[3], key[5]];
            for pixel in decoded.pixels.chunks_exact(3) {
                rgba.extend_from_slice(pixel);
                rgba.push(if pixel == key { 0 } else { 255 });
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
        ParsedColorType::Unsupported => {
            return Err("Image File Error: Unsupported PNG color type.".to_string());
        }
    };
    let resized = if (new_width, new_height) == (decoded.width, decoded.height) {
        validate_pixel_buffer(decoded.width, decoded.height, channels, &decoded.pixels)?;
        decoded.pixels
    } else {
        resize_interleaved(
            &decoded.pixels,
            decoded.width,
            decoded.height,
            new_width,
            new_height,
            channels,
            decoded.color_type == ParsedColorType::Indexed,
        )?
    };

    *image_file_vec = match decoded.color_type {
        ParsedColorType::Indexed => encode_indexed_preserving(
            new_width,
            new_height,
            decoded.bit_depth,
            &resized,
            decoded
                .palette
                .as_deref()
                .ok_or_else(|| "PNG Error: Indexed image is missing PLTE.".to_string())?,
            decoded.trns.as_deref(),
        )?,
        ParsedColorType::Rgb => {
            encode_rgb_png(new_width, new_height, &resized, decoded.trns.as_deref())?
        }
        ParsedColorType::Rgba => encode_rgba_png(new_width, new_height, &resized)?,
        ParsedColorType::Unsupported => unreachable!(),
    };

    Ok(())
}

fn dimension_bytes_are_linux_safe(dimension: u32) -> bool {
    !dimension
        .to_be_bytes()
        .into_iter()
        .any(is_linux_problem_metacharacter)
}

fn candidate_ihdr_crc_is_linux_safe(width: u32, height: u32, bit_depth: u8, color_type: u8) -> bool {
    let mut ihdr = [0u8; 17];
    ihdr[0..4].copy_from_slice(&IHDR_SIG);
    ihdr[4..8].copy_from_slice(&width.to_be_bytes());
    ihdr[8..12].copy_from_slice(&height.to_be_bytes());
    ihdr[12] = bit_depth;
    ihdr[13] = color_type;

    let mut hasher = Hasher::new();
    hasher.update(&ihdr);
    !hasher
        .finalize()
        .to_be_bytes()
        .into_iter()
        .any(is_linux_problem_metacharacter)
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
    let max_width_delta = MAX_RESIZE_DELTA.min(current.width - MIN_DIMS);
    let max_height_delta = MAX_RESIZE_DELTA.min(current.height - MIN_DIMS);

    // Pre-filter each axis independently so double-band cases (e.g. 2815x2815)
    // jump straight to the first total_delta that can reach safe dimensions on
    // both axes instead of checking O(MAX_RESIZE_DELTA^2) impossible pairs.
    let mut safe_width_delta = [false; (MAX_RESIZE_DELTA + 1) as usize];
    let mut safe_height_delta = [false; (MAX_RESIZE_DELTA + 1) as usize];
    let mut min_safe_width_delta = None::<u32>;
    let mut min_safe_height_delta = None::<u32>;

    for d in 0..=max_width_delta {
        if dimension_bytes_are_linux_safe(current.width - d) {
            safe_width_delta[d as usize] = true;
            if min_safe_width_delta.is_none() {
                min_safe_width_delta = Some(d);
            }
        }
    }
    let min_safe_width_delta = min_safe_width_delta?;

    for d in 0..=max_height_delta {
        if dimension_bytes_are_linux_safe(current.height - d) {
            safe_height_delta[d as usize] = true;
            if min_safe_height_delta.is_none() {
                min_safe_height_delta = Some(d);
            }
        }
    }
    let min_safe_height_delta = min_safe_height_delta?;

    let first_delta = (min_safe_width_delta + min_safe_height_delta).max(1);
    for total_delta in first_delta..=(max_width_delta + max_height_delta) {
        let first_width_delta = min_safe_width_delta.max(total_delta.saturating_sub(max_height_delta));
        let last_width_delta = (total_delta - min_safe_height_delta).min(max_width_delta);
        let mut best = None;
        let mut best_aspect_distortion = u64::MAX;

        for width_delta in first_width_delta..=last_width_delta {
            let height_delta = total_delta - width_delta;
            if !safe_width_delta[width_delta as usize] || !safe_height_delta[height_delta as usize]
            {
                continue;
            }
            let candidate_width = current.width - width_delta;
            let candidate_height = current.height - height_delta;
            if !candidate_ihdr_crc_is_linux_safe(
                candidate_width,
                candidate_height,
                current.bit_depth,
                current.color_type,
            ) {
                continue;
            }

            let width_scale = u64::from(width_delta) * u64::from(current.height);
            let height_scale = u64::from(height_delta) * u64::from(current.width);
            let distortion = width_scale.abs_diff(height_scale);
            if best.is_none() || distortion < best_aspect_distortion {
                best = Some((candidate_width, candidate_height));
                best_aspect_distortion = distortion;
            }
        }
        if best.is_some() {
            return best;
        }
    }
    None
}

// The png crate consumes byte-aligned rows. Sample straight into that
// representation, keeping duplicate indices and zeroing the last byte's padding.
fn resize_packed_indexed(
    packed: &[u8],
    width: u32,
    height: u32,
    bit_depth: u8,
    new_width: u32,
    new_height: u32,
) -> ImageResult<Vec<u8>> {
    if !matches!(bit_depth, 1 | 2 | 4) || width == 0 || new_width == 0 ||
        height == 0 || new_height == 0 || new_width > width || new_height > height {
        return Err("Image Error: Invalid packed resize parameters.".to_string());
    }
    let depth = usize::from(bit_depth);
    let per_byte = 8 / depth;
    let row_bytes = (width as usize).div_ceil(per_byte);
    let dst_bytes = (new_width as usize).div_ceil(per_byte);
    let len = checked_mul(row_bytes, height as usize, "Image Error: Packed image size overflow.")?;
    if packed.len() != len {
        return Err("PNG Error: Packed indexed buffer length mismatch.".to_string());
    }
    let output_len = checked_mul(dst_bytes, new_height as usize, "Image Error: Resize overflow.")?;
    let mut out = vec_with_capacity(output_len, "Image Error: Resized image exceeds available memory.")?;
    let ys = nearest_coordinates(height, new_height);
    if width == new_width {
        let padding = (per_byte - width as usize % per_byte) % per_byte * depth;
        for y in ys {
            out.extend_from_slice(&packed[y * row_bytes..(y + 1) * row_bytes]);
            let last = out.len() - 1;
            out[last] &= u8::MAX << padding;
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
                for &(offset, shift) in group {
                    byte = (byte << depth) | ((row[offset] >> shift) & mask);
                }
                out.push(byte << ((per_byte - group.len()) * depth));
            }
        }
    }
    Ok(out)
}

// Dimensions whose IHDR (width/height and CRC) avoids every problem byte.
fn linux_safe_resize_target(mut current: PngIhdr, has_rgb_color_key: bool) -> ImageResult<(u32, u32)> {
    if current.color_type == TRUECOLOR_RGB && has_rgb_color_key {
        // Predict the actual RGBA IHDR emitted after color-key conversion.
        current.color_type = TRUECOLOR_RGBA;
    }
    find_linux_safe_resize_target(current).ok_or_else(|| {
        "Image Error: Could not eliminate problem characters from IHDR within the resize iteration limit."
            .to_string()
    })
}

// Sanity-check that the encoder produced the IHDR we predicted.
fn require_linux_safe_ihdr(image_file_vec: &[u8]) -> ImageResult<()> {
    if has_problem_character(image_file_vec)? {
        return Err(
            "Image Error: Post-resize IHDR still contains problem characters. Encoder produced an unexpected IHDR layout."
                .to_string(),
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

/// Returns how many bytes after the cover's IEND chunk were removed.
pub fn optimize_image(image_file_vec: &mut Vec<u8>) -> ImageResult<usize> {
    optimize_image_with_warnings(image_file_vec, &mut CoverWarnings::default())
}

pub fn optimize_image_with_warnings(
    image_file_vec: &mut Vec<u8>,
    warnings: &mut CoverWarnings,
) -> ImageResult<usize> {
    *warnings = CoverWarnings::default();
    let initial_ihdr = read_png_ihdr(image_file_vec)?;
    validate_input_png_for_decode(initial_ihdr)?;
    let png_size = validate_png_chunk_stream(image_file_vec, initial_ihdr, warnings)?;
    let trailing_bytes = image_file_vec.len() - png_size;
    image_file_vec.truncate(png_size);

    // Each path below checks the final color class's size limit before any
    // safety resize. That resize only shrinks, never below the minimum, and
    // keeps the truecolor or indexed class, so it can neither rescue an
    // oversized cover (a 901-pixel truecolor image whose header happens to need
    // a resize would otherwise be accepted, while one that needs none is
    // refused) nor make a valid one invalid; and a truecolor cover too big to
    // accept is not resampled first.
    //
    // The pixels decoded here are resized at most once, so no path decodes or
    // encodes the PNG twice.
    let (decoded, has_rgb_color_key) = match color_type_from_ihdr(initial_ihdr.color_type) {
        ParsedColorType::Rgb | ParsedColorType::Rgba => {
            let decoded = decode_png_truecolor(image_file_vec)?;
            let (width, height) = (decoded.width, decoded.height);
            if let Some(palette_image) =
                palettize(width, height, &decoded.pixels, decoded.channels)?
            {
                drop(decoded);
                // The encoder writes zero compression, filter and interlace
                // fields, so the output IHDR is known before encoding.
                let palette_ihdr = PngIhdr {
                    width,
                    height,
                    bit_depth: 8,
                    color_type: INDEXED_PLTE,
                    interlace_method: 0,
                };
                let (new_width, new_height) = linux_safe_resize_target(palette_ihdr, false)?;
                let indices = if (new_width, new_height) == (width, height) {
                    palette_image.indices
                } else {
                    resize_interleaved(
                        &palette_image.indices,
                        width,
                        height,
                        new_width,
                        new_height,
                        1,
                        true,
                    )?
                };
                *image_file_vec = encode_indexed_preserving(
                    new_width,
                    new_height,
                    8,
                    &indices,
                    &palette_image.palette,
                    palette_image.trns.as_deref(),
                )?;
                require_linux_safe_ihdr(image_file_vec)?;
                return Ok(trailing_bytes);
            }
            let has_rgb_color_key = decoded.has_rgb_color_key;
            (Decoded::Truecolor(decoded), has_rgb_color_key)
        }
        ParsedColorType::Indexed => {
            // Indexed images do not need expansion for color statistics, but
            // they still need a full bounded decode to validate IDAT and PLTE.
            (Decoded::Native(decode_png_native(image_file_vec, false)?), false)
        }
        ParsedColorType::Unsupported => {
            unreachable!("input validation rejects unsupported PNG color types");
        }
    };

    validate_truecolor_dimension_limit(initial_ihdr)?;

    // Keep the cover's own encoding when its IHDR is already shell-safe. Its
    // IHDR may carry an interlace flag, so check the actual header bytes rather
    // than a predicted one; strip_and_copy_chunks preserves IHDR verbatim and
    // only needs to run on the path that keeps the original encoding.
    if !has_problem_character(image_file_vec)? {
        drop(decoded);
        strip_and_copy_chunks(image_file_vec, initial_ihdr.color_type)?;
        return Ok(trailing_bytes);
    }
    let (new_width, new_height) = linux_safe_resize_target(initial_ihdr, has_rgb_color_key)?;

    resize_decoded(image_file_vec, decoded.into_resize_input()?, new_width, new_height)?;
    require_linux_safe_ihdr(image_file_vec)?;
    Ok(trailing_bytes)
}

// The pixels optimize_image decoded, kept for a possible safety resize.
enum Decoded {
    Truecolor(DecodedTruecolor),
    Native(DecodedPreserved),
}

impl Decoded {
    fn into_resize_input(self) -> ImageResult<DecodedPreserved> {
        Ok(match self {
            Decoded::Native(native) => native,
            // RGBA expanded from RGB already carries any color key as alpha,
            // which is the RGBA the resize would build; key-free RGB is native.
            Decoded::Truecolor(truecolor) => DecodedPreserved {
                width: truecolor.width,
                height: truecolor.height,
                color_type: if truecolor.channels == 4 {
                    ParsedColorType::Rgba
                } else {
                    ParsedColorType::Rgb
                },
                bit_depth: 8,
                packed: false,
                pixels: truecolor.pixels,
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
