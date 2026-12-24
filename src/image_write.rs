// Validate supplied raster bytes in the existing bounded Linux document
// worker. Never reconstruct, transcode, sanitize or return replacement bytes.
// The parent retains and writes only the original input after validation.
use anyhow::{Context, Result, bail, ensure};
use image::{ImageFormat, ImageReader, Limits};
use std::io::Cursor;

const MAX_BYTES: usize = 700_000;
const MAX_DIM: u32 = 4096;
const MAX_PIXELS: u64 = 2_000_000;
const MAX_ALLOC: usize = 32 * 1024 * 1024;

fn dimensions(w: u32, h: u32) -> Result<()> {
    ensure!(
        w > 0 && h > 0 && w <= MAX_DIM && h <= MAX_DIM && u64::from(w) * u64::from(h) <= MAX_PIXELS,
        "image dimension or pixel limit"
    );
    Ok(())
}

// A still PNG must end at IEND; a decoder that reads the first frame must
// not validate only part of an animated PNG. Lengths are checked before
// indexing. The actual PNG decoder validates the image data.
fn png_frame(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "PNG signature mismatch"
    );
    let ihdr = bytes.get(8..33).context("truncated PNG header")?;
    ensure!(
        ihdr[..4] == [0, 0, 0, 13] && &ihdr[4..8] == b"IHDR",
        "invalid PNG header"
    );
    let w = u32::from_be_bytes(ihdr[8..12].try_into().unwrap());
    let h = u32::from_be_bytes(ihdr[12..16].try_into().unwrap());
    dimensions(w, h)?;
    let mut pos = 8;
    loop {
        let header = bytes.get(pos..pos + 8).context("truncated PNG chunk")?;
        let n = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
        let kind = &header[4..8];
        ensure!(
            !matches!(kind, b"acTL" | b"fcTL" | b"fdAT"),
            "animated PNG not supported"
        );
        let end = pos
            .checked_add(12)
            .and_then(|p| p.checked_add(n))
            .context("PNG chunk length overflow")?;
        ensure!(end <= bytes.len(), "truncated PNG chunk");
        if kind == b"IEND" {
            ensure!(
                n == 0 && end == bytes.len(),
                "invalid PNG end or trailing bytes"
            );
            return Ok(());
        }
        pos = end;
    }
}

// Validate JPEG marker framing, including stuffed bytes and restart markers
// inside entropy data. No payload may follow the actual EOI marker. The
// existing JPEG decoder still checks the compressed image.
fn jpeg_frame(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.starts_with(&[0xff, 0xd8, 0xff]),
        "JPEG signature mismatch"
    );
    let mut pos = 2;
    let mut scan = false;
    loop {
        ensure!(bytes.get(pos) == Some(&0xff), "invalid JPEG marker");
        while bytes.get(pos) == Some(&0xff) {
            pos += 1;
        }
        let marker = *bytes.get(pos).context("truncated JPEG marker")?;
        pos += 1;
        if marker == 0xd9 {
            ensure!(
                scan && pos == bytes.len(),
                "invalid JPEG end or trailing bytes"
            );
            return Ok(());
        }
        if marker == 0x01 {
            continue;
        }
        ensure!(
            marker != 0 && marker != 0xd8 && !(0xd0..=0xd7).contains(&marker),
            "invalid standalone JPEG marker"
        );
        let size = bytes.get(pos..pos + 2).context("truncated JPEG segment")?;
        let n = usize::from(u16::from_be_bytes(size.try_into().unwrap()));
        let end = pos.checked_add(n).context("JPEG segment length overflow")?;
        ensure!(n >= 2 && end <= bytes.len(), "truncated JPEG segment");
        pos = end;
        if marker == 0xda {
            scan = true;
            loop {
                let next = bytes
                    .get(pos..)
                    .and_then(|rest| rest.iter().position(|b| *b == 0xff))
                    .context("truncated JPEG scan")?;
                pos += next;
                let start = pos;
                while bytes.get(pos) == Some(&0xff) {
                    pos += 1;
                }
                let code = *bytes.get(pos).context("truncated JPEG scan marker")?;
                if code == 0 || (0xd0..=0xd7).contains(&code) {
                    pos += 1;
                } else {
                    // The next marker begins here, including another SOS
                    // for progressive JPEG images.
                    pos = start;
                    break;
                }
            }
        }
    }
}

// BMP file headers include a declared byte length and pixel offset that the
// underlying decoder does not enforce. Permit only fully framed uncompressed
// raster layouts: the pixel array must occupy the exact remaining bytes.
fn bmp_frame(bytes: &[u8]) -> Result<()> {
    ensure!(bytes.starts_with(b"BM"), "BMP signature mismatch");
    let header = bytes.get(..18).context("truncated BMP header")?;
    let word = |b: &[u8]| u16::from_le_bytes(b.try_into().unwrap());
    let dword = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    ensure!(
        dword(&header[2..6]) as usize == bytes.len() && header[6..10] == [0; 4],
        "invalid BMP file length or reserved bytes"
    );
    let offset = dword(&header[10..14]) as usize;
    let dib_size = dword(&header[14..18]) as usize;
    ensure!(
        matches!(dib_size, 12 | 40 | 52 | 56 | 108 | 124),
        "unsupported BMP DIB header"
    );
    let dib = bytes.get(14..14 + dib_size).context("truncated BMP DIB")?;
    let (w, h, planes, bpp, compression, image_size) = if dib_size == 12 {
        (
            u32::from(word(&dib[4..6])),
            u32::from(word(&dib[6..8])),
            word(&dib[8..10]),
            word(&dib[10..12]),
            0,
            0,
        )
    } else {
        let width = i32::from_le_bytes(dib[4..8].try_into().unwrap());
        ensure!(width > 0, "invalid BMP width");
        let height = i32::from_le_bytes(dib[8..12].try_into().unwrap());
        (
            width as u32,
            height.unsigned_abs(),
            word(&dib[12..14]),
            word(&dib[14..16]),
            dword(&dib[16..20]),
            dword(&dib[20..24]),
        )
    };
    dimensions(w, h)?;
    ensure!(
        planes == 1 && matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32),
        "invalid BMP plane or pixel depth"
    );
    ensure!(compression == 0, "compressed or bitfield BMP not supported");
    ensure!(
        offset >= 14 + dib_size && offset <= bytes.len(),
        "invalid BMP pixel offset"
    );
    if bpp <= 8 {
        let max_colors = 1_u32 << bpp;
        let declared = if dib_size == 12 {
            0
        } else {
            dword(&dib[32..36])
        };
        let colors = if declared == 0 { max_colors } else { declared };
        ensure!(colors <= max_colors, "invalid BMP palette size");
        let entry_size = if dib_size == 12 { 3 } else { 4 };
        ensure!(
            offset >= 14 + dib_size + colors as usize * entry_size,
            "truncated BMP palette"
        );
    }
    let row = (u64::from(w) * u64::from(bpp)).div_ceil(32) * 4;
    let payload = row * u64::from(h);
    ensure!(
        payload == (bytes.len() - offset) as u64
            && (image_size == 0 || u64::from(image_size) == payload),
        "invalid BMP pixel payload or trailing bytes"
    );
    // The real decoder also checks palette and pixel contents.
    Ok(())
}

fn gif_subblocks(bytes: &[u8], mut pos: usize) -> Result<(usize, bool)> {
    let mut has_data = false;
    loop {
        let size = usize::from(*bytes.get(pos).context("truncated GIF sub-block")?);
        pos += 1;
        if size == 0 {
            return Ok((pos, has_data));
        }
        has_data = true;
        pos = pos
            .checked_add(size)
            .context("GIF sub-block size overflow")?;
        ensure!(pos <= bytes.len(), "truncated GIF sub-block");
    }
}

// Bound *all* frames before the real GIF decoder processes the compressed
// streams, including the logical screen canvas needed for compositing.
fn gif_frame_count(bytes: &[u8]) -> Result<(u32, u32, usize)> {
    ensure!(
        bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
        "GIF signature mismatch"
    );
    let screen = bytes.get(6..13).context("truncated GIF logical screen")?;
    let word = |b: &[u8]| u32::from(u16::from_le_bytes(b.try_into().unwrap()));
    let w = word(&screen[..2]);
    let h = word(&screen[2..4]);
    dimensions(w, h)?;
    let palette_bytes = |flags: u8| {
        if flags & 0x80 != 0 {
            3 * (1_usize << ((flags & 7) + 1))
        } else {
            0
        }
    };
    let global = palette_bytes(screen[4]);
    let mut pos = 13 + global;
    let mut count = 0;
    loop {
        match *bytes.get(pos).context("truncated GIF block")? {
            0x3b => {
                ensure!(
                    count > 0 && pos + 1 == bytes.len(),
                    "invalid GIF end or trailing bytes"
                );
                return Ok((w, h, count));
            }
            0x21 => {
                let label = *bytes.get(pos + 1).context("truncated GIF extension")?;
                // Graphic-control, comment and application extension data
                // do not contain separate display frames. Plain-text
                // rendering is not validated by the existing raster decoder.
                ensure!(
                    matches!(label, 0xf9 | 0xfe | 0xff),
                    "unsupported GIF extension"
                );
                if label == 0xf9 {
                    let control = bytes
                        .get(pos + 2..pos + 8)
                        .context("truncated GIF graphic control")?;
                    ensure!(
                        control[0] == 4 && control[5] == 0,
                        "invalid GIF graphic control"
                    );
                    pos += 8;
                } else {
                    if label == 0xff {
                        ensure!(
                            bytes.get(pos + 2) == Some(&11),
                            "invalid GIF application extension"
                        );
                    }
                    (pos, _) = gif_subblocks(bytes, pos + 2)?;
                }
            }
            0x2c => {
                let frame = bytes
                    .get(pos + 1..pos + 10)
                    .context("truncated GIF image descriptor")?;
                let left = word(&frame[..2]);
                let top = word(&frame[2..4]);
                let fw = word(&frame[4..6]);
                let fh = word(&frame[6..8]);
                ensure!(
                    fw > 0 && fh > 0 && left + fw <= w && top + fh <= h,
                    "invalid GIF frame bounds"
                );
                count += 1;
                ensure!(
                    count <= 32 && u64::from(w) * u64::from(h) * count as u64 <= 8_000_000,
                    "GIF frame count or cumulative pixel limit"
                );
                let local = palette_bytes(frame[8]);
                ensure!(global != 0 || local != 0, "GIF frame has no color table");
                pos += 10 + local;
                let code_size = *bytes.get(pos).context("truncated GIF LZW header")?;
                ensure!((2..=8).contains(&code_size), "invalid GIF LZW code size");
                let (next, has_data) = gif_subblocks(bytes, pos + 1)?;
                ensure!(has_data, "empty GIF image data");
                pos = next;
            }
            _ => bail!("invalid GIF block"),
        }
    }
}

// Validate actual LZW data without relying on a high-level frame reader that
// can discard the remainder of a stream once its expected pixels are filled.
// The one extra byte detects an overlong raster without growing allocations.
fn gif_lzw(data: &[u8], pixels: usize, colors: usize) -> Result<()> {
    use weezl::{BitOrder, LzwStatus, decode::Decoder};
    let (&code_size, compressed) = data.split_first().context("empty GIF LZW stream")?;
    ensure!((2..=8).contains(&code_size), "invalid GIF LZW code size");
    let mut decoder = Decoder::new(BitOrder::Lsb, code_size);
    let mut raster = vec![0_u8; pixels + 1];
    let mut input = 0;
    let mut output = 0;
    // Let the decoder use its fast contiguous-input path for most bytes.
    // Read the final eight one at a time so byte prefetch cannot conceal
    // extra compressed bytes after the final code. Unused *bits* in the final
    // byte are legal padding; whole bytes after the end code are not.
    let bulk_end = compressed.len().saturating_sub(8);
    loop {
        let end = if input < bulk_end {
            bulk_end
        } else {
            (input + 1).min(compressed.len())
        };
        let result = decoder.decode_bytes(&compressed[input..end], &mut raster[output..]);
        input += result.consumed_in;
        output += result.consumed_out;
        ensure!(output <= pixels, "GIF LZW produced too many pixels");
        let status = result.status.context("invalid GIF LZW image data")?;
        if matches!(status, LzwStatus::Done) {
            ensure!(
                input == compressed.len() && output == pixels,
                "GIF LZW end marker or pixel count mismatch"
            );
            break;
        }
        ensure!(
            result.consumed_in != 0 || result.consumed_out != 0,
            "GIF LZW missing end marker or truncated data"
        );
    }
    ensure!(
        raster[..pixels]
            .iter()
            .all(|&index| usize::from(index) < colors),
        "GIF LZW pixel index outside color table"
    );
    Ok(())
}

fn validate_gif(bytes: &[u8]) -> Result<()> {
    use gif::{DecodeOptions, MemoryLimit};
    use std::num::NonZeroU64;
    let (w, h, expected) = gif_frame_count(bytes)?;
    let mut options = DecodeOptions::new();
    options.check_frame_consistency(true);
    options.check_lzw_end_code(true);
    options.set_memory_limit(MemoryLimit::Bytes(
        NonZeroU64::new(MAX_ALLOC as u64).unwrap(),
    ));
    // The actual GIF decoder parses each frame and returns its compressed
    // raster. Validate it with the same bounded LZW implementation used by
    // the GIF crate, once per frame; nothing is re-encoded or written here.
    options.skip_frame_decoding(true);
    let mut decoder = options
        .read_info(Cursor::new(bytes))
        .context("invalid GIF header")?;
    ensure!(
        (u32::from(decoder.width()), u32::from(decoder.height())) == (w, h),
        "GIF dimensions changed during decode"
    );
    let global_colors = decoder.global_palette().map_or(0, |p| p.len() / 3);
    let mut count = 0;
    while let Some(frame) = decoder.read_next_frame().context("invalid GIF frame")? {
        let fw = u32::from(frame.width);
        let fh = u32::from(frame.height);
        ensure!(
            fw > 0 && fh > 0 && u32::from(frame.left) + fw <= w && u32::from(frame.top) + fh <= h,
            "invalid GIF decoded frame bounds"
        );
        let colors = frame
            .palette
            .as_ref()
            .map_or(global_colors, |p| p.len() / 3);
        ensure!(
            colors > 0
                && frame
                    .transparent
                    .is_none_or(|index| usize::from(index) < colors),
            "invalid GIF decoded color table"
        );
        gif_lzw(&frame.buffer, (fw * fh) as usize, colors)?;
        count += 1;
        ensure!(count <= expected, "GIF decoded unexpected frames");
    }
    ensure!(count == expected, "GIF decoded frame count mismatch");
    Ok(())
}

pub(crate) fn validate(format: &str, bytes: &[u8]) -> Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BYTES,
        "image input exceeds bounded size"
    );
    if format == "gif" {
        return validate_gif(bytes);
    }
    if format == "webp" {
        ensure!(
            bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
            "WebP signature mismatch"
        );
        let n = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        ensure!(
            n.checked_add(8) == Some(bytes.len()),
            "invalid WebP RIFF size or trailing bytes"
        );
        // The worker has independent memory/time limits even during decoder
        // construction. Some image-webp allocations ignore its own limit.
        let mut decoder =
            image_webp::WebPDecoder::new(Cursor::new(bytes)).context("invalid WebP header")?;
        decoder.set_memory_limit(MAX_ALLOC);
        ensure!(!decoder.is_animated(), "animated WebP not supported");
        let (w, h) = decoder.dimensions();
        dimensions(w, h)?;
        let size = decoder
            .output_buffer_size()
            .context("WebP output size overflow")?;
        ensure!(size <= MAX_ALLOC, "WebP output size limit");
        let mut pixels = vec![0; size];
        decoder
            .read_image(&mut pixels)
            .context("invalid or oversized WebP")?;
        return Ok(());
    }
    let format = match format {
        "png" => {
            png_frame(bytes)?;
            ImageFormat::Png
        }
        "jpg" | "jpeg" => {
            jpeg_frame(bytes)?;
            ImageFormat::Jpeg
        }
        "bmp" => {
            bmp_frame(bytes)?;
            ImageFormat::Bmp
        }
        _ => bail!("format has no enabled bounded image writer"),
    };
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIM);
    limits.max_image_height = Some(MAX_DIM);
    limits.max_alloc = Some(MAX_ALLOC as u64);
    reader.limits(limits.clone());
    let (w, h) = reader
        .into_dimensions()
        .context("invalid image header or dimension limit")?;
    dimensions(w, h)?;
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits);
    let decoded = reader.decode().context("invalid or oversized image")?;
    ensure!(
        decoded.width() == w && decoded.height() == h,
        "image dimensions changed during decode"
    );
    Ok(())
}
