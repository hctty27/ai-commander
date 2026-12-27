// Validate supplied raster bytes in the existing bounded Linux document
// worker. Never reconstruct, transcode, sanitize or return replacement bytes.
// The parent retains and writes only the original input after validation.
use anyhow::{Context, Result, bail, ensure};
use image::{ImageFormat, ImageReader, Limits};
use std::io::Cursor;

#[path = "image_apng.rs"]
mod apng;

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

// A PNG must end at IEND. Lengths are checked before indexing. Route any
// animation chunks to the separate complete APNG validator, never a still
// decoder that would accept only the first raster.
fn png_frame(bytes: &[u8]) -> Result<bool> {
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
    let mut animated = false;
    loop {
        let header = bytes.get(pos..pos + 8).context("truncated PNG chunk")?;
        let n = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
        let kind = &header[4..8];
        animated |= matches!(kind, b"acTL" | b"fcTL" | b"fdAT");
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
            return Ok(animated);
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

// Validate every instruction of the ordinary bottom-up 8-bit BI_RLE8
// BITMAPINFOHEADER layout before image-rs decodes the pixels. The decoder can
// otherwise clamp overlong encoded runs, fill undefined palette entries, or
// finish at the last EOL without consuming EOB/trailing bytes. The cursor
// moves monotonically within the already bounded canvas. No allocation or
// expansion to a second raster is needed for this preflight.
fn bmp_rle8_frame(
    bytes: &[u8],
    offset: usize,
    dib: &[u8],
    w: u32,
    h: u32,
    image_size: u32,
) -> Result<()> {
    let dword = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let declared = dword(&dib[32..36]);
    let colors = if declared == 0 { 256 } else { declared };
    ensure!(
        colors <= 256 && dword(&dib[36..40]) <= colors,
        "invalid RLE8 BMP palette size"
    );
    let palette_end = 54 + colors as usize * 4;
    ensure!(
        offset == palette_end && offset <= bytes.len(),
        "invalid RLE8 BMP palette or pixel offset"
    );
    let palette = &bytes[54..palette_end];
    ensure!(
        palette.chunks_exact(4).all(|entry| entry[3] == 0),
        "invalid RLE8 BMP palette reserved byte"
    );
    ensure!(
        image_size as usize == bytes.len() - offset && image_size > 0,
        "invalid RLE8 BMP compressed image size"
    );
    // The locked decoder renders unspecified pixels as RGB black. This
    // agrees with the zero-indexed omitted-pixel interpretation if palette
    // entry zero is black; otherwise only a fully covered raster is accepted.
    let zero_black = palette[..3] == [0, 0, 0];
    let mut pos = offset;
    let (mut x, mut y) = (0_u32, 0_u32);
    let mut omitted = false;
    loop {
        let pair = bytes
            .get(pos..pos + 2)
            .context("missing or truncated RLE8 BMP end/instruction")?;
        pos += 2;
        let n = u32::from(pair[0]);
        let op = u32::from(pair[1]);
        if n == 0 && op == 1 {
            ensure!(pos == bytes.len(), "RLE8 BMP trailing bytes after end");
            omitted |= y < h && (y + 1 < h || x < w);
            ensure!(
                !omitted || zero_black,
                "RLE8 BMP unspecified pixels require black palette index zero"
            );
            return Ok(());
        }
        ensure!(y < h, "RLE8 BMP rows exceed image bounds");
        if n != 0 {
            ensure!(
                op < colors && n <= w - x,
                "RLE8 BMP encoded run exceeds row or palette"
            );
            x += n;
            continue;
        }
        match op {
            0 => {
                omitted |= x < w;
                x = 0;
                y += 1;
            }
            2 => {
                let delta = bytes
                    .get(pos..pos + 2)
                    .context("truncated RLE8 BMP delta")?;
                pos += 2;
                let dx = u32::from(delta[0]);
                let dy = u32::from(delta[1]);
                ensure!(
                    x + dx < w && y + dy < h,
                    "RLE8 BMP delta exceeds image bounds"
                );
                omitted |= dx != 0 || dy != 0;
                x += dx;
                y += dy;
            }
            count => {
                ensure!(count <= w - x, "RLE8 BMP absolute run exceeds row");
                let count = count as usize;
                let padded = count + (count & 1);
                let run = bytes
                    .get(pos..pos + padded)
                    .context("truncated RLE8 BMP absolute run or padding")?;
                ensure!(
                    run[..count].iter().all(|&index| u32::from(index) < colors),
                    "RLE8 BMP absolute run exceeds palette"
                );
                ensure!(
                    count == padded || run[count] == 0,
                    "invalid RLE8 BMP absolute padding"
                );
                pos += padded;
                x += count as u32;
            }
        }
    }
}

// Separate BI_RLE4 framing keeps the proven RLE8 path unchanged. Encoded
// runs alternate the high and low nibble; a one-pixel run does not consume
// the low nibble. Literal runs consume ceil(pixel_count/2) packed bytes
// and exactly the required byte to align the packed data to a word.
// As for RLE8, reject out-of-range coordinates/palette, omitted nonblack
// colors, missing EOB and any trailing bytes before the real decoder.
fn bmp_rle4_frame(
    bytes: &[u8],
    offset: usize,
    dib: &[u8],
    w: u32,
    h: u32,
    image_size: u32,
) -> Result<()> {
    let dword = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let declared = dword(&dib[32..36]);
    let colors = if declared == 0 { 16 } else { declared };
    ensure!(
        colors <= 16 && dword(&dib[36..40]) <= colors,
        "invalid RLE4 BMP palette size"
    );
    let palette_end = 54 + colors as usize * 4;
    ensure!(
        offset == palette_end && offset <= bytes.len(),
        "invalid RLE4 BMP palette or pixel offset"
    );
    let palette = &bytes[54..palette_end];
    ensure!(
        palette.chunks_exact(4).all(|entry| entry[3] == 0),
        "invalid RLE4 BMP palette reserved byte"
    );
    ensure!(
        image_size as usize == bytes.len() - offset && image_size > 0,
        "invalid RLE4 BMP compressed image size"
    );
    // The locked decoder renders unspecified pixels as RGB black. This
    // agrees with the zero-indexed omitted-pixel interpretation if palette
    // entry zero is black; otherwise only a fully covered raster is accepted.
    let zero_black = palette[..3] == [0, 0, 0];
    let mut pos = offset;
    let (mut x, mut y) = (0_u32, 0_u32);
    let mut omitted = false;
    loop {
        let pair = bytes
            .get(pos..pos + 2)
            .context("missing or truncated RLE4 BMP end/instruction")?;
        pos += 2;
        let n = u32::from(pair[0]);
        let op = u32::from(pair[1]);
        if n == 0 && op == 1 {
            ensure!(pos == bytes.len(), "RLE4 BMP trailing bytes after end");
            omitted |= y < h && (y + 1 < h || x < w);
            ensure!(
                !omitted || zero_black,
                "RLE4 BMP unspecified pixels require black palette index zero"
            );
            return Ok(());
        }
        ensure!(y < h, "RLE4 BMP rows exceed image bounds");
        if n != 0 {
            ensure!(
                (op >> 4) < colors && (n == 1 || (op & 0xf) < colors) && n <= w - x,
                "RLE4 BMP encoded run exceeds row or palette"
            );
            x += n;
            continue;
        }
        match op {
            0 => {
                omitted |= x < w;
                x = 0;
                y += 1;
            }
            2 => {
                let delta = bytes
                    .get(pos..pos + 2)
                    .context("truncated RLE4 BMP delta")?;
                pos += 2;
                let dx = u32::from(delta[0]);
                let dy = u32::from(delta[1]);
                ensure!(
                    x + dx < w && y + dy < h,
                    "RLE4 BMP delta exceeds image bounds"
                );
                omitted |= dx != 0 || dy != 0;
                x += dx;
                y += dy;
            }
            count => {
                ensure!(count <= w - x, "RLE4 BMP absolute run exceeds row");
                let count = count as usize;
                // Absolute count is in pixels, not bytes. The packed high
                // nibble is first, with an unused final low nibble for odd
                // counts. The RLE4 specification requires word alignment;
                // the single required alignment byte is not a color index.
                let packed = count.div_ceil(2);
                let padded = packed + (packed & 1);
                let run = bytes
                    .get(pos..pos + padded)
                    .context("truncated RLE4 BMP absolute run or padding")?;
                for i in 0..count {
                    let v = u32::from(run[i / 2]);
                    let index = if i % 2 == 0 { v >> 4 } else { v & 0xf };
                    ensure!(index < colors, "RLE4 BMP absolute run exceeds palette");
                }
                pos += padded;
                x += count as u32;
            }
        }
    }
}

// The only newly enabled bitfields layout is ordinary 16-bit RGB565,
// with the three standard, contiguous, nonoverlapping masks following a
// 40-byte BITMAPINFOHEADER. Their union covers every bit of each u16, so
// all packed words are defined; the existing full decoder checks the
// complete raster. Explicit exact framing excludes palettes, alpha masks,
// arbitrary gaps, unsupported header variants and trailing bytes.
fn bmp_rgb565_frame(
    bytes: &[u8],
    offset: usize,
    dib: &[u8],
    w: u32,
    h: u32,
    image_size: u32,
) -> Result<()> {
    let dword = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    ensure!(
        offset == 66 && offset <= bytes.len(),
        "invalid RGB565 BMP mask or pixel offset"
    );
    ensure!(
        dword(&dib[32..36]) == 0 && dword(&dib[36..40]) == 0,
        "RGB565 BMP optional color table not supported"
    );
    let masks = bytes.get(54..66).context("truncated RGB565 BMP masks")?;
    ensure!(
        dword(&masks[0..4]) == 0xf800
            && dword(&masks[4..8]) == 0x07e0
            && dword(&masks[8..12]) == 0x001f,
        "unsupported RGB565 BMP masks"
    );
    // Both bottom-up and top-down bitfields are uncompressed, fixed-width
    // rows. Exactly the required DWORD alignment bytes are part of each
    // row, not additional pixels. No overflow or extra raster bytes.
    let row_bytes = u64::from(w)
        .checked_mul(2)
        .context("RGB565 BMP row overflow")?;
    let stride = row_bytes
        .checked_add(3)
        .context("RGB565 BMP stride overflow")?
        & !3;
    let payload = stride
        .checked_mul(u64::from(h))
        .context("RGB565 BMP raster size overflow")?;
    ensure!(
        payload == (bytes.len() - offset) as u64
            && (image_size == 0 || u64::from(image_size) == payload),
        "invalid RGB565 BMP pixel payload or trailing bytes"
    );
    Ok(())
}

// Additional standard bitfields only: RGB555 leaves bit 15 unused;
// little-endian BGRX leaves the high byte unused (not alpha). The fixed
// masks define every color channel and ignore only the specified unused
// bits. Keep the existing RGB565 validator and other BMP paths unchanged.
fn bmp_additional_bitfields_frame(
    bytes: &[u8],
    offset: usize,
    dib: &[u8],
    w: u32,
    h: u32,
    image_size: u32,
    bpp: u16,
) -> Result<()> {
    let dword = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    ensure!(
        offset == 66 && offset <= bytes.len(),
        "invalid standard bitfields BMP mask or pixel offset"
    );
    ensure!(
        dword(&dib[32..36]) == 0 && dword(&dib[36..40]) == 0,
        "standard bitfields BMP optional color table not supported"
    );
    let masks = bytes
        .get(54..66)
        .context("truncated standard bitfields BMP masks")?;
    let expected = match bpp {
        16 => [0x7c00, 0x03e0, 0x001f],
        32 => [0x00ff0000, 0x0000ff00, 0x000000ff],
        _ => bail!("unsupported standard bitfields BMP depth"),
    };
    ensure!(
        [
            dword(&masks[0..4]),
            dword(&masks[4..8]),
            dword(&masks[8..12])
        ] == expected,
        "unsupported standard bitfields BMP masks"
    );
    let row_bytes = u64::from(w)
        .checked_mul(u64::from(bpp / 8))
        .context("standard bitfields BMP row overflow")?;
    let stride = row_bytes
        .checked_add(3)
        .context("standard bitfields BMP stride overflow")?
        & !3;
    let payload = stride
        .checked_mul(u64::from(h))
        .context("standard bitfields BMP raster size overflow")?;
    ensure!(
        payload == (bytes.len() - offset) as u64
            && (image_size == 0 || u64::from(image_size) == payload),
        "invalid standard bitfields BMP pixel payload or trailing bytes"
    );
    Ok(())
}

// BMP file headers include a declared byte length and pixel offset that the
// underlying decoder does not enforce. Validate the existing uncompressed
// layout or the narrowly framed ordinary BI_RLE8/BI_RLE4 and standard bitfields above.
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
    if compression == 1 {
        ensure!(
            dib_size == 40 && bpp == 8 && i32::from_le_bytes(dib[8..12].try_into().unwrap()) > 0,
            "unsupported RLE8 BMP header, depth or top-down layout"
        );
        return bmp_rle8_frame(bytes, offset, dib, w, h, image_size);
    }
    if compression == 2 {
        ensure!(
            dib_size == 40 && bpp == 4 && i32::from_le_bytes(dib[8..12].try_into().unwrap()) > 0,
            "unsupported RLE4 BMP header, depth or top-down layout"
        );
        return bmp_rle4_frame(bytes, offset, dib, w, h, image_size);
    }
    if compression == 3 && dib_size == 40 {
        // The exact RGB555 masks distinguish this branch from the already
        // supported RGB565 layout. A 32-bit bitfields header can enter only
        // the separate strict standard BGRX validator.
        const RGB555_MASKS: [u8; 12] = [0x00, 0x7c, 0, 0, 0xe0, 0x03, 0, 0, 0x1f, 0, 0, 0];
        if bpp == 32 || (bpp == 16 && bytes.get(54..66) == Some(RGB555_MASKS.as_slice())) {
            return bmp_additional_bitfields_frame(bytes, offset, dib, w, h, image_size, bpp);
        }
    }
    if compression == 3 {
        ensure!(
            dib_size == 40 && bpp == 16,
            "unsupported RGB565 BMP header or depth"
        );
        return bmp_rgb565_frame(bytes, offset, dib, w, h, image_size);
    }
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

// Strict RIFF framing for the newly supported animated subset. The decoder's
// own chunk walker can skip unknown bytes and some versions do not check the
// VP8 dimensions in the ALPH+VP8 path, so validate frame framing independently.
fn webp_chunk<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<([u8; 4], &'a [u8])> {
    let header = bytes.get(*pos..*pos + 8).context("truncated WebP chunk")?;
    let kind = header[..4].try_into().unwrap();
    let n = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    let start = *pos + 8;
    let end = start.checked_add(n).context("WebP chunk size overflow")?;
    let padded = end
        .checked_add(n & 1)
        .context("WebP chunk padding overflow")?;
    let data = bytes.get(start..end).context("truncated WebP chunk data")?;
    ensure!(padded <= bytes.len(), "truncated WebP chunk padding");
    ensure!(n & 1 == 0 || bytes[end] == 0, "invalid WebP chunk padding");
    *pos = padded;
    Ok((kind, data))
}

fn webp_u24(data: &[u8]) -> u32 {
    u32::from_le_bytes([data[0], data[1], data[2], 0])
}

// Parse only dimensions and key-frame/bitstream signatures. The pinned
// actual decoder still processes the entire VP8/VP8L raster.
fn webp_bitstream(kind: [u8; 4], data: &[u8], w: u32, h: u32) -> Result<bool> {
    let (bw, bh, alpha) = match &kind {
        b"VP8 " => {
            let header = data.get(..10).context("truncated WebP VP8 header")?;
            ensure!(
                header[0] & 1 == 0 && header[3..6] == [0x9d, 0x01, 0x2a],
                "invalid WebP VP8 key-frame signature"
            );
            (
                u32::from(u16::from_le_bytes(header[6..8].try_into().unwrap()) & 0x3fff),
                u32::from(u16::from_le_bytes(header[8..10].try_into().unwrap()) & 0x3fff),
                false,
            )
        }
        b"VP8L" => {
            let header = data.get(..5).context("truncated WebP VP8L header")?;
            ensure!(header[0] == 0x2f, "invalid WebP VP8L signature");
            let bits = u32::from_le_bytes(header[1..5].try_into().unwrap());
            ensure!(bits >> 29 == 0, "invalid WebP VP8L version");
            (
                (bits & 0x3fff) + 1,
                (bits >> 14 & 0x3fff) + 1,
                bits & (1 << 28) != 0,
            )
        }
        _ => bail!("unsupported WebP animation bitstream chunk"),
    };
    ensure!(
        bw == w && bh == h,
        "WebP animation bitstream dimensions differ from frame"
    );
    Ok(alpha)
}

fn webp_animation_frame(data: &[u8], w: u32, h: u32, alpha_flag: bool) -> Result<u32> {
    let hdr = data.get(..16).context("truncated WebP animation frame")?;
    let x = webp_u24(&hdr[..3]) * 2;
    let y = webp_u24(&hdr[3..6]) * 2;
    let fw = webp_u24(&hdr[6..9]) + 1;
    let fh = webp_u24(&hdr[9..12]) + 1;
    ensure!(
        x + fw <= w && y + fh <= h,
        "invalid WebP animation frame bounds"
    );
    ensure!(hdr[15] & 0xfc == 0, "invalid WebP animation frame flags");
    let mut pos = 16;
    let (mut kind, mut raster) = webp_chunk(data, &mut pos)?;
    let has_alpha_chunk = &kind == b"ALPH";
    if has_alpha_chunk {
        ensure!(alpha_flag, "WebP animation alpha flag missing");
        let flags = *raster.first().context("truncated WebP alpha header")?;
        ensure!(
            flags & 0xc0 == 0 && flags & 3 <= 1 && (flags >> 4) & 3 <= 1,
            "invalid WebP alpha flags"
        );
        if flags & 3 == 0 {
            ensure!(
                raster.len() == (fw * fh) as usize + 1,
                "invalid WebP raw alpha payload length"
            );
        }
        (kind, raster) = webp_chunk(data, &mut pos)?;
        ensure!(&kind == b"VP8 ", "WebP alpha chunk must precede VP8");
    }
    let lossless_alpha = webp_bitstream(kind, raster, fw, fh)?;
    ensure!(
        !lossless_alpha || alpha_flag,
        "WebP animation alpha flag missing"
    );
    ensure!(
        pos == data.len(),
        "unexpected WebP animation frame trailing chunk"
    );
    Ok(webp_u24(&hdr[12..15]))
}

fn webp_animation(bytes: &[u8]) -> Result<(u32, u32, Vec<u32>)> {
    let mut pos = 12;
    let (kind, header) = webp_chunk(bytes, &mut pos)?;
    ensure!(
        &kind == b"VP8X" && header.len() == 10,
        "invalid WebP animation header"
    );
    let flags = header[0];
    ensure!(
        flags & 2 != 0 && flags & 0xc1 == 0 && header[1..4] == [0; 3],
        "invalid WebP animation extended flags"
    );
    let w = webp_u24(&header[4..7]) + 1;
    let h = webp_u24(&header[7..10]) + 1;
    dimensions(w, h)?;
    let mut animation = false;
    let mut durations = Vec::new();
    let mut profile = false;
    let mut exif = false;
    let mut xmp = false;
    while pos < bytes.len() {
        let (kind, data) = webp_chunk(bytes, &mut pos)?;
        match &kind {
            b"ICCP" => {
                ensure!(
                    flags & 0x20 != 0 && !profile && !animation,
                    "invalid WebP ICCP ordering"
                );
                profile = true;
            }
            b"ANIM" => {
                ensure!(
                    !animation && data.len() == 6,
                    "invalid WebP animation control"
                );
                animation = true;
            }
            b"ANMF" => {
                ensure!(
                    animation && !exif && !xmp,
                    "invalid WebP animation frame ordering"
                );
                ensure!(
                    durations.len() < 32
                        && u64::from(w) * u64::from(h) * (durations.len() + 1) as u64 <= 8_000_000,
                    "WebP animation frame count or cumulative pixel limit"
                );
                durations.push(webp_animation_frame(data, w, h, flags & 0x10 != 0)?);
            }
            b"EXIF" => {
                ensure!(
                    flags & 8 != 0 && !exif && !durations.is_empty(),
                    "invalid WebP EXIF ordering"
                );
                exif = true;
            }
            b"XMP " => {
                ensure!(
                    flags & 4 != 0 && !xmp && !durations.is_empty(),
                    "invalid WebP XMP ordering"
                );
                xmp = true;
            }
            _ => bail!("unsupported WebP animation top-level chunk"),
        }
    }
    ensure!(
        !durations.is_empty()
            && profile == (flags & 0x20 != 0)
            && exif == (flags & 8 != 0)
            && xmp == (flags & 4 != 0),
        "incomplete WebP animation or inconsistent metadata flags"
    );
    Ok((w, h, durations))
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
        let (w, h) = decoder.dimensions();
        dimensions(w, h)?;
        let animation = if decoder.is_animated() {
            let (aw, ah, durations) = webp_animation(bytes)?;
            ensure!(
                (aw, ah) == (w, h) && decoder.num_frames() as usize == durations.len(),
                "WebP animation decoder frame count or dimensions mismatch"
            );
            Some(durations)
        } else {
            None
        };
        let size = decoder
            .output_buffer_size()
            .context("WebP output size overflow")?;
        ensure!(size <= MAX_ALLOC, "WebP output size limit");
        let mut pixels = vec![0; size];
        if let Some(durations) = animation {
            // Reuse one bounded canvas output, validating every complete
            // frame rather than accepting a corrupt later frame.
            for duration in durations {
                ensure!(
                    decoder
                        .read_frame(&mut pixels)
                        .context("invalid WebP animation frame")?
                        == duration,
                    "WebP animation frame duration mismatch"
                );
            }
            ensure!(
                matches!(
                    decoder.read_frame(&mut pixels),
                    Err(image_webp::DecodingError::NoMoreFrames)
                ),
                "WebP animation has unexpected extra frame"
            );
        } else {
            decoder
                .read_image(&mut pixels)
                .context("invalid or oversized WebP")?;
        }
        return Ok(());
    }
    let format = match format {
        "png" => {
            if png_frame(bytes)? {
                return apng::validate(bytes);
            }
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

#[cfg(test)]
mod rle8_tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::Value;

    #[test]
    fn bmp_rle8_exact_rgb_oracle() {
        let manifest: Value =
            serde_json::from_str(include_str!("../tests/bmp_rle8_fixture.json")).unwrap();
        for (name, fixture) in manifest.as_object().unwrap() {
            let bytes = STANDARD.decode(fixture["data"].as_str().unwrap()).unwrap();
            let expected = STANDARD.decode(fixture["rgb"].as_str().unwrap()).unwrap();
            validate("bmp", &bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
            let mut reader = ImageReader::with_format(Cursor::new(&bytes), ImageFormat::Bmp);
            let mut limits = Limits::default();
            limits.max_image_width = Some(MAX_DIM);
            limits.max_image_height = Some(MAX_DIM);
            limits.max_alloc = Some(MAX_ALLOC as u64);
            reader.limits(limits);
            let pixels = reader.decode().unwrap().to_rgb8();
            assert_eq!(
                (pixels.width(), pixels.height()),
                (
                    fixture["w"].as_u64().unwrap() as u32,
                    fixture["h"].as_u64().unwrap() as u32
                ),
                "{name}"
            );
            assert_eq!(pixels.into_raw(), expected, "{name}");
            println!("PASS locked image decoder exact RLE8 RGB {name}");
        }
    }

    #[test]
    fn bmp_rle8_worker_bounds_decode_all_pixels() {
        // Two colors, standard tightly framed 40-byte DIB; decode pixels at
        // both the exact axis and total-pixel bounds without relaxing either.
        for (w, h) in [(MAX_DIM, 1_u32), (2000, 1000)] {
            let mut row = Vec::new();
            for _ in 0..w / 255 {
                row.extend([255, 1]);
            }
            if w % 255 != 0 {
                row.extend([(w % 255) as u8, 1]);
            }
            row.extend([0, 0]);
            let stream = row.repeat(h as usize);
            let offset = 62_u32;
            let size = stream.len() as u32 + 2;
            let mut bmp = b"BM".to_vec();
            bmp.extend((offset + size).to_le_bytes());
            bmp.extend([0; 4]);
            bmp.extend(offset.to_le_bytes());
            bmp.extend(40_u32.to_le_bytes());
            bmp.extend(w.to_le_bytes());
            bmp.extend(h.to_le_bytes());
            bmp.extend(1_u16.to_le_bytes());
            bmp.extend(8_u16.to_le_bytes());
            bmp.extend(1_u32.to_le_bytes());
            bmp.extend(size.to_le_bytes());
            bmp.extend([0; 8]);
            bmp.extend(2_u32.to_le_bytes());
            bmp.extend(0_u32.to_le_bytes());
            bmp.extend([0, 0, 0, 0, 0, 0, 255, 0]);
            bmp.extend(stream);
            bmp.extend([0, 1]);
            validate("bmp", &bmp).unwrap();
            let mut reader = ImageReader::with_format(Cursor::new(&bmp), ImageFormat::Bmp);
            let mut limits = Limits::default();
            limits.max_image_width = Some(MAX_DIM);
            limits.max_image_height = Some(MAX_DIM);
            limits.max_alloc = Some(MAX_ALLOC as u64);
            reader.limits(limits);
            let pixels = reader.decode().unwrap().to_rgb8();
            assert_eq!((pixels.width(), pixels.height()), (w, h));
            assert!(
                pixels
                    .as_raw()
                    .chunks_exact(3)
                    .all(|rgb| rgb == [255, 0, 0])
            );
            println!("PASS locked image decoder exact RLE8 bound pixels {w}x{h}");
        }
    }
}

#[cfg(test)]
mod rle4_tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::Value;

    #[test]
    fn bmp_rle4_exact_rgb_oracle() {
        let manifest: Value =
            serde_json::from_str(include_str!("../tests/bmp_rle4_fixture.json")).unwrap();
        for (name, fixture) in manifest.as_object().unwrap() {
            let bytes = STANDARD.decode(fixture["data"].as_str().unwrap()).unwrap();
            let expected = STANDARD.decode(fixture["rgb"].as_str().unwrap()).unwrap();
            validate("bmp", &bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
            let mut reader = ImageReader::with_format(Cursor::new(&bytes), ImageFormat::Bmp);
            let mut limits = Limits::default();
            limits.max_image_width = Some(MAX_DIM);
            limits.max_image_height = Some(MAX_DIM);
            limits.max_alloc = Some(MAX_ALLOC as u64);
            reader.limits(limits);
            let pixels = reader.decode().unwrap().to_rgb8();
            assert_eq!(
                (pixels.width(), pixels.height()),
                (
                    fixture["w"].as_u64().unwrap() as u32,
                    fixture["h"].as_u64().unwrap() as u32
                ),
                "{name}"
            );
            assert_eq!(pixels.into_raw(), expected, "{name}");
            println!("PASS locked image decoder exact RLE4 RGB {name}");
        }
    }

    #[test]
    fn bmp_rle4_worker_bounds_decode_all_pixels() {
        // Two colors, standard tightly framed 40-byte DIB; decode pixels at
        // both the exact axis and total-pixel bounds without relaxing either.
        for (w, h) in [(MAX_DIM, 1_u32), (2000, 1000)] {
            let mut row = Vec::new();
            for _ in 0..w / 255 {
                row.extend([255, 0x11]);
            }
            if w % 255 != 0 {
                row.extend([(w % 255) as u8, 0x11]);
            }
            row.extend([0, 0]);
            let stream = row.repeat(h as usize);
            let offset = 62_u32;
            let size = stream.len() as u32 + 2;
            let mut bmp = b"BM".to_vec();
            bmp.extend((offset + size).to_le_bytes());
            bmp.extend([0; 4]);
            bmp.extend(offset.to_le_bytes());
            bmp.extend(40_u32.to_le_bytes());
            bmp.extend(w.to_le_bytes());
            bmp.extend(h.to_le_bytes());
            bmp.extend(1_u16.to_le_bytes());
            bmp.extend(4_u16.to_le_bytes());
            bmp.extend(2_u32.to_le_bytes());
            bmp.extend(size.to_le_bytes());
            bmp.extend([0; 8]);
            bmp.extend(2_u32.to_le_bytes());
            bmp.extend(0_u32.to_le_bytes());
            bmp.extend([0, 0, 0, 0, 0, 0, 255, 0]);
            bmp.extend(stream);
            bmp.extend([0, 1]);
            validate("bmp", &bmp).unwrap();
            let mut reader = ImageReader::with_format(Cursor::new(&bmp), ImageFormat::Bmp);
            let mut limits = Limits::default();
            limits.max_image_width = Some(MAX_DIM);
            limits.max_image_height = Some(MAX_DIM);
            limits.max_alloc = Some(MAX_ALLOC as u64);
            reader.limits(limits);
            let pixels = reader.decode().unwrap().to_rgb8();
            assert_eq!((pixels.width(), pixels.height()), (w, h));
            assert!(
                pixels
                    .as_raw()
                    .chunks_exact(3)
                    .all(|rgb| rgb == [255, 0, 0])
            );
            println!("PASS locked image decoder exact RLE4 bound pixels {w}x{h}");
        }
    }
}

#[cfg(test)]
mod rgb565_tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use image::{ColorType, RgbImage};
    use serde_json::Value;

    fn decoded(bytes: &[u8]) -> RgbImage {
        validate("bmp", bytes).unwrap();
        let mut reader = ImageReader::with_format(Cursor::new(bytes), ImageFormat::Bmp);
        let mut limits = Limits::default();
        limits.max_image_width = Some(MAX_DIM);
        limits.max_image_height = Some(MAX_DIM);
        limits.max_alloc = Some(MAX_ALLOC as u64);
        reader.limits(limits);
        let decoded = reader.decode().unwrap();
        assert_eq!(decoded.color(), ColorType::Rgb8);
        decoded.to_rgb8()
    }

    #[test]
    fn bmp_rgb565_exact_fixture_pixels() {
        let manifest: Value =
            serde_json::from_str(include_str!("../tests/bmp_rgb565_fixture.json")).unwrap();
        for (name, value) in manifest.as_object().unwrap() {
            let bytes = STANDARD.decode(value["data"].as_str().unwrap()).unwrap();
            let expected = STANDARD.decode(value["rgb"].as_str().unwrap()).unwrap();
            let pixels = decoded(&bytes);
            assert_eq!(
                (pixels.width(), pixels.height()),
                (
                    value["w"].as_u64().unwrap() as u32,
                    value["h"].as_u64().unwrap() as u32
                ),
                "{name}"
            );
            assert_eq!(pixels.into_raw(), expected, "{name}");
            println!("PASS locked decoder exact RGB565 fixture {name}");
        }
    }

    // Independently generate packed pixels from displayed coordinates rather
    // than transcribing the decoder's lookup tables or re-reading its output.
    fn generated(w: u32, h: u32, top_down: bool, word: impl Fn(u32, u32) -> u16) -> Vec<u8> {
        let stride = (w * 2 + 3) & !3;
        let payload = stride * h;
        let mut bytes = b"BM".to_vec();
        bytes.extend((66 + payload).to_le_bytes());
        bytes.extend([0; 4]);
        bytes.extend(66_u32.to_le_bytes());
        bytes.extend(40_u32.to_le_bytes());
        bytes.extend(w.to_le_bytes());
        let signed_height = if top_down {
            -i32::try_from(h).unwrap()
        } else {
            i32::try_from(h).unwrap()
        };
        bytes.extend(signed_height.to_le_bytes());
        bytes.extend(1_u16.to_le_bytes());
        bytes.extend(16_u16.to_le_bytes());
        bytes.extend(3_u32.to_le_bytes());
        bytes.extend(payload.to_le_bytes());
        bytes.extend([0; 16]);
        for mask in [0xf800_u32, 0x07e0, 0x001f] {
            bytes.extend(mask.to_le_bytes());
        }
        for y in 0..h {
            let row = if top_down { y } else { h - 1 - y };
            for x in 0..w {
                bytes.extend(word(x, row).to_le_bytes());
            }
            bytes.extend(&[0xa5, 0x5a][..(stride - w * 2) as usize]);
        }
        bytes
    }

    #[test]
    fn bmp_rgb565_all_packed_words_both_orientations() {
        // A mathematically normalized nearest intensity oracle; Pillow's
        // floor conversion differs by at most one 8-bit channel value.
        let scale = |n: u32, max: u32| ((n * 255 + max / 2) / max) as u8;
        for top_down in [false, true] {
            let bytes = generated(256, 256, top_down, |x, y| (y * 256 + x) as u16);
            let pixels = decoded(&bytes);
            assert_eq!(pixels.dimensions(), (256, 256));
            for (word, pixel) in pixels.pixels().enumerate() {
                let n = word as u32;
                assert_eq!(
                    pixel.0,
                    [
                        scale((n >> 11) & 31, 31),
                        scale((n >> 5) & 63, 63),
                        scale(n & 31, 31)
                    ],
                    "packed word {word:04x}, top_down {top_down}"
                );
            }
            println!("PASS locked decoder all 65536 RGB565 words top_down={top_down}");
        }
    }

    #[test]
    fn bmp_rgb565_exact_axis_and_near_byte_limit() {
        for (w, h) in [(MAX_DIM, 1_u32), (349, 999)] {
            let bytes = generated(w, h, false, |_, _| 0xf800);
            let pixels = decoded(&bytes);
            assert_eq!(pixels.dimensions(), (w, h));
            assert!(pixels.pixels().all(|p| p.0 == [255, 0, 0]));
            println!("PASS locked decoder exact RGB565 bounds {w}x{h}");
        }
    }
}

#[cfg(test)]
mod standard_bitfields_tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use image::{ColorType, RgbImage};
    use serde_json::Value;

    fn decoded(bytes: &[u8]) -> RgbImage {
        validate("bmp", bytes).unwrap();
        let mut reader = ImageReader::with_format(Cursor::new(bytes), ImageFormat::Bmp);
        let mut limits = Limits::default();
        limits.max_image_width = Some(MAX_DIM);
        limits.max_image_height = Some(MAX_DIM);
        limits.max_alloc = Some(MAX_ALLOC as u64);
        reader.limits(limits);
        let decoded = reader.decode().unwrap();
        assert_eq!(decoded.color(), ColorType::Rgb8);
        decoded.to_rgb8()
    }

    #[test]
    fn bmp_standard_bitfields_exact_fixture_pixels() {
        let manifest: Value =
            serde_json::from_str(include_str!("../tests/bmp_standard_bitfields_fixture.json"))
                .unwrap();
        for (name, value) in manifest.as_object().unwrap() {
            let bytes = STANDARD.decode(value["data"].as_str().unwrap()).unwrap();
            let expected = STANDARD.decode(value["rgb"].as_str().unwrap()).unwrap();
            let pixels = decoded(&bytes);
            assert_eq!(
                (pixels.width(), pixels.height()),
                (
                    value["w"].as_u64().unwrap() as u32,
                    value["h"].as_u64().unwrap() as u32
                ),
                "{name}"
            );
            assert_eq!(pixels.into_raw(), expected, "{name}");
            println!("PASS locked decoder exact standard bitfields fixture {name}");
        }
    }

    fn generated(
        w: u32,
        h: u32,
        bpp: u16,
        top_down: bool,
        word: impl Fn(u32, u32) -> u32,
    ) -> Vec<u8> {
        let row_bytes = w * u32::from(bpp / 8);
        let stride = (row_bytes + 3) & !3;
        let payload = stride * h;
        let mut bytes = b"BM".to_vec();
        bytes.extend((66 + payload).to_le_bytes());
        bytes.extend([0; 4]);
        bytes.extend(66_u32.to_le_bytes());
        bytes.extend(40_u32.to_le_bytes());
        bytes.extend(w.to_le_bytes());
        let signed_height = if top_down {
            -i32::try_from(h).unwrap()
        } else {
            i32::try_from(h).unwrap()
        };
        bytes.extend(signed_height.to_le_bytes());
        bytes.extend(1_u16.to_le_bytes());
        bytes.extend(bpp.to_le_bytes());
        bytes.extend(3_u32.to_le_bytes());
        bytes.extend(payload.to_le_bytes());
        bytes.extend([0; 16]);
        for mask in if bpp == 16 {
            [0x7c00_u32, 0x03e0, 0x001f]
        } else {
            [0x00ff0000_u32, 0x0000ff00, 0x000000ff]
        } {
            bytes.extend(mask.to_le_bytes());
        }
        for y in 0..h {
            let row = if top_down { y } else { h - 1 - y };
            for x in 0..w {
                let raw = word(x, row);
                if bpp == 16 {
                    bytes.extend((raw as u16).to_le_bytes());
                } else {
                    bytes.extend(raw.to_le_bytes());
                }
            }
            bytes.extend(&[0xa5, 0x5a][..(stride - row_bytes) as usize]);
        }
        bytes
    }

    #[test]
    fn bmp_rgb555_all_packed_words_both_orientations() {
        let scale = |n: u32| ((n * 255 + 15) / 31) as u8;
        for top_down in [false, true] {
            let bytes = generated(256, 256, 16, top_down, |x, y| y * 256 + x);
            let pixels = decoded(&bytes);
            assert_eq!(pixels.dimensions(), (256, 256));
            for (word, pixel) in pixels.pixels().enumerate() {
                let n = word as u32;
                assert_eq!(
                    pixel.0,
                    [scale((n >> 10) & 31), scale((n >> 5) & 31), scale(n & 31)],
                    "RGB555 word {word:04x} top_down={top_down}"
                );
            }
            println!("PASS locked decoder all 65536 RGB555 words top_down={top_down}");
        }
    }

    #[test]
    fn bmp_bgrx_every_channel_crossed_unused_byte_both_orientations() {
        // Each selected channel covers all 256 values crossed with each
        // possible unused high byte. The other two channels have independent
        // nonzero values, so the oracle detects wrong order, X or alpha use.
        for top_down in [false, true] {
            for channel in 0..3usize {
                let bytes = generated(256, 256, 32, top_down, |x, y| {
                    let mut rgb = [0x57_u32, 0x9b, 0xd3];
                    rgb[channel] = x;
                    (y << 24) | (rgb[0] << 16) | (rgb[1] << 8) | rgb[2]
                });
                let pixels = decoded(&bytes);
                assert_eq!(pixels.dimensions(), (256, 256));
                for (i, pixel) in pixels.pixels().enumerate() {
                    let mut expected = [0x57_u8, 0x9b, 0xd3];
                    expected[channel] = (i % 256) as u8;
                    assert_eq!(
                        pixel.0, expected,
                        "BGRX channel {channel} word {i:04x} top_down={top_down}"
                    );
                }
                println!(
                    "PASS locked decoder BGRX each 65536 channel={channel}/unused-byte top_down={top_down}"
                );
            }
        }
    }

    #[test]
    fn bmp_standard_bitfields_exact_axis_and_near_byte_limit() {
        for (bpp, w, h) in [
            (16, MAX_DIM, 1_u32),
            (16, 349, 999),
            (32, MAX_DIM, 1),
            (32, 174, 1005),
        ] {
            let bytes = generated(w, h, bpp, false, |_, _| {
                if bpp == 16 { 0xfc00 } else { 0xbeff0000 }
            });
            let pixels = decoded(&bytes);
            assert_eq!(pixels.dimensions(), (w, h));
            assert!(pixels.pixels().all(|p| p.0 == [255, 0, 0]));
            println!("PASS locked decoder exact standard bitfields bounds {bpp}bpp {w}x{h}");
        }
    }
}
