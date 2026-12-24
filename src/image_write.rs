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

pub(crate) fn validate(format: &str, bytes: &[u8]) -> Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BYTES,
        "image input exceeds bounded size"
    );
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
