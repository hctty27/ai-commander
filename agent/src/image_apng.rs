// APNG validation only: the parent always publishes the exact original bytes.
// Structural, zlib and raster checks run in the existing isolated Linux worker.
use super::{MAX_ALLOC, dimensions};
use anyhow::{Context, Result, ensure};
use png::{BitDepth, BlendOp, ColorType, DisposeOp, FrameControl};
use std::io::Cursor;

const MAX_FRAMES: usize = 32;
const MAX_CANVAS_PIXELS: u64 = 8_000_000;

fn word(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().unwrap())
}

fn half(bytes: &[u8]) -> u16 {
    u16::from_be_bytes(bytes.try_into().unwrap())
}

struct Geometry {
    width: u32,
    height: u32,
    depth: u8,
    color: ColorType,
    bits: u64,
    interlaced: bool,
}

impl Geometry {
    fn from_header(data: &[u8]) -> Result<Self> {
        ensure!(data.len() == 13, "invalid APNG header");
        let width = word(&data[..4]);
        let height = word(&data[4..8]);
        dimensions(width, height)?;
        let depth = data[8];
        let (color, channels) = match (data[9], depth) {
            (0, 1 | 2 | 4 | 8 | 16) => (ColorType::Grayscale, 1),
            (2, 8 | 16) => (ColorType::Rgb, 3),
            (3, 1 | 2 | 4 | 8) => (ColorType::Indexed, 1),
            (4, 8 | 16) => (ColorType::GrayscaleAlpha, 2),
            (6, 8 | 16) => (ColorType::Rgba, 4),
            _ => anyhow::bail!("invalid APNG color type or bit depth"),
        };
        ensure!(
            data[10] == 0 && data[11] == 0 && data[12] <= 1,
            "invalid APNG compression, filter or interlace"
        );
        Ok(Self {
            width,
            height,
            depth,
            color,
            bits: u64::from(depth) * channels,
            interlaced: data[12] == 1,
        })
    }

    fn row_bytes(&self, width: u32) -> u64 {
        (u64::from(width) * self.bits).div_ceil(8)
    }

    fn scanline_bytes(&self, width: u32, height: u32) -> u64 {
        if !self.interlaced {
            return (self.row_bytes(width) + 1) * u64::from(height);
        }
        // Adam7: each nonempty pass has its own rows and filter bytes.
        [
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ]
        .into_iter()
        .map(|(x, y, dx, dy)| {
            let w = width.saturating_sub(x).div_ceil(dx);
            let h = height.saturating_sub(y).div_ceil(dy);
            if w == 0 || h == 0 {
                0
            } else {
                (self.row_bytes(w) + 1) * u64::from(h)
            }
        })
        .sum()
    }
}

struct Raster {
    width: u32,
    height: u32,
    control: Option<FrameControl>,
    compressed: Vec<u8>,
}

impl Raster {
    fn new(width: u32, height: u32, control: Option<FrameControl>) -> Self {
        Self {
            width,
            height,
            control,
            compressed: Vec::new(),
        }
    }
}

fn sequence(data: &[u8], next: &mut u32) -> Result<()> {
    ensure!(
        data.len() >= 4 && word(&data[..4]) == *next,
        "invalid APNG chunk sequence"
    );
    *next = next.checked_add(1).context("APNG sequence overflow")?;
    Ok(())
}

fn control(data: &[u8], geometry: &Geometry, next: &mut u32) -> Result<FrameControl> {
    ensure!(data.len() == 26, "invalid APNG frame control");
    sequence(data, next)?;
    let width = word(&data[4..8]);
    let height = word(&data[8..12]);
    let x_offset = word(&data[12..16]);
    let y_offset = word(&data[16..20]);
    ensure!(
        width > 0
            && height > 0
            && u64::from(x_offset) + u64::from(width) <= u64::from(geometry.width)
            && u64::from(y_offset) + u64::from(height) <= u64::from(geometry.height),
        "invalid APNG frame bounds"
    );
    Ok(FrameControl {
        sequence_number: word(&data[..4]),
        width,
        height,
        x_offset,
        y_offset,
        delay_num: half(&data[20..22]),
        delay_den: half(&data[22..24]),
        dispose_op: DisposeOp::from_u8(data[24]).context("invalid APNG disposal")?,
        blend_op: BlendOp::from_u8(data[25]).context("invalid APNG blend")?,
    })
}

// The entire input is already bounded to 700000 bytes by the parent/worker.
// Preflight every chunk and count all rasters before inflating any byte.
fn preflight(bytes: &[u8]) -> Result<(Geometry, (u32, u32), Vec<Raster>)> {
    let geometry = Geometry::from_header(bytes.get(16..29).context("truncated APNG header")?)?;
    let mut rasters = vec![Raster::new(geometry.width, geometry.height, None)];
    let mut animation = None;
    let mut expected_rasters = 0usize;
    let mut controls = 0u32;
    let mut next_sequence = 0u32;
    let mut idat = false;
    let mut idat_closed = false;
    let mut pos = 8usize;
    loop {
        let header = bytes.get(pos..pos + 8).context("truncated APNG chunk")?;
        let len = word(&header[..4]) as usize;
        let kind = &header[4..8];
        ensure!(
            kind.iter().all(u8::is_ascii_alphabetic),
            "invalid APNG chunk type"
        );
        let end = pos
            .checked_add(12)
            .and_then(|p| p.checked_add(len))
            .context("APNG chunk length overflow")?;
        ensure!(end <= bytes.len(), "truncated APNG chunk");
        let data = &bytes[pos + 8..end - 4];
        let mut crc = flate2::Crc::new();
        crc.update(kind);
        crc.update(data);
        ensure!(
            crc.sum() == word(&bytes[end - 4..end]),
            "invalid APNG chunk CRC"
        );
        if idat && kind != b"IDAT" {
            idat_closed = true;
        }
        match kind {
            b"IHDR" => ensure!(pos == 8 && len == 13, "duplicate or invalid APNG header"),
            b"acTL" => {
                ensure!(
                    !idat && animation.is_none() && len == 8,
                    "invalid APNG animation control ordering"
                );
                let frames = word(&data[..4]);
                ensure!(
                    frames > 0 && frames as usize <= MAX_FRAMES && controls <= frames,
                    "APNG frame count or cumulative pixel limit"
                );
                animation = Some((frames, word(&data[4..])));
            }
            b"fcTL" => {
                let item = control(data, &geometry, &mut next_sequence)?;
                controls += 1;
                // Both acTL and the optional initial fcTL precede IDAT;
                // the specification allows either relative order.
                if let Some((frames, _)) = animation {
                    ensure!(controls <= frames, "unexpected extra APNG frame");
                }
                if !idat {
                    ensure!(
                        rasters[0].control.is_none()
                            && item.width == geometry.width
                            && item.height == geometry.height
                            && item.x_offset == 0
                            && item.y_offset == 0,
                        "invalid APNG IDAT frame geometry"
                    );
                    rasters[0].control = Some(item);
                } else {
                    ensure!(
                        !rasters.last().unwrap().compressed.is_empty()
                            && rasters.len() < expected_rasters,
                        "missing or unexpected APNG frame data"
                    );
                    rasters.push(Raster::new(item.width, item.height, Some(item)));
                }
            }
            b"IDAT" => {
                ensure!(
                    !idat_closed && rasters.len() == 1,
                    "invalid APNG IDAT order"
                );
                if !idat {
                    let (frames, _) = animation.context("APNG missing animation control")?;
                    // If the default is independent, it also consumes one
                    // raster slot and one canvas worth of the cumulative budget.
                    expected_rasters = frames as usize + usize::from(rasters[0].control.is_none());
                    ensure!(
                        expected_rasters <= MAX_FRAMES
                            && u64::from(geometry.width)
                                * u64::from(geometry.height)
                                * expected_rasters as u64
                                <= MAX_CANVAS_PIXELS,
                        "APNG frame count or cumulative pixel limit"
                    );
                    idat = true;
                }
                rasters[0].compressed.extend_from_slice(data);
            }
            b"fdAT" => {
                ensure!(
                    idat && rasters.len() > 1,
                    "APNG frame data without frame control"
                );
                sequence(data, &mut next_sequence)?;
                rasters
                    .last_mut()
                    .unwrap()
                    .compressed
                    .extend_from_slice(&data[4..]);
            }
            b"IEND" => {
                let anim = animation.context("APNG missing animation control")?;
                ensure!(
                    len == 0
                        && end == bytes.len()
                        && idat
                        && controls == anim.0
                        && rasters.len() == expected_rasters
                        && rasters.iter().all(|r| !r.compressed.is_empty()),
                    "incomplete APNG frames or invalid end"
                );
                return Ok((geometry, anim, rasters));
            }
            _ => {}
        }
        pos = end;
    }
}

// Independent exact stream check: png may discard data after its predicted
// raster size. Require the full zlib checksum/end, exact raw filter-row
// length, and all compressed bytes consumed. Output is never accumulated.
fn check_zlib(data: &[u8], expected: u64) -> Result<()> {
    use flate2::{Decompress, FlushDecompress, Status};
    ensure!(expected <= MAX_ALLOC as u64, "APNG raster size limit");
    let mut decoder = Decompress::new(true);
    let mut block = [0u8; 32 * 1024];
    loop {
        let input = decoder.total_in();
        let output = decoder.total_out();
        let status = decoder
            .decompress(&data[input as usize..], &mut block, FlushDecompress::None)
            .context("invalid APNG zlib stream")?;
        ensure!(decoder.total_out() <= expected, "excess APNG raster data");
        if status == Status::StreamEnd {
            ensure!(
                decoder.total_in() == data.len() as u64 && decoder.total_out() == expected,
                "APNG compressed trailing bytes or raster length mismatch"
            );
            return Ok(());
        }
        ensure!(
            decoder.total_in() > input || decoder.total_out() > output,
            "truncated APNG zlib stream"
        );
    }
}

fn same_control(a: Option<&FrameControl>, b: Option<&FrameControl>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.sequence_number == b.sequence_number
                && a.width == b.width
                && a.height == b.height
                && a.x_offset == b.x_offset
                && a.y_offset == b.y_offset
                && a.delay_num == b.delay_num
                && a.delay_den == b.delay_den
                && a.dispose_op == b.dispose_op
                && a.blend_op == b.blend_op
        }
        _ => false,
    }
}

// Identity decoding preserves indexed samples: verify real pixels, excluding
// unused row padding bits. Adam7's decoder writes with a full-canvas stride.
fn check_indices(raw: &[u8], raster: &Raster, geometry: &Geometry, colors: usize) -> Result<()> {
    let stride = geometry.row_bytes(if geometry.interlaced {
        geometry.width
    } else {
        raster.width
    }) as usize;
    let row_size = geometry.row_bytes(raster.width) as usize;
    let bits = usize::from(geometry.depth);
    let mask = ((1u16 << bits) - 1) as u8;
    for y in 0..raster.height as usize {
        let row = raw
            .get(y * stride..y * stride + row_size)
            .context("invalid APNG indexed row")?;
        for x in 0..raster.width as usize {
            let offset = x * bits;
            let index = (row[offset / 8] >> (8 - bits - offset % 8)) & mask;
            ensure!(
                usize::from(index) < colors,
                "APNG pixel index outside color table"
            );
        }
    }
    Ok(())
}

pub(super) fn validate(bytes: &[u8]) -> Result<()> {
    let (geometry, (frames, plays), rasters) = preflight(bytes)?;
    for raster in &rasters {
        check_zlib(
            &raster.compressed,
            geometry.scanline_bytes(raster.width, raster.height),
        )?;
    }
    // Direct, already-locked png decoder reads every actual subframe without
    // lossy compositing or transcoding. One reusable bounded output buffer;
    // reserve its complete size in the existing decoder allocation budget.
    let capacity = (geometry.row_bytes(geometry.width) * u64::from(geometry.height)) as usize;
    let budget = MAX_ALLOC
        .checked_sub(capacity)
        .context("APNG output size limit")?;
    let mut decoder =
        png::Decoder::new_with_limits(Cursor::new(bytes), png::Limits { bytes: budget });
    decoder.set_transformations(png::Transformations::IDENTITY);
    let mut reader = decoder.read_info().context("invalid APNG decoder header")?;
    let info = reader.info();
    let animation = info
        .animation_control
        .context("APNG decoder missing animation")?;
    ensure!(
        (info.width, info.height) == (geometry.width, geometry.height)
            && animation.num_frames == frames
            && animation.num_plays == plays
            && info.interlaced == geometry.interlaced
            && reader.output_color_type()
                == (geometry.color, BitDepth::from_u8(geometry.depth).unwrap())
            && reader.output_buffer_size() == Some(capacity),
        "APNG decoder metadata mismatch"
    );
    let colors = if geometry.color == ColorType::Indexed {
        let palette = info.palette.as_ref().context("APNG palette missing")?;
        let colors = palette.len() / 3;
        ensure!(
            colors > 0
                && colors <= 1usize << geometry.depth
                && palette.len() % 3 == 0
                && info.trns.as_ref().is_none_or(|t| t.len() <= colors),
            "invalid APNG palette"
        );
        Some(colors)
    } else {
        None
    };
    let mut pixels = vec![0u8; capacity];
    for raster in &rasters {
        // The Adam7 packed-sample decoder inserts bits using OR. Clear the
        // reusable buffer for each sub-byte frame, not just the first.
        if geometry.interlaced && geometry.depth < 8 {
            pixels.fill(0);
        }
        let out = reader
            .next_frame(&mut pixels)
            .context("invalid APNG raster")?;
        ensure!(
            (out.width, out.height) == (raster.width, raster.height)
                && out.color_type == geometry.color
                && out.bit_depth as u8 == geometry.depth
                && out.line_size as u64 == geometry.row_bytes(raster.width)
                && same_control(
                    raster.control.as_ref(),
                    reader.info().frame_control.as_ref()
                ),
            "APNG decoder raster metadata mismatch"
        );
        if let Some(colors) = colors {
            check_indices(&pixels, raster, &geometry, colors)?;
        }
    }
    // All declared raster streams and all CRCs were independently checked.
    // Finish the decoder too, including chunks after the last frame.
    reader.finish().context("invalid APNG trailer")?;
    Ok(())
}
