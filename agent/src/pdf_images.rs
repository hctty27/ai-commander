// Extract painted PDF image XObjects, not page screenshots. Run only inside the
// already resource-limited PDF worker. Preserve paint order, including forms.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::read::ZlibDecoder;
use image::{DynamicImage, ImageBuffer, ImageFormat, ImageReader, Limits, imageops::FilterType};
use image_webp::{ColorType, EncoderParams, WebPEncoder};
use lopdf::{Dictionary, Document, Object, ObjectId, Stream, content::Content};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    io::{Cursor, Read},
};

const MAX_DIM: u32 = 4096;
const MAX_PIXELS: usize = 2_000_000;
const MAX_TOTAL_PIXELS: usize = 8_000_000;
const MAX_IMAGES: usize = 32;
const MAX_OPS: usize = 20_000;
const MAX_CONTENT: usize = 1024 * 1024;
const WEBP_DIM: u32 = 1200;

pub(crate) struct Extraction {
    images: usize,
    pixels: usize,
    operations: usize,
    output_bytes: usize,
    // Same image can appear multiple times; preserve each paint occurrence
    // while avoiding repeated decode/encode work. Cache only small WebP payloads.
    cache: HashMap<ObjectId, String>,
}
impl Extraction {
    pub(crate) fn new() -> Self {
        Self {
            images: 0,
            pixels: 0,
            operations: 0,
            output_bytes: 0,
            cache: HashMap::new(),
        }
    }
    pub(crate) fn page(&mut self, doc: &Document, page: ObjectId) -> (Vec<Value>, Vec<String>) {
        let mut images = Vec::new();
        let mut notes = Vec::new();
        let result = (|| -> Result<()> {
            let resources =
                resolve(doc, doc.get_dictionary(page)?.get(b"Resources")?)?.as_dict()?;
            // No XObject resource means no external painted image to extract.
            // Original unpdf intentionally skips inline image operators.
            if resources.get(b"XObject").is_err() {
                return Ok(());
            }
            let mut content = Vec::new();
            for id in doc.get_page_contents(page) {
                let stream = doc.get_object(id)?.as_stream()?;
                let available = MAX_CONTENT.saturating_sub(content.len());
                let bytes = bounded_stream(stream, available)?;
                content.extend_from_slice(&bytes);
                ensure!(content.len() < MAX_CONTENT, "PDF page operator limit");
                content.push(b'\n');
            }
            self.walk(
                doc,
                resources,
                &content,
                0,
                &mut HashSet::new(),
                &mut images,
                &mut notes,
            )
        })();
        if let Err(e) = result {
            note(&mut notes, e.to_string());
        }
        (images, notes)
    }
    fn walk(
        &mut self,
        doc: &Document,
        resources: &Dictionary,
        bytes: &[u8],
        depth: usize,
        active: &mut HashSet<ObjectId>,
        images: &mut Vec<Value>,
        notes: &mut Vec<String>,
    ) -> Result<()> {
        ensure!(depth <= 8, "PDF form recursion limit");
        let content = Content::decode(bytes)?;
        self.operations = self
            .operations
            .checked_add(content.operations.len())
            .context("PDF operator count")?;
        ensure!(self.operations <= MAX_OPS, "PDF image operator limit");
        for op in content.operations {
            if op.operator != "Do" {
                continue;
            } // original unpdf does not expose inline image operators
            let r = (|| -> Result<()> {
                let key = op
                    .operands
                    .first()
                    .context("missing PDF XObject name")?
                    .as_name()?;
                let xobjects = resolve(doc, resources.get(b"XObject")?)?.as_dict()?;
                let object = xobjects.get(key)?;
                let id = object.as_reference()?;
                let stream = resolve(doc, object)?.as_stream()?;
                match stream.dict.get(b"Subtype")?.as_name()? {
                    b"Image" => {
                        ensure!(self.images < MAX_IMAGES, "PDF image count limit");
                        self.images += 1;
                        let data = if let Some(data) = self.cache.get(&id) {
                            data.clone()
                        } else {
                            let (w, h, _) = image_geometry(doc, stream, true)?;
                            self.pixels += (w as usize) * (h as usize);
                            ensure!(
                                self.pixels <= MAX_TOTAL_PIXELS,
                                "PDF total image pixel limit"
                            );
                            let image = decode_image(doc, stream)?;
                            let data = encode_webp(image)?;
                            let data = STANDARD.encode(data);
                            ensure!(data.len() <= 400_000, "PDF image output limit");
                            self.cache.insert(id, data.clone());
                            data
                        };
                        self.output_bytes += data.len();
                        ensure!(
                            self.output_bytes <= 500_000,
                            "PDF image aggregate output limit"
                        );
                        images.push(json!({"type":"image","mimeType":"image/webp","data":data}));
                    }
                    b"Form" => {
                        ensure!(active.insert(id), "PDF form reference cycle");
                        let result = (|| {
                            let nested = match stream.dict.get(b"Resources") {
                                Ok(r) => resolve(doc, r)?.as_dict()?,
                                Err(_) => resources,
                            };
                            let raw = bounded_stream(stream, MAX_CONTENT)?;
                            self.walk(doc, nested, &raw, depth + 1, active, images, notes)
                        })();
                        active.remove(&id);
                        result?;
                    }
                    _ => {} // not a painted image
                }
                Ok(())
            })();
            if let Err(e) = r {
                // Keep text and successfully decoded images; don't invent a
                // substitute image or silently claim unsupported colors match.
                note(notes, e.to_string());
                if self.images >= MAX_IMAGES
                    || self.output_bytes > 500_000
                    || self.operations > MAX_OPS
                    || self.pixels > MAX_TOTAL_PIXELS
                {
                    break;
                }
            }
        }
        Ok(())
    }
}
fn note(notes: &mut Vec<String>, text: String) {
    if notes.len() < 8 {
        let text: String = text.chars().take(160).collect();
        if !notes.contains(&text) {
            notes.push(text);
        }
    }
}
fn resolve<'a>(doc: &'a Document, object: &'a Object) -> Result<&'a Object> {
    Ok(doc.dereference(object)?.1)
}
fn get<'a>(doc: &'a Document, stream: &'a Stream, key: &[u8]) -> Result<&'a Object> {
    resolve(doc, stream.dict.get(key)?)
}
fn bounded_flate(bytes: &[u8], cap: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    ZlibDecoder::new(bytes)
        .take((cap + 1) as u64)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= cap, "PDF image/content expansion limit");
    Ok(data)
}
// Strict local blank proof only. In the locked flate2 1.1.11 Read API,
// EOF without StreamEnd is UnexpectedEof (zio::read); the cap+1 Take
// ensures a successful <=cap read reached that verified end, not its
// own byte limit. Require exact compressed input consumption as well.
pub(crate) fn bounded_blank_flate(bytes: &[u8], cap: usize) -> Result<Vec<u8>> {
    let read_limit = cap.checked_add(1).context("PDF blank content limit")?;
    let mut data = Vec::new();
    let mut decoder = ZlibDecoder::new(bytes);
    (&mut decoder)
        .take(read_limit as u64)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= cap, "PDF image/content expansion limit");
    ensure!(
        decoder.total_in() == bytes.len() as u64 && decoder.total_out() == data.len() as u64,
        "invalid PDF blank content stream"
    );
    Ok(data)
}

fn bounded_stream(stream: &Stream, cap: usize) -> Result<Vec<u8>> {
    if stream.dict.get(b"Filter").is_err() {
        ensure!(stream.content.len() <= cap, "PDF content expansion limit");
        return Ok(stream.content.clone());
    }
    match stream.filters()?.as_slice() {
        [b"FlateDecode"] | [b"Fl"] => bounded_flate(&stream.content, cap),
        _ => bail!("unsupported PDF image/content filter"),
    }
}

fn image_geometry(
    doc: &Document,
    stream: &Stream,
    allow_explicit_mask: bool,
) -> Result<(u32, u32, usize)> {
    let w = u32::try_from(get(doc, stream, b"Width")?.as_i64()?)?;
    let h = u32::try_from(get(doc, stream, b"Height")?.as_i64()?)?;
    ensure!(
        w > 0 && h > 0 && w <= MAX_DIM && h <= MAX_DIM && (w as usize) * (h as usize) <= MAX_PIXELS,
        "PDF image dimensions/pixel limit"
    );
    let bits = get(doc, stream, b"BitsPerComponent")?.as_i64()?;
    let n = if indexed_space(doc, stream)?.is_some() {
        ensure!(
            matches!(bits, 1 | 2 | 4 | 8),
            "unsupported PDF indexed bit depth"
        );
        1 // packed palette index, not a grayscale sample
    } else {
        let color = get(doc, stream, b"ColorSpace")?.as_name()?;
        ensure!(
            bits == 8 || (matches!(bits, 2 | 4) && matches!(color, b"DeviceGray" | b"G")),
            "unsupported PDF image bit depth"
        );
        match color {
            b"DeviceGray" | b"G" => 1,
            b"DeviceRGB" | b"RGB" => 3,
            _ => bail!("unsupported PDF image color space"),
        }
    };
    ensure!(
        !matches!(stream.dict.get(b"ImageMask"), Ok(Object::Boolean(true))),
        "unsupported PDF image stencil mask"
    );
    if stream.dict.get(b"Mask").is_ok() {
        // Only masks associated with an ordinary direct 8-bit image are
        // eligible. In particular a soft mask may never gain a nested mask
        // through this geometry check.
        ensure!(
            allow_explicit_mask
                && bits == 8
                && indexed_space(doc, stream)?.is_none()
                && stream.dict.get(b"SMask").is_err()
                && stream.dict.get(b"SMaskInData").is_err()
                && stream.dict.get(b"Matte").is_err(),
            "unsupported PDF image color-key/explicit mask"
        );
        if let Ok(flag) = stream.dict.get(b"ImageMask") {
            ensure!(
                matches!(resolve(doc, flag)?, Object::Boolean(false)),
                "unsupported PDF image color-key/explicit mask"
            );
        }
        explicit_mask_filter(stream)?;
    }
    Ok((w, h, n))
}

// Both ordinary mask paths deliberately exclude predictor parameters and
// all filters except raw and single Flate; also used for the stencil stream.
fn explicit_mask_filter(stream: &Stream) -> Result<()> {
    for key in [
        b"DecodeParms".as_slice(),
        b"DP",
        b"F",
        b"D",
        b"CS",
        b"IM",
        b"BPC",
        b"W",
        b"H",
    ] {
        ensure!(
            stream.dict.get(key).is_err(),
            "unsupported PDF explicit mask parameters"
        );
    }
    if stream.dict.get(b"Filter").is_ok() {
        ensure!(
            matches!(stream.filters()?.as_slice(), [b"FlateDecode"] | [b"Fl"]),
            "unsupported PDF explicit mask filter"
        );
    }
    Ok(())
}

// Only same-sized 1-bit ImageMask XObjects with no nested masks, color
// space or matte. Color-key arrays are handled separately.
fn explicit_mask<'a>(
    doc: &'a Document,
    stream: &'a Stream,
    w: u32,
    h: u32,
) -> Result<(&'a Stream, bool)> {
    let Object::Stream(mask) = get(doc, stream, b"Mask")? else {
        bail!("unsupported PDF image color-key/explicit mask");
    };
    ensure!(
        get(doc, mask, b"Subtype")?.as_name()? == b"Image"
            && matches!(get(doc, mask, b"ImageMask")?, Object::Boolean(true)),
        "unsupported PDF explicit mask subtype or flag"
    );
    ensure!(
        get(doc, mask, b"Width")?.as_i64()? == i64::from(w)
            && get(doc, mask, b"Height")?.as_i64()? == i64::from(h),
        "unsupported PDF explicit mask geometry"
    );
    if let Ok(bits) = mask.dict.get(b"BitsPerComponent") {
        ensure!(
            resolve(doc, bits)?.as_i64()? == 1,
            "unsupported PDF explicit mask bit depth"
        );
    }
    for key in [
        b"ColorSpace".as_slice(),
        b"CS",
        b"Mask",
        b"SMask",
        b"SMaskInData",
        b"Matte",
    ] {
        ensure!(
            mask.dict.get(key).is_err(),
            "unsupported PDF explicit mask nesting or color space"
        );
    }
    explicit_mask_filter(mask)?;
    let reverse = if let Ok(decode) = mask.dict.get(b"Decode") {
        let pairs = resolve(doc, decode)?.as_array()?;
        let number = |o: &Object| match o {
            Object::Integer(x) => Some(*x as f64),
            Object::Real(x) => Some(*x as f64),
            _ => None,
        };
        ensure!(
            pairs.len() == 2,
            "unsupported PDF explicit mask decode array"
        );
        match (
            number(resolve(doc, &pairs[0])?),
            number(resolve(doc, &pairs[1])?),
        ) {
            (Some(0.0), Some(1.0)) => false,
            (Some(1.0), Some(0.0)) => true,
            _ => bail!("unsupported PDF explicit mask decode array"),
        }
    } else {
        false
    };
    Ok((mask, reverse))
}

fn apply_explicit_mask(
    stream: &Stream,
    reverse: bool,
    w: u32,
    h: u32,
    n: usize,
    data: &[u8],
) -> Result<DynamicImage> {
    // No separate per-pixel alpha buffer: packed rows have exactly
    // ceil(width/8) bytes, and the same existing output geometry/resource caps
    // as the 8-bit soft-mask path. Ignore only padding bits at each row end.
    let row = (w as usize).div_ceil(8);
    let expected = row * h as usize;
    let packed = bounded_stream(stream, expected)?;
    ensure!(
        packed.len() == expected,
        "PDF explicit mask sample length mismatch"
    );
    let mut rgba = Vec::with_capacity(w as usize * h as usize * 4);
    let pixel_rows = data.chunks_exact(w as usize * n);
    for (line, pixels) in packed.chunks_exact(row).zip(pixel_rows) {
        for (x, pixel) in pixels.chunks_exact(n).enumerate() {
            if n == 1 {
                rgba.extend_from_slice(&[pixel[0]; 3]);
            } else {
                rgba.extend_from_slice(pixel);
            }
            let bit = line[x / 8] & (0x80 >> (x % 8)) != 0;
            rgba.push(if bit ^ reverse { 0 } else { 255 });
        }
    }
    Ok(DynamicImage::ImageRgba8(
        ImageBuffer::from_raw(w, h, rgba).context("invalid PDF RGBA samples")?,
    ))
}

// Direct Indexed color space, not an arbitrary resource-name lookup. Keep
// unsupported ICC/CMYK bases, nondefault maps and masks on the explicit
// omission path rather than guessing their colors.
fn indexed_space<'a>(doc: &'a Document, stream: &'a Stream) -> Result<Option<&'a Vec<Object>>> {
    let color = get(doc, stream, b"ColorSpace")?;
    if let Object::Array(items) = color {
        if items
            .first()
            .and_then(|v| resolve(doc, v).ok())
            .and_then(|v| v.as_name().ok())
            .is_some_and(|n| matches!(n, b"Indexed" | b"I"))
        {
            ensure!(items.len() == 4, "invalid PDF indexed color space");
            return Ok(Some(items));
        }
    }
    Ok(None)
}

fn decode_indexed(
    doc: &Document,
    stream: &Stream,
    w: u32,
    h: u32,
    space: &[Object],
) -> Result<(Vec<u8>, usize)> {
    let n = match resolve(doc, &space[1])?.as_name()? {
        b"DeviceGray" | b"G" => 1,
        b"DeviceRGB" | b"RGB" => 3,
        _ => bail!("unsupported PDF indexed base color space"),
    };
    let hi = usize::try_from(resolve(doc, &space[2])?.as_i64()?)?;
    ensure!(hi <= 255, "PDF indexed palette limit");
    let palette_len = (hi + 1) * n;
    let lookup = resolve(doc, &space[3])?;
    let palette = match lookup {
        Object::String(s, _) => {
            ensure!(
                s.len() == palette_len,
                "PDF indexed palette length mismatch"
            );
            s.clone()
        }
        Object::Stream(s) => {
            ensure!(
                s.dict.get(b"DecodeParms").is_err(),
                "unsupported PDF indexed palette parameters"
            );
            bounded_stream(s, palette_len)?
        }
        _ => bail!("unsupported PDF indexed palette lookup"),
    };
    ensure!(
        palette.len() == palette_len,
        "PDF indexed palette length mismatch"
    );

    let bits = usize::try_from(get(doc, stream, b"BitsPerComponent")?.as_i64()?)?;
    ensure!(
        matches!(bits, 1 | 2 | 4 | 8),
        "unsupported PDF indexed bit depth"
    );
    let max = (1usize << bits) - 1;
    if let Ok(d) = stream.dict.get(b"Decode") {
        let d = resolve(doc, d)?.as_array()?;
        let numeric = |o: &Object| match o {
            Object::Integer(x) => Some(*x as f64),
            Object::Real(x) => Some(*x as f64),
            _ => None,
        };
        ensure!(
            d.len() == 2
                && numeric(resolve(doc, &d[0])?) == Some(0.0)
                && numeric(resolve(doc, &d[1])?) == Some(max as f64),
            "unsupported PDF indexed decode array"
        );
    }
    let data = decode_packed_samples(doc, stream, w, h, bits, "indexed")?;
    let row = (w as usize * bits).div_ceil(8);
    let mut out = Vec::with_capacity(w as usize * h as usize * n);
    for line in data.chunks_exact(row) {
        for x in 0..w as usize {
            let bit = x * bits;
            let index = ((line[bit / 8] as usize) >> (8 - bits - bit % 8)) & max;
            ensure!(index <= hi, "PDF indexed sample outside palette");
            out.extend_from_slice(&palette[index * n..(index + 1) * n]);
        }
    }
    Ok((out, n))
}

// Common byte-aligned packed samples for indexed images and the original's
// ordinary 2/4-bit grayscale images. Keep all old pixel/expansion bounds.
fn decode_packed_samples(
    doc: &Document,
    stream: &Stream,
    w: u32,
    h: u32,
    bits: usize,
    kind: &str,
) -> Result<Vec<u8>> {
    let filters = if stream.dict.get(b"Filter").is_ok() {
        stream.filters()?
    } else {
        vec![]
    };
    ensure!(
        matches!(filters.as_slice(), [] | [b"FlateDecode"] | [b"Fl"]),
        "unsupported PDF {kind} image filter"
    );
    let params = match stream.dict.get(b"DecodeParms") {
        Ok(v) => match resolve(doc, v)? {
            Object::Null => None,
            Object::Array(a) if a.len() == 1 => match resolve(doc, &a[0])? {
                Object::Null => None,
                x => Some(x.as_dict()?),
            },
            x => Some(x.as_dict()?),
        },
        Err(_) => None,
    };
    let param = |k: &[u8], default: i64| -> Result<i64> {
        if let Some(v) = params.and_then(|p| p.get(k).ok()) {
            Ok(resolve(doc, v)?.as_i64()?)
        } else {
            Ok(default)
        }
    };
    let pred = param(b"Predictor", 1)?;
    if pred != 1 {
        ensure!(
            !filters.is_empty()
                && param(b"Colors", 1)? == 1
                && param(b"Columns", 1)? == w as i64
                && param(b"BitsPerComponent", 8)? == bits as i64,
            "PDF {kind} predictor geometry mismatch"
        );
    }
    // Each packed row is byte aligned. Ignore trailing padding bits, not
    // bytes belonging to the next row. Geometry has already passed MAX_PIXELS.
    let row = (w as usize * bits).div_ceil(8);
    let expected = row * h as usize;
    let cap = match pred {
        1 => expected,
        2 if bits == 8 => expected,
        10..=15 => expected + h as usize,
        _ => bail!("unsupported PDF {kind} predictor"),
    };
    let raw = bounded_stream(stream, cap)?;
    ensure!(raw.len() == cap, "PDF {kind} image sample length mismatch");
    let data = match pred {
        1 => raw,
        2 => {
            let mut data = raw;
            for line in data.chunks_exact_mut(row) {
                for i in 1..row {
                    line[i] = line[i].wrapping_add(line[i - 1]);
                }
            }
            data
        }
        10..=15 => png_predictor(&raw, row, h as usize, 1, pred)?,
        _ => unreachable!(),
    };
    Ok(data)
}

fn decode_packed_gray(
    doc: &Document,
    stream: &Stream,
    w: u32,
    h: u32,
    bits: usize,
) -> Result<Vec<u8>> {
    ensure!(
        matches!(bits, 2 | 4),
        "unsupported PDF packed grayscale bit depth"
    );
    // No new mask behavior: the existing 8-bit alpha path remains unchanged.
    if let Ok(mask) = stream.dict.get(b"SMask") {
        ensure!(
            matches!(resolve(doc, mask)?, Object::Name(name) if name == b"None"),
            "unsupported PDF packed grayscale soft mask"
        );
    }
    let mut reverse = false;
    if let Ok(decode) = stream.dict.get(b"Decode") {
        let d = resolve(doc, decode)?.as_array()?;
        let number = |o: &Object| match o {
            Object::Integer(x) => Some(*x as f64),
            Object::Real(x) => Some(*x as f64),
            _ => None,
        };
        ensure!(d.len() == 2, "invalid PDF packed grayscale decode array");
        match (number(resolve(doc, &d[0])?), number(resolve(doc, &d[1])?)) {
            (Some(0.0), Some(1.0)) => {}
            (Some(1.0), Some(0.0)) => reverse = true,
            _ => bail!("unsupported PDF packed grayscale decode array"),
        }
    }
    let data = decode_packed_samples(doc, stream, w, h, bits, "packed grayscale")?;
    let row = (w as usize * bits).div_ceil(8);
    let max = (1usize << bits) - 1;
    let mut out = Vec::with_capacity(w as usize * h as usize);
    for line in data.chunks_exact(row) {
        for x in 0..w as usize {
            let bit = x * bits;
            let value = ((line[bit / 8] as usize) >> (8 - bits - bit % 8)) & max;
            let value = if reverse { max - value } else { value };
            out.push((value * 255 / max) as u8);
        }
    }
    Ok(out)
}

fn decode_samples(doc: &Document, stream: &Stream, w: u32, h: u32, n: usize) -> Result<Vec<u8>> {
    let row = w as usize * n;
    let expected = row * h as usize;
    let filters = if stream.dict.get(b"Filter").is_ok() {
        stream.filters()?
    } else {
        vec![]
    };
    let mut data = match filters.as_slice() {
        [b"DCTDecode"] | [b"DCT"] => {
            ensure!(
                stream.dict.get(b"DecodeParms").is_err(),
                "unsupported PDF JPEG decode parameters"
            );
            let mut reader =
                ImageReader::with_format(Cursor::new(&stream.content), ImageFormat::Jpeg);
            let mut limits = Limits::default();
            limits.max_image_width = Some(MAX_DIM);
            limits.max_image_height = Some(MAX_DIM);
            limits.max_alloc = Some(32 * 1024 * 1024);
            reader.limits(limits);
            let img = reader.decode()?;
            ensure!(
                img.width() == w && img.height() == h,
                "PDF JPEG size mismatch"
            );
            if n == 1 {
                ensure!(img.color().channel_count() == 1, "PDF JPEG color mismatch");
                img.into_luma8().into_raw()
            } else {
                ensure!(img.color().channel_count() == 3, "PDF JPEG color mismatch");
                img.into_rgb8().into_raw()
            }
        }
        [] | [b"FlateDecode"] | [b"Fl"] => {
            let params = match stream.dict.get(b"DecodeParms") {
                Ok(v) => {
                    let val = resolve(doc, v)?;
                    match val {
                        Object::Null => None,
                        Object::Array(a) if a.len() == 1 => match resolve(doc, &a[0])? {
                            Object::Null => None,
                            x => Some(x.as_dict()?),
                        },
                        _ => Some(val.as_dict()?),
                    }
                }
                Err(_) => None,
            };
            let param = |k: &[u8], default: i64| -> Result<i64> {
                if let Some(v) = params.and_then(|p| p.get(k).ok()) {
                    Ok(resolve(doc, v)?.as_i64()?)
                } else {
                    Ok(default)
                }
            };
            let pred = param(b"Predictor", 1)?;
            if pred != 1 {
                ensure!(
                    param(b"Colors", 1)? == n as i64
                        && param(b"Columns", 1)? == w as i64
                        && param(b"BitsPerComponent", 8)? == 8,
                    "PDF image predictor geometry mismatch"
                );
            }
            let cap = if (10..=15).contains(&pred) {
                expected + h as usize
            } else {
                expected
            };
            let raw = if filters.is_empty() {
                ensure!(
                    pred == 1 && stream.content.len() == expected,
                    "invalid uncompressed image samples"
                );
                stream.content.clone()
            } else {
                bounded_flate(&stream.content, cap)?
            };
            ensure!(raw.len() == cap, "PDF image sample length mismatch");
            match pred {
                1 => raw,
                2 => {
                    let mut data = raw;
                    for line in data.chunks_exact_mut(row) {
                        for i in n..row {
                            line[i] = line[i].wrapping_add(line[i - n]);
                        }
                    }
                    data
                }
                10..=15 => png_predictor(&raw, row, h as usize, n, pred)?,
                _ => bail!("unsupported PDF image predictor"),
            }
        }
        _ => bail!("unsupported PDF image filter"),
    };
    ensure!(data.len() == expected, "PDF image sample length mismatch");
    // Standard linear default or inverse sample mapping. Other Decode mappings
    // and ICC/indexed/CMYK color conversions are not claimed by this preview.
    if let Ok(decode) = stream.dict.get(b"Decode") {
        let pairs = resolve(doc, decode)?.as_array()?;
        ensure!(pairs.len() == n * 2, "invalid PDF image decode array");
        let num = |o: &Object| match o {
            Object::Integer(x) => Some(*x as f64),
            Object::Real(x) => Some(*x as f64),
            _ => None,
        };
        let mut reverse = vec![false; n];
        for (i, pair) in pairs.chunks_exact(2).enumerate() {
            match (num(resolve(doc, &pair[0])?), num(resolve(doc, &pair[1])?)) {
                (Some(0.0), Some(1.0)) => {}
                (Some(1.0), Some(0.0)) => reverse[i] = true,
                _ => bail!("unsupported PDF image decode array"),
            }
        }
        for pixel in data.chunks_exact_mut(n) {
            for (v, rev) in pixel.iter_mut().zip(&reverse) {
                if *rev {
                    *v = 255 - *v;
                }
            }
        }
    }
    Ok(data)
}

fn png_predictor(raw: &[u8], row: usize, h: usize, bpp: usize, pred: i64) -> Result<Vec<u8>> {
    let mut out = vec![0u8; row * h];
    for (y, line) in raw.chunks_exact(row + 1).enumerate() {
        let filter = line[0];
        ensure!(
            filter <= 4 && (pred == 15 || filter == (pred - 10) as u8),
            "invalid PDF PNG predictor row"
        );
        for x in 0..row {
            let left = if x >= bpp { out[y * row + x - bpp] } else { 0 };
            let up = if y > 0 { out[(y - 1) * row + x] } else { 0 };
            let ul = if y > 0 && x >= bpp {
                out[(y - 1) * row + x - bpp]
            } else {
                0
            };
            let predictor = match filter {
                0 => 0,
                1 => left,
                2 => up,
                3 => ((left as u16 + up as u16) / 2) as u8,
                4 => {
                    let p = left as i32 + up as i32 - ul as i32;
                    let (a, b, c) = (
                        (p - left as i32).abs(),
                        (p - up as i32).abs(),
                        (p - ul as i32).abs(),
                    );
                    if a <= b && a <= c {
                        left
                    } else if b <= c {
                        up
                    } else {
                        ul
                    }
                }
                _ => unreachable!(),
            };
            out[y * row + x] = line[x + 1].wrapping_add(predictor);
        }
    }
    Ok(out)
}
enum ResolvedMask<'a> {
    Stencil(&'a Stream, bool),
    ColorKey([[u8; 2]; 3]),
}

// PDF.js tests inclusive color-key ranges on raw samples before Decode.
// Our bounded 8-bit decoder applies only identity/reverse mapping in-place.
// Translate each reversed closed range to the decoded sample domain, so
// alpha can be evaluated without a second full sample buffer or decoding.
fn color_key_ranges(
    doc: &Document,
    stream: &Stream,
    n: usize,
    bounds: &[Object],
) -> Result<[[u8; 2]; 3]> {
    ensure!(
        bounds.len() == n * 2,
        "invalid PDF color-key mask range count"
    );
    let mut ranges = [[0u8; 2]; 3];
    for (range, pair) in ranges.iter_mut().zip(bounds.chunks_exact(2)) {
        let (Object::Integer(lo), Object::Integer(hi)) = (&pair[0], &pair[1]) else {
            bail!("invalid PDF color-key mask bounds");
        };
        ensure!(
            0 <= *lo && *lo <= *hi && *hi <= 255,
            "invalid PDF color-key mask bounds"
        );
        *range = [*lo as u8, *hi as u8];
    }
    if let Ok(decode) = stream.dict.get(b"Decode") {
        let pairs = resolve(doc, decode)?.as_array()?;
        ensure!(pairs.len() == n * 2, "invalid PDF image decode array");
        let number = |o: &Object| match o {
            Object::Integer(x) => Some(*x as f64),
            Object::Real(x) => Some(*x as f64),
            _ => None,
        };
        for (range, pair) in ranges.iter_mut().zip(pairs.chunks_exact(2)) {
            match (
                number(resolve(doc, &pair[0])?),
                number(resolve(doc, &pair[1])?),
            ) {
                (Some(0.0), Some(1.0)) => {}
                (Some(1.0), Some(0.0)) => *range = [255 - range[1], 255 - range[0]],
                _ => bail!("unsupported PDF image decode array"),
            }
        }
    }
    Ok(ranges)
}

fn apply_color_key(
    ranges: &[[u8; 2]; 3],
    w: u32,
    h: u32,
    n: usize,
    data: &[u8],
) -> Result<DynamicImage> {
    let mut rgba = Vec::with_capacity(w as usize * h as usize * 4);
    for pixel in data.chunks_exact(n) {
        if n == 1 {
            rgba.extend_from_slice(&[pixel[0]; 3]);
        } else {
            rgba.extend_from_slice(pixel);
        }
        let inside = pixel
            .iter()
            .zip(ranges)
            .all(|(v, range)| range[0] <= *v && *v <= range[1]);
        rgba.push(if inside { 0 } else { 255 });
    }
    Ok(DynamicImage::ImageRgba8(
        ImageBuffer::from_raw(w, h, rgba).context("invalid PDF RGBA samples")?,
    ))
}

fn decode_image(doc: &Document, stream: &Stream) -> Result<DynamicImage> {
    let (w, h, n) = image_geometry(doc, stream, true)?;
    let resolved_mask = if stream.dict.get(b"Mask").is_ok() {
        Some(match get(doc, stream, b"Mask")? {
            Object::Array(bounds) => {
                let ranges = color_key_ranges(doc, stream, n, bounds)?;
                ResolvedMask::ColorKey(ranges)
            }
            Object::Stream(_) => {
                let (mask, reverse) = explicit_mask(doc, stream, w, h)?;
                ResolvedMask::Stencil(mask, reverse)
            }
            _ => bail!("unsupported PDF image color-key/explicit mask"),
        })
    } else {
        None
    };
    let (data, n) = if let Some(space) = indexed_space(doc, stream)? {
        decode_indexed(doc, stream, w, h, space)?
    } else {
        let bits = get(doc, stream, b"BitsPerComponent")?.as_i64()?;
        if matches!(bits, 2 | 4) {
            (decode_packed_gray(doc, stream, w, h, bits as usize)?, n)
        } else {
            (decode_samples(doc, stream, w, h, n)?, n)
        }
    };
    if let Some(mask) = resolved_mask {
        return match mask {
            ResolvedMask::Stencil(mask, reverse) => {
                apply_explicit_mask(mask, reverse, w, h, n, &data)
            }
            ResolvedMask::ColorKey(ranges) => apply_color_key(&ranges, w, h, n, &data),
        };
    }
    if let Ok(mask) = stream.dict.get(b"SMask") {
        // /None explicitly means no soft mask.
        let mask = resolve(doc, mask)?;
        if !matches!(mask,Object::Name(name) if name==b"None") {
            let mask = mask.as_stream()?;
            let (mw, mh, mn) = image_geometry(doc, mask, false)?;
            ensure!(
                mw == w
                    && mh == h
                    && mn == 1
                    && get(doc, mask, b"BitsPerComponent")?.as_i64()? == 8
                    && indexed_space(doc, mask)?.is_none()
                    && mask.dict.get(b"SMask").is_err()
                    && mask.dict.get(b"Matte").is_err(),
                "unsupported PDF soft mask geometry or matte"
            );
            let alpha = decode_samples(doc, mask, w, h, 1)?;
            let mut rgba = Vec::with_capacity((w as usize) * (h as usize) * 4);
            for (pixel, a) in data.chunks_exact(n).zip(alpha) {
                if n == 1 {
                    rgba.extend_from_slice(&[pixel[0]; 3]);
                } else {
                    rgba.extend_from_slice(pixel);
                }
                rgba.push(a);
            }
            return Ok(DynamicImage::ImageRgba8(
                ImageBuffer::from_raw(w, h, rgba).context("invalid PDF RGBA samples")?,
            ));
        }
    }
    if n == 1 {
        Ok(DynamicImage::ImageLuma8(
            ImageBuffer::from_raw(w, h, data).context("invalid PDF grayscale samples")?,
        ))
    } else {
        Ok(DynamicImage::ImageRgb8(
            ImageBuffer::from_raw(w, h, data).context("invalid PDF RGB samples")?,
        ))
    }
}
fn encode_webp(mut img: DynamicImage) -> Result<Vec<u8>> {
    let (w, h) = (img.width(), img.height());
    if w > WEBP_DIM || h > WEBP_DIM {
        let scale = f64::from(WEBP_DIM) / f64::from(w.max(h));
        let tw = (f64::from(w) * scale).round().max(1.0) as u32;
        let th = (f64::from(h) * scale).round().max(1.0) as u32;
        img = img.resize_exact(tw, th, FilterType::Lanczos3);
    }
    let mut bytes = Vec::new();
    let mut enc = WebPEncoder::new(&mut bytes);
    let mut params = EncoderParams::default();
    params.use_lossy = true;
    params.lossy_quality = 85;
    enc.set_params(params);
    let (w, h) = (img.width(), img.height());
    match img {
        DynamicImage::ImageLuma8(data) => enc.encode(&data, w, h, ColorType::L8)?,
        DynamicImage::ImageRgb8(data) => enc.encode(&data, w, h, ColorType::Rgb8)?,
        DynamicImage::ImageRgba8(data) => enc.encode(&data, w, h, ColorType::Rgba8)?,
        _ => bail!("unsupported PDF image output type"),
    }
    ensure!(bytes.len() <= 300_000, "PDF encoded WebP limit");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn color_key_raw_pixels_match_independent_fixtures() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/pdf_color_key_fixture.json")).unwrap();
        for record in fixture.as_array().unwrap() {
            let bytes = STANDARD
                .decode(record["initial"].as_str().unwrap())
                .unwrap();
            let doc = Document::load_mem(&bytes).unwrap();
            for page in record["pages"].as_array().unwrap() {
                for image in page["images"].as_array().unwrap() {
                    let id = image["id"].as_u64().unwrap() as u32;
                    let stream = doc.get_object((id, 0)).unwrap().as_stream().unwrap();
                    let raw = decode_image(&doc, stream).unwrap().to_rgba8();
                    assert_eq!(
                        raw.dimensions(),
                        (
                            image["width"].as_u64().unwrap() as u32,
                            image["height"].as_u64().unwrap() as u32,
                        )
                    );
                    assert_eq!(
                        raw.into_raw(),
                        STANDARD.decode(image["raw"].as_str().unwrap()).unwrap()
                    );
                    if image["color_key"].as_bool().unwrap() {
                        assert!(image_geometry(&doc, stream, false).is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn explicit_mask_raw_pixels_match_independent_fixture() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/pdf_mask_fixture.json")).unwrap();
        let bytes = STANDARD
            .decode(fixture["initial"].as_str().unwrap())
            .unwrap();
        let doc = Document::load_mem(&bytes).unwrap();
        for page in fixture["pages"].as_array().unwrap() {
            for image in page["images"].as_array().unwrap() {
                let id = match image["name"].as_str().unwrap() {
                    "A" => 8,
                    "B" => 10,
                    "C" => 12,
                    "D" => 14,
                    _ => panic!("unknown synthetic image"),
                };
                let stream = doc.get_object((id, 0)).unwrap().as_stream().unwrap();
                let raw = decode_image(&doc, stream).unwrap().to_rgba8();
                assert_eq!(
                    raw.dimensions(),
                    (
                        image["width"].as_u64().unwrap() as u32,
                        image["height"].as_u64().unwrap() as u32,
                    )
                );
                assert_eq!(
                    raw.into_raw(),
                    STANDARD.decode(image["raw"].as_str().unwrap()).unwrap()
                );
                // Explicit masks are still forbidden when validating a soft
                // mask's own image geometry.
                if image["masked"].as_bool().unwrap() {
                    assert!(image_geometry(&doc, stream, false).is_err());
                }
            }
        }
    }

    #[test]
    fn packed_gray_raw_pixels_match_original_reference() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/pdf_packed_gray_fixture.json")).unwrap();
        let bytes = STANDARD
            .decode(fixture["initial"].as_str().unwrap())
            .unwrap();
        let doc = Document::load_mem(&bytes).unwrap();
        let two = [0, 85, 170, 255];
        let four = [0, 51, 102, 153, 204, 255];
        let two_inv = [255, 170, 85, 0];
        let four_inv = [255, 204, 153, 102, 51, 0];
        for (id, w, h, values) in [
            (8, 65, 21, two.as_slice()),
            (9, 67, 23, two.as_slice()),
            (10, 65, 25, four.as_slice()),
            (11, 67, 26, four_inv.as_slice()),
            (12, 65, 28, two_inv.as_slice()),
            (13, 69, 29, four_inv.as_slice()),
        ] {
            let stream = doc.get_object((id, 0)).unwrap().as_stream().unwrap();
            let raw = decode_image(&doc, stream).unwrap().to_luma8();
            assert_eq!(raw.dimensions(), (w, h));
            for (x, _, pixel) in raw.enumerate_pixels() {
                assert_eq!(pixel.0[0], values[x as usize * values.len() / w as usize]);
            }
        }
    }

    #[test]
    fn indexed_palette_raw_pixels_match_synthetic_reference() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/pdf_palette_fixture.json")).unwrap();
        let bytes = STANDARD
            .decode(fixture["initial"].as_str().unwrap())
            .unwrap();
        let doc = Document::load_mem(&bytes).unwrap();
        let rgb = [[230, 30, 45], [30, 215, 80], [35, 75, 210], [240, 200, 30]];
        let gray = [[32; 3], [64; 3], [128; 3], [192; 3]];
        let two = [[35, 80, 200], [230, 30, 45]];
        let reverse = [rgb[3], rgb[2], rgb[1], rgb[0]];
        for (id, w, h, colors) in [
            (8, 65, 24, rgb.as_slice()),
            (9, 67, 23, rgb.as_slice()),
            (10, 67, 25, gray.as_slice()),
            (11, 65, 26, two.as_slice()),
            (12, 64, 28, reverse.as_slice()),
            (13, 65, 29, gray.as_slice()),
            (15, 67, 31, rgb.as_slice()),
        ] {
            let stream = doc.get_object((id, 0)).unwrap().as_stream().unwrap();
            let raw = decode_image(&doc, stream).unwrap().to_rgb8();
            assert_eq!(raw.dimensions(), (w, h));
            for (x, _, pixel) in raw.enumerate_pixels() {
                assert_eq!(pixel.0, colors[x as usize * colors.len() / w as usize]);
            }
        }
    }

    #[test]
    fn pdf_png_predictors_and_invalid_filter_are_checked() {
        // Each row encodes [10,20,30], [15,25,35], [20,30,40],
        // [25,35,45], [30,40,50], using filter 0/1/2/3/4.
        let raw = [
            0, 10, 20, 30, 1, 15, 10, 10, 2, 5, 5, 5, 3, 15, 8, 8, 4, 5, 5, 5,
        ];
        let expected = [10, 20, 30, 15, 25, 35, 20, 30, 40, 25, 35, 45, 30, 40, 50];
        assert_eq!(png_predictor(&raw, 3, 5, 1, 15).unwrap(), expected);
        assert!(png_predictor(&raw, 3, 5, 1, 10).is_err());
        assert!(png_predictor(&[5, 1, 2, 3], 3, 1, 1, 15).is_err());
    }
}
