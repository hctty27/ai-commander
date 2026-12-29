// Native renderer for explicitly authorized PNG/JPEG bytes. No local file
// access, network, active documents or external resource loaders.
use anyhow::{Context, Result, bail, ensure};
use image::{ImageFormat, ImageReader, Limits};
use lopdf::{Dictionary, Document, Stream, content::Operation, dictionary};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Cursor,
};

pub(crate) const MAX_IMAGES: usize = 16;
pub(crate) const MAX_IMAGE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_ASSET_BYTES: usize = 3 * 1024 * 1024;
const MAX_PIXELS: u64 = 2_000_000;
const MAX_TOTAL_PIXELS: u64 = 8_000_000;
const MAX_DIM: u32 = 4096;
const MAX_OCCURRENCES: usize = 64;

pub(crate) fn parser_options() -> Options {
    Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS
}
fn collect(body: &str) -> Result<Vec<String>> {
    let mut paths = Vec::<String>::new();
    let mut count = 0;
    let mut nesting = 0;
    for e in Parser::new_ext(body, parser_options()) {
        match e {
            Event::Start(Tag::Image { dest_url, .. }) => {
                ensure!(nesting == 0, "nested Markdown image not supported");
                nesting += 1;
                count += 1;
                ensure!(count <= MAX_OCCURRENCES, "PDF image occurrence limit");
                ensure!(
                    !dest_url.is_empty() && dest_url.len() <= 2048,
                    "invalid PDF image reference"
                );
                if !paths.iter().any(|p| p == dest_url.as_ref()) {
                    ensure!(paths.len() < MAX_IMAGES, "PDF image asset limit");
                    paths.push(dest_url.into_string());
                }
            }
            Event::End(TagEnd::Image) => {
                ensure!(nesting == 1, "invalid image nesting");
                nesting -= 1;
            }
            _ => {}
        }
    }
    ensure!(nesting == 0, "unterminated Markdown image");
    Ok(paths)
}
pub(crate) fn references(markdown: &str, options: &Value, insert: &Value) -> Result<Vec<String>> {
    ensure!(markdown.len() <= 100_000, "PDF markdown input limit");
    let (body, _) = crate::pdf_render_options::resolve(markdown, options, insert)?;
    collect(body)
}

struct Raster {
    w: u32,
    h: u32,
    rgb: Vec<u8>,
    alpha: Option<Vec<u8>>,
    jpeg: bool,
}
impl Raster {
    fn decode(bytes: &[u8], total: &mut u64) -> Result<Self> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_IMAGE_BYTES,
            "PDF image input size limit"
        );
        let format = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            ImageFormat::Png
        } else if bytes.starts_with(b"\xff\xd8\xff") {
            ImageFormat::Jpeg
        } else {
            bail!("PDF Markdown images support only PNG or JPEG bytes");
        };
        let reader = ImageReader::with_format(Cursor::new(bytes), format);
        let (w, h) = reader
            .into_dimensions()
            .context("invalid PDF image header")?;
        let pixels = w as u64 * h as u64;
        ensure!(
            w > 0 && h > 0 && w <= MAX_DIM && h <= MAX_DIM && pixels <= MAX_PIXELS,
            "PDF image dimension or pixel limit"
        );
        *total = total
            .checked_add(pixels)
            .context("PDF image pixel overflow")?;
        ensure!(
            *total <= MAX_TOTAL_PIXELS,
            "PDF aggregate image pixel limit"
        );
        let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
        let mut limits = Limits::default();
        limits.max_image_width = Some(MAX_DIM);
        limits.max_image_height = Some(MAX_DIM);
        limits.max_alloc = Some(32 * 1024 * 1024);
        reader.limits(limits);
        let decoded = reader.decode().context("invalid or oversized PDF image")?;
        ensure!(
            decoded.width() == w && decoded.height() == h,
            "PDF image dimensions changed during decode"
        );
        if format == ImageFormat::Jpeg {
            // Re-encode decoded RGB, so a CMYK/rotated/malformed source cannot
            // be labeled RGB without decoding. The PDF holds a real image.
            let rgb = decoded.to_rgb8();
            let mut encoded = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut encoded, 90)
                .encode_image(&rgb)?;
            ensure!(
                encoded.len() <= MAX_IMAGE_BYTES,
                "encoded PDF JPEG size limit"
            );
            return Ok(Self {
                w,
                h,
                rgb: encoded,
                alpha: None,
                jpeg: true,
            });
        }
        let rgba = decoded.to_rgba8();
        let has_alpha = rgba.pixels().any(|p| p[3] != 255);
        let mut rgb = Vec::with_capacity(pixels as usize * 3);
        let mut alpha = has_alpha.then(|| Vec::with_capacity(pixels as usize));
        for p in rgba.pixels() {
            rgb.extend_from_slice(&p.0[..3]);
            if let Some(a) = &mut alpha {
                a.push(p[3]);
            }
        }
        Ok(Self {
            w,
            h,
            rgb,
            alpha,
            jpeg: false,
        })
    }
    fn embed(&self, doc: &mut Document) -> Result<lopdf::ObjectId> {
        let dict = |space: &str| dictionary! {"Type"=>"XObject","Subtype"=>"Image","Width"=>self.w as i64,"Height"=>self.h as i64,"ColorSpace"=>space,"BitsPerComponent"=>8};
        let mut d = dict("DeviceRGB");
        if let Some(a) = &self.alpha {
            let mut mask = Stream::new(dict("DeviceGray"), a.clone());
            mask.compress()?;
            d.set("SMask", doc.add_object(mask));
        }
        if self.jpeg {
            d.set("Filter", "DCTDecode");
        }
        let mut stream = Stream::new(d, self.rgb.clone());
        if !self.jpeg {
            stream.compress()?;
        }
        Ok(doc.add_object(stream))
    }
}
#[derive(Default)]
pub(crate) struct Images {
    by_reference: BTreeMap<String, usize>,
    rasters: Vec<Raster>,
}
impl Images {
    pub fn prepare(body: &str, assets: &[Vec<u8>]) -> Result<Self> {
        let paths = collect(body)?;
        ensure!(
            paths.len() == assets.len(),
            "PDF image references and authorized bytes differ"
        );
        let total_bytes = assets.iter().try_fold(0usize, |n, v| {
            n.checked_add(v.len()).context("PDF image byte overflow")
        })?;
        ensure!(total_bytes <= MAX_ASSET_BYTES, "PDF image asset byte limit");
        let mut out = Self::default();
        let mut total = 0;
        for (i, (path, bytes)) in paths.into_iter().zip(assets).enumerate() {
            out.by_reference.insert(path, i);
            out.rasters.push(Raster::decode(bytes, &mut total)?);
        }
        Ok(out)
    }
    pub fn geometry(&self, reference: &str) -> Result<(String, u32, u32)> {
        let i = *self
            .by_reference
            .get(reference)
            .context("missing authorized PDF image")?;
        let r = &self.rasters[i];
        Ok((format!("Im{i}"), r.w, r.h))
    }
    pub fn install(&self, doc: &mut Document, pages: &[Vec<Operation>]) -> Result<Dictionary> {
        let mut used = BTreeSet::new();
        for page in pages {
            for op in page {
                if op.operator == "Do" {
                    let name = op
                        .operands
                        .first()
                        .context("missing PDF image name")?
                        .as_name()?;
                    used.insert(name.to_vec());
                }
            }
        }
        let mut xobjects = Dictionary::new();
        for (i, r) in self.rasters.iter().enumerate() {
            let name = format!("Im{i}");
            if used.contains(name.as_bytes()) {
                xobjects.set(name, r.embed(doc)?);
            }
        }
        ensure!(xobjects.len() == used.len(), "invalid PDF image resource");
        Ok(xobjects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    #[test]
    fn actual_raster_decode_and_reference_order() {
        let f: Value =
            serde_json::from_str(include_str!("../tests/pdf_markdown_assets.json")).unwrap();
        let png = STANDARD.decode(f["alpha_png"].as_str().unwrap()).unwrap();
        let jpeg = STANDARD.decode(f["blue_jpeg"].as_str().unwrap()).unwrap();
        let body = "![One](a.png)\n\n![Two][j]\n\n![Repeat](a.png)\n\n[j]: b.jpg";
        assert_eq!(
            references(body, &Value::Null, &Value::Null).unwrap(),
            vec!["a.png", "b.jpg"]
        );
        let images = Images::prepare(body, &[png, jpeg]).unwrap();
        assert_eq!(images.geometry("a.png").unwrap(), ("Im0".into(), 32, 24));
        assert_eq!(images.geometry("b.jpg").unwrap(), ("Im1".into(), 36, 26));
        assert!(images.rasters[0].alpha.is_some());
        assert!(images.rasters[1].jpeg);
        assert!(Images::prepare(body, &[b"bad".to_vec()]).is_err());
        let mut doc = Document::new();
        let xobjects = images
            .install(&mut doc, &[vec![Operation::new("Do", vec!["Im1".into()])]])
            .unwrap();
        assert_eq!(xobjects.len(), 1);
        assert!(xobjects.get(b"Im0").is_err());
        assert!(xobjects.get(b"Im1").is_ok());
    }
}
