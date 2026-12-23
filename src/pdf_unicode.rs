// Fixed, local OFL font paths only; no Markdown-controlled paths or downloads.
// This module is invoked within the bounded, unprivileged PDF renderer.
use anyhow::{Context, Result, bail, ensure};
use lopdf::{Dictionary, Document, Object, ObjectId, Stream, dictionary};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::Read,
    path::Path,
};
use subsetter::GlyphRemapper;
use ttf_parser::{Face, GlyphId, RawFace, Tag};

const MAX_FONT: usize = 24 * 1024 * 1024;
const MAX_CHARS: usize = 2048;
const REGULAR: &str = "NotoSansCJKsc-Regular";
const BOLD: &str = "NotoSansCJKsc-Bold";

pub(crate) fn needs_font(c: char) -> bool {
    !c.is_ascii() && c != '•'
}
// Horizontal, simple Unicode glyphs only. Scripts requiring shaping, bidi,
// combining marks, variation selectors and emoji sequences are not faked.
pub(crate) fn supported(c: char) -> bool {
    matches!(c as u32,0x20..=0x7e|0x00a0..=0x024f|0x2000..=0x200a|0x2010..=0x2027|0x2030..=0x205e|0x2070..=0x209f|0x20a0..=0x20cf|0x2100..=0x22ff|0x2500..=0x26ff|0x3000..=0x303f|0x3041..=0x3096|0x30a1..=0x30fa|0x30fb..=0x30ff|0x3105..=0x312f|0x31a0..=0x31bf|0x31f0..=0x31ff|0x3400..=0x4dbf|0x4e00..=0x9fff|0xac00..=0xd7a3|0xf900..=0xfaff|0xff01..=0xff60|0xffe0..=0xffe6|0x20000..=0x2fa1f)
}
pub(crate) fn cjk_break(c: char) -> bool {
    matches!(c as u32,0x3000..=0x30ff|0x3400..=0x9fff|0xac00..=0xd7a3|0xf900..=0xfaff|0xff01..=0xff60|0x20000..=0x2fa1f)
}

fn read_fixed(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("cannot open fixed PDF font"),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_FONT as u64,
        "invalid or oversized installed PDF font"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.mode() & 0o022 == 0 && meta.uid() != unsafe { libc::geteuid() },
            "PDF font installation must not be writable by the agent user"
        );
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    Read::by_ref(&mut file)
        .take((MAX_FONT + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_FONT, "installed PDF font exceeds limit");
    Ok(Some(bytes))
}
fn installed(bold: bool) -> Result<(Vec<u8>, u32)> {
    let (otf, ttc) = if bold {
        (
            "/usr/share/ai-commander/fonts/NotoSansCJKsc-Bold.otf",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
        )
    } else {
        (
            "/usr/share/ai-commander/fonts/NotoSansCJKsc-Regular.otf",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        )
    };
    if let Some(bytes) = read_fixed(Path::new(otf))? {
        return Ok((bytes, 0));
    }
    if let Some(bytes) = read_fixed(Path::new(ttc))? {
        return Ok((bytes, 2));
    }
    bail!(
        "Unicode PDF requires installed Noto Sans CJK SC regular and bold OFL fonts (see setup documentation)"
    )
}

#[derive(Clone, Copy)]
struct Glyph {
    code: u16,
    cid: u16,
    width: u16,
}
struct Font {
    glyphs: BTreeMap<char, Glyph>,
    // Keep the OpenType wrapper (name/copyright, metrics, CID-keyed CFF).
    data: Vec<u8>,
    name: String,
    metrics: [i64; 7],
}
fn scaled(v: i16, units: u16) -> i64 {
    (v as f64 * 1000. / units as f64).round() as i64
}
impl Font {
    fn build(chars: &BTreeSet<char>, bold: bool) -> Result<Self> {
        let (bytes, index) = installed(bold)?;
        let face = Face::parse(&bytes, index)
            .map_err(|e| anyhow::anyhow!("invalid installed PDF font: {e:?}"))?;
        let expected = if bold { BOLD } else { REGULAR };
        ensure!(
            face.names()
                .into_iter()
                .any(|n| n.name_id == ttf_parser::name_id::POST_SCRIPT_NAME
                    && n.to_string().as_deref() == Some(expected)),
            "installed PDF font is not the expected Noto Sans CJK SC face"
        );
        ensure!(
            face.raw_face().table(Tag::from_bytes(b"CFF ")).is_some(),
            "installed PDF font must contain CFF outlines"
        );
        let units = face.units_per_em();
        let bbox = face.global_bounding_box();
        let metrics = [
            scaled(bbox.x_min, units),
            scaled(bbox.y_min, units),
            scaled(bbox.x_max, units),
            scaled(bbox.y_max, units),
            scaled(face.ascender(), units),
            scaled(face.descender(), units),
            scaled(face.capital_height().unwrap_or(face.ascender()), units),
        ];
        let mut mapper = GlyphRemapper::new();
        let mut glyphs = BTreeMap::new();
        // Codes are distinct per Unicode scalar, even if the source font
        // maps two scalars to the same glyph. Encoding CMap maps code -> CID;
        // ToUnicode independently preserves code -> original scalar.
        for (i, &c) in chars.iter().enumerate() {
            let gid = face
                .glyph_index(c)
                .filter(|g| *g != GlyphId(0))
                .with_context(|| {
                    format!("installed PDF font has no glyph for U+{:04X}", c as u32)
                })?;
            let advance = face
                .glyph_hor_advance(gid)
                .context("missing glyph advance")?;
            let width = (advance as f32 * 1000. / units as f32).round() as u16;
            let cid = mapper.remap(gid.0);
            glyphs.insert(
                c,
                Glyph {
                    code: (i + 1) as u16,
                    cid,
                    width,
                },
            );
        }
        let data = subsetter::subset(&bytes, index, &mapper)
            .map_err(|e| anyhow::anyhow!("PDF font subsetting failed: {e:?}"))?;
        ensure!(
            data.len() <= 768 * 1024,
            "embedded PDF font subset exceeds size limit"
        );
        let raw = RawFace::parse(&data, 0)
            .map_err(|e| anyhow::anyhow!("invalid PDF font subset: {e:?}"))?;
        ensure!(
            raw.table(Tag::from_bytes(b"CFF ")).is_some(),
            "PDF font subset did not retain CFF"
        );
        // Six uppercase deterministic subset tag. The two faces have separate
        // names; every PDF's own resource dictionary refers to its own stream.
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(&data);
        let tag: String = hash[..6]
            .iter()
            .map(|v| char::from(b'A' + v % 26))
            .collect();
        Ok(Self {
            glyphs,
            data,
            name: format!("{tag}+{expected}"),
            metrics,
        })
    }
    fn retain_codes(&self, codes: &BTreeSet<u16>, bold: bool) -> Result<Option<Self>> {
        if codes.is_empty() {
            return Ok(None);
        }
        let chars: BTreeSet<_> = self
            .glyphs
            .iter()
            .filter(|(_, g)| codes.contains(&g.code))
            .map(|(c, _)| *c)
            .collect();
        ensure!(
            chars.len() == codes.len(),
            "invalid selected PDF font codes"
        );
        if chars.len() == self.glyphs.len() {
            return Ok(None);
        }
        let mut subset = Self::build(&chars, bold)?;
        for (c, g) in &mut subset.glyphs {
            let old = self.glyphs.get(c).context("invalid selected PDF glyph")?;
            ensure!(
                old.width == g.width,
                "installed PDF font changed during generation"
            );
            g.code = old.code; // content streams retain the original codes.
        }
        Ok(Some(subset))
    }
    fn embed(&self, doc: &mut Document, bold: bool) -> Result<ObjectId> {
        let ff = doc.add_object(Stream::new(
            dictionary! {"Subtype"=>"OpenType"},
            self.data.clone(),
        ));
        let name = Object::Name(self.name.as_bytes().to_vec());
        let desc=doc.add_object(dictionary!{"Type"=>"FontDescriptor","FontName"=>name.clone(),"Flags"=>4,"FontBBox"=>self.metrics[..4].iter().copied().map(Object::Integer).collect::<Vec<_>>(),"ItalicAngle"=>0,"Ascent"=>self.metrics[4],"Descent"=>self.metrics[5],"CapHeight"=>self.metrics[6],"StemV"=>if bold{120}else{80},"FontFile3"=>ff});
        let sys = dictionary! {"Registry"=>Object::string_literal("Adobe"),"Ordering"=>Object::string_literal("Identity"),"Supplement"=>0};
        let mut widths = BTreeMap::new();
        for g in self.glyphs.values() {
            widths.insert(g.cid, g.width);
        }
        let mut w = vec![];
        for (cid, width) in widths {
            w.push(Object::Integer(cid as i64));
            w.push(Object::Array(vec![Object::Integer(width as i64)]));
        }
        let descendant=doc.add_object(dictionary!{"Type"=>"Font","Subtype"=>"CIDFontType0","BaseFont"=>name.clone(),"CIDSystemInfo"=>sys.clone(),"FontDescriptor"=>desc,"DW"=>1000,"W"=>w});
        let enc_name = if bold {
            "AICUnicodeBold"
        } else {
            "AICUnicodeRegular"
        };
        let enc = self.cmap(enc_name, false);
        let enc_id = doc.add_object(Stream::new(
            dictionary! {"Type"=>"CMap","CMapName"=>enc_name,"CIDSystemInfo"=>sys,"WMode"=>0},
            enc.into_bytes(),
        ));
        let u = doc.add_object(Stream::new(
            dictionary! {},
            self.cmap("AICToUnicode", true).into_bytes(),
        ));
        Ok(doc.add_object(dictionary!{"Type"=>"Font","Subtype"=>"Type0","BaseFont"=>name,"Encoding"=>enc_id,"DescendantFonts"=>vec![Object::Reference(descendant)],"ToUnicode"=>u}))
    }
    fn cmap(&self, name: &str, unicode: bool) -> String {
        use std::fmt::Write;
        let mut s = format!(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering ({}) /Supplement 0 >> def\n/CMapName /{name} def\n/CMapType {} def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
            if unicode { "UCS" } else { "Identity" },
            if unicode { 2 } else { 1 }
        );
        let entries: Vec<_> = self.glyphs.iter().collect();
        let kind = if unicode { "bfchar" } else { "cidchar" };
        for group in entries.chunks(100) {
            writeln!(s, "{} begin{kind}", group.len()).unwrap();
            for (&c, g) in group.iter().copied() {
                if unicode {
                    let mut u = [0u16; 2];
                    let enc = c.encode_utf16(&mut u);
                    write!(s, "<{:04X}> <", g.code).unwrap();
                    for unit in enc {
                        write!(s, "{:04X}", *unit).unwrap();
                    }
                    s.push_str(">\n");
                } else {
                    writeln!(s, "<{:04X}> {}", g.code, g.cid).unwrap();
                }
            }
            writeln!(s, "end{kind}").unwrap();
        }
        s.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
        s
    }
}
#[derive(Default)]
pub(crate) struct Fonts {
    regular: Option<Font>,
    bold: Option<Font>,
}
impl Fonts {
    pub fn prepare(chars: &BTreeSet<char>) -> Result<Self> {
        ensure!(
            chars.len() <= MAX_CHARS,
            "PDF unique Unicode character limit"
        );
        if chars.is_empty() {
            return Ok(Self::default());
        }
        for &c in chars {
            ensure!(
                supported(c),
                "Unicode shaping or character unsupported: U+{:04X}",
                c as u32
            );
        }
        Ok(Self {
            regular: Some(Font::build(chars, false)?),
            bold: Some(Font::build(chars, true)?),
        })
    }
    fn get(&self, bold: bool) -> &Font {
        if bold {
            self.bold.as_ref()
        } else {
            self.regular.as_ref()
        }
        .expect("prevalidated glyphs")
    }
    pub fn width(&self, c: char, bold: bool, size: f32) -> f32 {
        self.get(bold).glyphs[&c].width as f32 * size / 1000.
    }
    pub fn encode(&self, text: &str, bold: bool) -> Vec<u8> {
        text.chars()
            .flat_map(|c| self.get(bold).glyphs[&c].code.to_be_bytes())
            .collect()
    }
    pub fn retain_selected(&mut self, pages: &[Vec<lopdf::content::Operation>]) -> Result<()> {
        let mut codes = [BTreeSet::new(), BTreeSet::new()];
        for page in pages {
            let mut font = None;
            for op in page {
                if op.operator == "Tf" {
                    font = match op.operands.first().and_then(|v| v.as_name().ok()) {
                        Some(b"F5") => Some(0),
                        Some(b"F6") => Some(1),
                        _ => None,
                    };
                } else if op.operator == "Tj" {
                    if let Some(idx) = font {
                        let data = op
                            .operands
                            .first()
                            .context("missing PDF text operand")?
                            .as_str()?;
                        ensure!(data.len() % 2 == 0, "invalid PDF Unicode text code");
                        for b in data.chunks_exact(2) {
                            codes[idx].insert(u16::from_be_bytes([b[0], b[1]]));
                        }
                    }
                }
            }
        }
        for (i, slot) in [&mut self.regular, &mut self.bold].into_iter().enumerate() {
            if codes[i].is_empty() {
                *slot = None;
            } else {
                let f = slot.as_ref().context("missing selected font")?;
                if let Some(subset) = f.retain_codes(&codes[i], i == 1)? {
                    *slot = Some(subset);
                }
            }
        }
        Ok(())
    }
    pub fn install(&self, doc: &mut Document, dict: &mut Dictionary) -> Result<()> {
        if let Some(f) = &self.regular {
            dict.set("F5", f.embed(doc, false)?);
        }
        if let Some(f) = &self.bold {
            dict.set("F6", f.embed(doc, true)?);
        }
        Ok(())
    }
}
