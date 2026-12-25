// Isolated candidate IR only; never a general font renderer.
use super::lexer::ValidatedContent;
use anyhow::{Context, Result, bail, ensure};
use lopdf::{Dictionary, Document, Object, ObjectId, content::Operation};
use std::collections::BTreeMap;

const MAX_CONTENT: usize = 16 * 1024;
const MAX_CODES: usize = 128;
const MAX_OPS: usize = 1024;
const MAX_GLYPHS: usize = 4096;
#[derive(Clone)]
struct Font {
    name: String,
    cmap: BTreeMap<u16, char>,
    widths: BTreeMap<u16, u16>,
    dw: u16,
}
fn stream<'a>(doc: &'a Document, obj: &Object, max: usize) -> Result<&'a [u8]> {
    let s = doc.get_object(obj.as_reference()?)?.as_stream()?;
    ensure!(
        s.dict.get(b"Filter").is_err() && s.content.len() <= max,
        "raw bounded fixture stream only"
    );
    Ok(&s.content)
}
fn one<'a>(doc: &'a Document, obj: &'a Object) -> Result<&'a Object> {
    match obj {
        Object::Reference(id) => Ok(doc.objects.get(id).context("single indirect reference")?),
        _ => Ok(obj),
    }
}
fn dict<'a>(doc: &'a Document, obj: &'a Object) -> Result<&'a Dictionary> {
    Ok(one(doc, obj)?.as_dict()?)
}
fn code(s: &str) -> Result<u16> {
    ensure!(
        s.len() == 6 && s.starts_with('<') && s.ends_with('>'),
        "exact two-byte code"
    );
    Ok(u16::from_str_radix(&s[1..5], 16)?)
}
fn scalar(c: char) -> bool {
    matches!(c,' '..='~'|'\u{3000}'..='\u{303f}'|'\u{4e00}'..='\u{9fff}'|'\u{ff0c}'|'\u{ff01}'|'\u{ff1f}')
}
fn cmap(bytes: &[u8]) -> Result<BTreeMap<u16, char>> {
    let text = std::str::from_utf8(bytes)?;
    let all: Vec<&str> = text.lines().map(str::trim).collect();
    ensure!(
        all.len() <= MAX_CODES + 20 && all.len() >= 14,
        "CMap line cap"
    );
    ensure!(
        all[0] == "/CIDInit /ProcSet findresource begin"
            && all[1] == "12 dict begin"
            && all[2] == "begincmap",
        "CMap prologue"
    );
    ensure!(
        matches!(
            all[3],
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def"
                | "/CIDSystemInfo <</Registry(Adobe)/Ordering(UCS)/Supplement 0>> def"
        ),
        "CMap identity prologue"
    );
    let cname = all[4]
        .strip_prefix("/CMapName /")
        .and_then(|s| s.strip_suffix(" def"))
        .context("CMap name")?;
    ensure!(
        !cname.is_empty()
            && cname.len() <= 64
            && cname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "CMap name subset"
    );
    ensure!(
        all[5] == "/CMapType 2 def"
            && all[6] == "1 begincodespacerange"
            && all[7] == "<0000> <FFFF>"
            && all[8] == "endcodespacerange",
        "CMap codespace"
    );
    ensure!(
        all[all.len() - 4..]
            == [
                "endcmap",
                "CMapName currentdict /CMap defineresource pop",
                "end",
                "end"
            ],
        "CMap trailer"
    );
    let mut result = BTreeMap::new();
    let mut section = None::<(bool, usize, usize)>; // range, declared entries, received
    let mut seen_char = false;
    let mut seen_range = false;
    for &line in &all[9..all.len() - 4] {
        if let Some((number, is_range)) = line
            .strip_suffix(" beginbfchar")
            .map(|n| (n, false))
            .or_else(|| line.strip_suffix(" beginbfrange").map(|n| (n, true)))
        {
            ensure!(
                section.is_none() && if is_range { !seen_range } else { !seen_char },
                "single finite section of each type"
            );
            let count: usize = number.parse()?;
            ensure!(count > 0 && count <= MAX_CODES, "bounded declared section");
            if is_range {
                seen_range = true
            } else {
                seen_char = true
            }
            section = Some((is_range, count, 0));
            continue;
        }
        if matches!(line, "endbfchar" | "endbfrange") {
            let (range, count, seen) = section.take().context("CMap matching section")?;
            ensure!(
                seen == count && range == (line == "endbfrange"),
                "exact section count/end"
            );
            continue;
        }
        if let Some((range, count, seen)) = section.as_mut() {
            ensure!(*seen < *count, "section overrun");
            *seen += 1;
            let mut words = line.split_ascii_whitespace();
            let start = code(words.next().context("cid")?)?;
            let end = if *range {
                code(words.next().context("end cid")?)?
            } else {
                start
            };
            let dest = code(words.next().context("unicode")?)?;
            ensure!(
                words.next().is_none() && end >= start,
                "finite scalar sequence only"
            );
            let n = usize::from(end - start) + 1;
            ensure!(
                n <= MAX_CODES - result.len(),
                "mapped code limit before expansion"
            );
            for offset in 0..n {
                let cid = start.checked_add(offset as u16).context("cid overflow")?;
                let u = dest
                    .checked_add(offset as u16)
                    .context("unicode overflow")?;
                let ch = char::from_u32(u as u32).context("invalid BMP scalar")?;
                ensure!(
                    scalar(ch) && result.insert(cid, ch).is_none(),
                    "unsupported/duplicate mapping"
                );
            }
        } else {
            bail!("unsupported CMap token outside bounded section");
        }
    }
    ensure!(
        section.is_none()
            && !result.is_empty()
            && text.contains("1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange"),
        "exact two-byte codespace"
    );
    Ok(result)
}
fn font(doc: &Document, id: ObjectId) -> Result<Font> {
    let d = doc.get_object(id)?.as_dict()?;
    ensure!(
        d.get(b"Subtype")?.as_name()? == b"Type0"
            && d.get(b"Encoding")?.as_name()? == b"Identity-H",
        "Identity-H only"
    );
    let name = std::str::from_utf8(d.get(b"BaseFont")?.as_name()?)?.to_owned();
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.'))
            && !name.starts_with("g_d"),
        "font name subset"
    );
    let desc = d.get(b"DescendantFonts")?.as_array()?;
    ensure!(desc.len() == 1, "one descendant");
    let child = dict(doc, &desc[0])?;
    ensure!(
        child.get(b"Subtype")?.as_name()? == b"CIDFontType2"
            && (match child.get(b"CIDToGIDMap") {
                Ok(v) => v.as_name()? == b"Identity",
                Err(_) => true,
            }),
        "explicit CID identity"
    );
    let info = dict(doc, child.get(b"CIDSystemInfo")?)?;
    ensure!(
        info.get(b"Registry")?.as_str()? == b"Adobe"
            && info.get(b"Ordering")?.as_str()? == b"Identity"
            && info.get(b"Supplement")?.as_i64()? == 0,
        "CID identity system"
    );
    let fd = dict(doc, child.get(b"FontDescriptor")?)?;
    ensure!(
        matches!(fd.get(b"Flags")?.as_i64()?, 4 | 32) && fd.get(b"ItalicAngle")?.as_i64()? == 0,
        "synthetic fixture descriptor"
    );
    ensure!(
        fd.get(b"FontName")?.as_name()? == name.as_bytes(),
        "font identity"
    );
    let embedded = stream(doc, fd.get(b"FontFile2")?, 64 * 1024)?;
    ensure!(embedded.starts_with(&[0, 1, 0, 0]), "embedded sfnt fixture");
    let cm = cmap(stream(doc, d.get(b"ToUnicode")?, MAX_CONTENT)?)?;
    let dw = u16::try_from(child.get(b"DW").map_or(Ok(1000), Object::as_i64)?)?;
    ensure!(dw <= 2000, "dw");
    let w = one(doc, child.get(b"W")?)?.as_array()?;
    ensure!(w.len() <= 3 * MAX_CODES, "bounded width group tokens");
    let mut widths = BTreeMap::new();
    let mut i = 0;
    while i < w.len() {
        let cid = u16::try_from(w[i].as_i64()?)?;
        i += 1;
        let val = w.get(i).context("W group body")?;
        i += 1;
        if let Object::Array(values) = val {
            ensure!(
                !values.is_empty() && values.len() <= MAX_CODES - widths.len(),
                "bounded W list expansion"
            );
            for (idx, v) in values.iter().enumerate() {
                let k = cid.checked_add(idx as u16).context("W overflow")?;
                let ww = u16::try_from(v.as_i64()?)?;
                ensure!(ww <= 2000 && widths.insert(k, ww).is_none(), "width");
            }
        } else {
            let end = u16::try_from(val.as_i64()?)?;
            ensure!(end >= cid, "W range order");
            let n = usize::from(end - cid) + 1;
            ensure!(
                n <= MAX_CODES - widths.len(),
                "bounded W range before expansion"
            );
            let ww = u16::try_from(w.get(i).context("W range width")?.as_i64()?)?;
            i += 1;
            ensure!(ww <= 2000, "width");
            for k in cid..=end {
                ensure!(widths.insert(k, ww).is_none(), "duplicate width")
            }
        }
    }
    // Read-only structure checks on already embedded, uncompressed bounded
    // font bytes. No system font, rasterizer, font program execution or IO.
    let face = ttf_parser::Face::parse(embedded, 0)
        .map_err(|_| anyhow::anyhow!("invalid embedded sfnt"))?;
    ensure!(
        face.units_per_em() == 1000 && face.number_of_glyphs() <= MAX_CODES as u16 + 1,
        "bounded 1000-unit embedded glyphs"
    );
    for (&cid, &ch) in &cm {
        let glyph = face.glyph_index(ch).context("embedded cmap glyph")?;
        ensure!(
            glyph.0 == cid
                && face.glyph_hor_advance(glyph) == Some(*widths.get(&cid).unwrap_or(&dw)),
            "embedded glyph identity and width"
        );
    }
    Ok(Font {
        name,
        cmap: cm,
        widths,
        dw,
    })
}
fn number(o: &Object) -> Result<f64> {
    let n = match o {
        Object::Integer(n) => *n as f64,
        Object::Real(n) => *n as f64,
        _ => bail!("number"),
    };
    ensure!(n.is_finite() && n.abs() <= 5000., "numeric bound");
    Ok(n)
}
#[derive(Clone)]
struct Item {
    s: String,
    x: f64,
    y: f64,
    size: f64,
    width: f64,
    fi: usize,
    eol: bool,
}
struct PageState {
    output: Vec<Item>,
    run: Option<Item>,
    prev: Option<(f64, f64, f64, usize)>,
    selected: Option<(usize, f64)>,
    pt: Option<(f64, f64)>,
    in_bt: bool,
    glyphs: usize,
    last_space: bool,
    pending_new_row_leading: Option<(f64, f64, f64, usize)>,
    w: f64,
    h: f64,
}
impl PageState {
    fn new(w: f64, h: f64) -> Self {
        Self {
            output: vec![],
            run: None,
            prev: None,
            selected: None,
            pt: None,
            in_bt: false,
            glyphs: 0,
            last_space: false,
            pending_new_row_leading: None,
            w,
            h,
        }
    }
    fn flush(&mut self, eol: bool) {
        if let Some(mut r) = self.run.take() {
            r.eol = eol;
            self.output.push(r)
        }
    }
    fn push_char(&mut self, ch: char, width: f64, fi: usize, size: f64) -> Result<()> {
        let (mut x, y) = self.pt.context("explicit Tm before text")?;
        ensure!(
            x >= 0. && x + width <= self.w && y >= 0. && y <= self.h,
            "in-box fixture positions"
        );
        // Admission only: preserve the already-observed geometry algorithm.
        // PDF.js collapses repeated spaces and drops/repositions terminal and
        // many new-line spaces. Do not manufacture equivalent-looking text.
        if let Some((px, py, ps, pfi)) = self.pending_new_row_leading.take() {
            ensure!(ch != ' ', "unsupported consecutive ASCII space");
            ensure!(
                (x - px).abs() < 1e-6 && (y - py).abs() < 1e-6 && ps == size && pfi == fi,
                "unsupported new-row leading space continuation"
            );
            // The preceding row's geometric run remains untouched. Only the
            // eligibility marker is consumed by the exact next nonspace glyph.
            self.last_space = false;
        }
        if let Some((_, py, ps, pfi)) = self.prev {
            if (y - py).abs() > 1e-6 {
                ensure!(
                    py - y > ps.max(size),
                    "only disjoint descending horizontal rows"
                );
                ensure!(!self.last_space, "unsupported terminal space before row");
                if ch == ' ' {
                    ensure!(pfi != fi && ps == size, "unsupported new-row leading space");
                    self.pending_new_row_leading = Some((x + width, y, size, fi));
                }
            }
        }
        ensure!(
            !(ch == ' ' && self.last_space),
            "unsupported consecutive ASCII space"
        );
        if self.last_space
            && self
                .run
                .as_ref()
                .is_some_and(|r| r.fi != fi || r.size != size)
        {
            bail!("unsupported terminal space before font/size switch");
        }
        self.last_space = ch == ' ';
        // A leading space at a new position advances the origin but is
        // not included in PDF.js's chunk. Ordinary interior spaces stay.
        if self
            .run
            .as_ref()
            .is_some_and(|r| r.fi != fi || r.size != size)
        {
            self.flush(false)
        }
        if ch == ' ' && self.run.is_none() {
            if let Some((px, py, ps, pfi)) = self.prev {
                if (y - py).abs() <= 1e-6 {
                    ensure!(
                        (x - px).abs() <= 1e-6 && ps == size && pfi != fi,
                        "only contiguous same-size font-switch space"
                    );
                    self.output.push(Item {
                        s: " ".into(),
                        x,
                        y,
                        size,
                        width,
                        fi: pfi,
                        eol: false,
                    });
                    self.prev = Some((x + width, y, size, fi));
                }
            }
            x += width;
            self.pt = Some((x, y));
            return Ok(());
        }
        if let Some((px, py, ps, _)) = self.prev {
            if (y - py).abs() > 0.000001 {
                ensure!(
                    py - y > ps.max(size),
                    "only disjoint descending horizontal rows"
                );
                if self.run.is_some() {
                    self.flush(true)
                } else {
                    self.output.push(Item {
                        s: String::new(),
                        x,
                        y,
                        size,
                        width: 0.,
                        fi,
                        eol: true,
                    })
                }
            } else {
                ensure!((x - px).abs() < 1e-6, "contiguous same-line glyphs only");
            }
        }
        if self.run.is_none() {
            self.run = Some(Item {
                s: String::new(),
                x,
                y,
                size,
                width: 0.,
                fi,
                eol: false,
            })
        }
        let r = self.run.as_mut().unwrap();
        ensure!(
            r.fi == fi && r.size == size && (r.y - y).abs() < 1e-6,
            "run fixture"
        );
        r.s.push(ch);
        r.width += width;
        x += width;
        self.pt = Some((x, y));
        self.prev = Some((x, y, size, fi));
        self.glyphs += 1;
        ensure!(self.glyphs <= MAX_GLYPHS, "glyph cap");
        Ok(())
    }
    fn text(&mut self, bytes: &[u8], fonts: &[Font]) -> Result<()> {
        let (fi, size) = self.selected.context("font before text")?;
        ensure!(
            bytes.len() % 2 == 0 && bytes.len() <= 2 * MAX_GLYPHS,
            "two-byte glyphs"
        );
        let f = &fonts[fi];
        for b in bytes.chunks_exact(2) {
            let cid = u16::from_be_bytes([b[0], b[1]]);
            let ch = *f.cmap.get(&cid).context("unmapped CID")?;
            let w = *f.widths.get(&cid).unwrap_or(&f.dw) as f64 * size / 1000.;
            self.push_char(ch, w, fi, size)?;
        }
        Ok(())
    }
    fn gap(&mut self, n: f64) -> Result<()> {
        let (fi, size) = self.selected.context("font before TJ gap")?;
        let gap = -n * size / 1000.;
        ensure!(
            gap >= size * 0.102 && gap <= size * 0.6,
            "only in-flow positive TJ gaps"
        );
        let (x, y) = self.pt.context("gap position")?;
        let r = self.run.as_mut().context("gap after text")?;
        ensure!(
            r.fi == fi && !r.s.ends_with(' ') && !self.last_space,
            "known same-run gap"
        );
        self.last_space = true;
        r.s.push(' ');
        r.width += gap;
        let x = x + gap;
        self.pt = Some((x, y));
        self.prev = Some((x, y, size, fi));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FontIndex(pub(super) usize);
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TextRun {
    pub(super) x: i32,
    pub(super) y: i32,
    pub(super) width: i32,
    pub(super) height: i32,
    pub(super) font: FontIndex,
    pub(super) text: String,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PageIr {
    pub(super) index: usize,
    pub(super) runs: Vec<TextRun>,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) struct FontIdentity {
    pub(super) name: String,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) struct DocumentIr {
    pub(super) pages: Vec<PageIr>,
    pub(super) fonts: Vec<FontIdentity>,
}

#[derive(Default)]
struct Layout {
    fonts: Vec<Font>,
    ids: BTreeMap<ObjectId, usize>,
    validated: BTreeMap<ObjectId, Font>,
    opcount: usize,
    pages: Vec<PageIr>,
    total_text: usize,
    total_runs: usize,
}
pub(super) struct Draft {
    layout: Layout,
    expected: Vec<ObjectId>,
    decoded: usize,
    tokens: usize,
    glyphs: usize,
    failed: bool,
}
impl Draft {
    pub(super) fn new(doc: &Document, start: usize, end: usize) -> Option<Self> {
        let expected = doc.get_pages().into_values().collect::<Vec<_>>();
        let n = expected.len();
        (start == 0
            && end == n
            && n > 0
            && n <= 8
            && !doc.is_encrypted()
            && doc.objects.len() <= 64
            && doc.reference_table.entries.len() <= 64)
            .then(|| Self {
                layout: Layout::default(),
                expected,
                decoded: 0,
                tokens: 0,
                glyphs: 0,
                failed: false,
            })
    }
    pub(super) fn push(
        &mut self,
        doc: &Document,
        index: usize,
        id: ObjectId,
        content: ValidatedContent,
    ) -> Result<()> {
        let result = self.push_inner(doc, index, id, content);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn push_inner(
        &mut self,
        doc: &Document,
        index: usize,
        id: ObjectId,
        content: ValidatedContent,
    ) -> Result<()> {
        ensure!(
            !self.failed
                && index == self.layout.pages.len()
                && self.expected.get(index) == Some(&id),
            "document order or failed draft"
        );
        self.decoded = self
            .decoded
            .checked_add(content.bytes)
            .context("document decoded overflow")?;
        self.tokens = self
            .tokens
            .checked_add(content.tokens)
            .context("document token overflow")?;
        self.glyphs = self
            .glyphs
            .checked_add(content.glyphs)
            .context("document glyph overflow")?;
        ensure!(
            self.decoded <= 64 * 1024 && self.tokens <= 8192 && self.glyphs <= 4096,
            "document content budget"
        );
        self.layout.page(doc, id, index, &content.operations)
    }
    pub(super) fn finish(self) -> Result<DocumentIr> {
        ensure!(
            !self.failed && self.layout.pages.len() == self.expected.len(),
            "whole document proof incomplete"
        );
        Ok(DocumentIr {
            pages: self.layout.pages,
            fonts: self
                .layout
                .fonts
                .into_iter()
                .map(|f| FontIdentity { name: f.name })
                .collect(),
        })
    }
}
impl Layout {
    fn page(
        &mut self,
        doc: &Document,
        pageid: ObjectId,
        index: usize,
        ops: &[Operation],
    ) -> Result<()> {
        let page = doc.get_dictionary(pageid)?;
        ensure!(
            page.get(b"Annots").is_err() && page.get(b"Group").is_err(),
            "unsupported annotation/group"
        );
        let rect = one(doc, page.get(b"MediaBox")?)?.as_array()?;
        ensure!(rect.len() == 4, "MediaBox rectangle");
        let v = rect.iter().map(number).collect::<Result<Vec<_>>>()?;
        ensure!(
            v[0] == 0.
                && v[1] == 0.
                && (72. ..=3400.).contains(&v[2])
                && (72. ..=3400.).contains(&v[3]),
            "bounded zero-origin MediaBox"
        );
        ensure!(
            page.get(b"Rotate").map_or(Ok(0), Object::as_i64)? == 0,
            "nonrotated page only"
        );
        if let Ok(crop) = page.get(b"CropBox") {
            ensure!(one(doc, crop)?.as_array()? == rect, "no different crop box");
        }
        if let Ok(unit) = page.get(b"UserUnit") {
            ensure!(number(unit)? == 1., "default user unit only");
        }
        let resources = dict(doc, page.get(b"Resources")?)?;
        ensure!(
            resources.iter().all(|(k, _)| k.as_slice() == b"Font"),
            "only font resources"
        );
        let resfonts = dict(doc, resources.get(b"Font")?)?;
        ensure!(
            !resfonts.is_empty() && resfonts.len() <= 2,
            "bounded resources"
        );
        // Validate all resource fonts, including unused; used identity numbering
        // is still first actually shown, matching the observed PDF.js partition.
        for (_, obj) in resfonts.iter() {
            let id = obj.as_reference()?;
            if !self.validated.contains_key(&id) {
                ensure!(self.validated.len() < 2, "global font cap");
                let f = font(doc, id)?;
                self.validated.insert(id, f);
            }
        }
        let mut state = PageState::new(v[2], v[3]);
        let mut font_current = None::<(ObjectId, f64)>;
        let mut depth = 0usize;
        self.opcount = self.opcount.checked_add(ops.len()).context("op overflow")?;
        ensure!(self.opcount <= MAX_OPS, "whole-doc op cap");
        for op in ops {
            let a = &op.operands;
            match op.operator.as_str() {
                "q" => {
                    ensure!(a.is_empty() && !state.in_bt && depth == 0, "bounded q");
                    depth = 1;
                }
                "Q" => {
                    ensure!(a.is_empty() && !state.in_bt && depth == 1, "balanced Q");
                    depth = 0;
                }
                "BT" => {
                    ensure!(a.is_empty() && !state.in_bt, "BT");
                    state.in_bt = true;
                    state.pt = None;
                    font_current = None;
                    state.selected = None;
                }
                "ET" => {
                    ensure!(a.is_empty() && state.in_bt, "ET");
                    ensure!(
                        !state.last_space && state.pending_new_row_leading.is_none(),
                        "unsupported terminal space at ET"
                    );
                    state.in_bt = false;
                }
                "Tf" => {
                    ensure!(state.in_bt && a.len() == 2, "Tf");
                    let id = resfonts.get(a[0].as_name()?)?.as_reference()?;
                    let size = number(&a[1])?;
                    ensure!((1. ..=100.).contains(&size), "size");
                    font_current = Some((id, size));
                }
                "Tm" => {
                    ensure!(state.in_bt && a.len() == 6, "Tm");
                    let nums = a.iter().map(number).collect::<Result<Vec<_>>>()?;
                    ensure!(nums[..4] == [1., 0., 0., 1.], "translation-only");
                    state.pt = Some((nums[4], nums[5]));
                }
                "Tj" | "TJ" => {
                    ensure!(state.in_bt && a.len() == 1, "show text");
                    let (id, size) = font_current.context("selected font")?;
                    let fi = if let Some(&fi) = self.ids.get(&id) {
                        fi
                    } else {
                        ensure!(self.fonts.len() < 2, "font cap");
                        let fi = self.fonts.len();
                        self.fonts
                            .push(self.validated.get(&id).context("validated font")?.clone());
                        self.ids.insert(id, fi);
                        fi
                    };
                    state.selected = Some((fi, size));
                    if op.operator == "Tj" {
                        state.text(a[0].as_str()?, &self.fonts)?;
                    } else {
                        let arr = a[0].as_array()?;
                        ensure!(
                            arr.len() <= 16
                                && matches!(arr.first(), Some(Object::String(..)))
                                && matches!(arr.last(), Some(Object::String(..))),
                            "small TJ"
                        );
                        for o in arr {
                            match o {
                                Object::String(b, _) => state.text(b, &self.fonts)?,
                                Object::Integer(n) => state.gap(*n as f64)?,
                                _ => bail!("unsupported TJ shape"),
                            }
                        }
                    }
                }
                _ => bail!("unsupported operator"),
            }
        }
        ensure!(!state.in_bt && depth == 0, "BT and q close");
        ensure!(
            !state.last_space && state.pending_new_row_leading.is_none(),
            "unsupported terminal space at page end"
        );
        state.flush(false);
        let mut items = Vec::new();
        for r in state.output {
            self.total_text = self
                .total_text
                .checked_add(r.s.len())
                .context("text overflow")?;
            ensure!(self.total_text <= 64 * 1024, "whole-doc text cap");
            let h = if r.s.is_empty() || r.s == " " {
                0.
            } else {
                r.size
            };
            // Geometry admitted is positive: round matches the proved JS domain.
            self.total_runs += 1;
            ensure!(self.total_runs <= 1024, "whole-doc run cap");
            items.push(TextRun {
                x: r.x.round() as i32,
                y: r.y.round() as i32,
                width: r.width.round() as i32,
                height: h.round() as i32,
                text: r.s,
                font: FontIndex(r.fi),
            });
        }
        self.pages.push(PageIr { index, runs: items });
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn diagnostic_page(
    doc: &Document,
    id: ObjectId,
    content: &ValidatedContent,
) -> Result<()> {
    Layout::default().page(doc, id, 0, &content.operations)
}
