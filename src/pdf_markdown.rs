// Bounded native PDF layout. Markdown is parsed into styled content, never
// evaluated as HTML, JavaScript, a local pathname or a remote resource.
use crate::pdf_markdown_images::{Images, parser_options};
use crate::pdf_render_options;
use crate::pdf_unicode::{Fonts, cjk_break, needs_font};
use anyhow::{Context, Result, bail, ensure};
use lopdf::{
    Dictionary, Document, Object, Stream,
    content::{Content, Operation},
    dictionary,
};
use pulldown_cmark::{Alignment, Event, Parser, Tag, TagEnd};
use serde_json::Value;
use std::collections::BTreeSet;

mod metrics {
    include!("pdf_font_metrics.rs");
}
const MAX_PAGES: usize = 100;
const BASE: f32 = 8.25;
#[derive(Clone, Copy, Debug)]
pub(crate) struct Layout {
    w: f32,
    h: f32,
    m: [f32; 4],
}
impl Layout {
    fn default_a4() -> Self {
        Self {
            w: 595.28,
            h: 841.89,
            m: [30., 40., 30., 20.].map(|x| x * 72. / 25.4),
        }
    }
    pub fn from_page(doc: &Document, page: &Dictionary) -> Result<Self> {
        let rect = |key: &[u8]| -> Result<[f32; 4]> {
            let a = doc.dereference(page.get(key)?)?.1.as_array()?;
            ensure!(a.len() == 4, "invalid PDF page box");
            let mut r = [0.; 4];
            for (i, v) in a.iter().enumerate() {
                r[i] = v.as_float()?;
            }
            Ok(r)
        };
        let b = rect(b"MediaBox")?;
        let c = rect(b"CropBox")?;
        let mut m = [b[3] - c[3], b[2] - c[2], c[1] - b[1], c[0] - b[0]];
        if m.iter().all(|v| v.abs() < 0.001) {
            m = [72.; 4];
        }
        Ok(Self {
            w: b[2] - b[0],
            h: b[3] - b[1],
            m,
        })
    }
    fn resolved(inherited: Option<Self>, opts: &Value, insert: &Value) -> Result<Self> {
        let mut l = inherited.unwrap_or_else(Self::default_a4);
        // Match source precedence: inherited first, then call, then operation.
        let p = &opts["pdf_options"];
        let get = |k: &str| {
            if insert.get(k).is_some() {
                &insert[k]
            } else {
                &p[k]
            }
        };
        if !p.is_null() {
            ensure!(p.is_object(), "pdf_options must be object");
        }
        if !insert.is_null() {
            ensure!(insert.is_object(), "pdfOptions must be object");
        }
        if let Some(format) = get("format").as_str() {
            let (w, h) = match format.to_ascii_lowercase().as_str() {
                "letter" => (612., 792.),
                "legal" => (612., 1008.),
                "tabloid" => (792., 1224.),
                "ledger" => (1224., 792.),
                "a0" => (2383.94, 3370.39),
                "a1" => (1683.78, 2383.94),
                "a2" => (1190.55, 1683.78),
                "a3" => (841.89, 1190.55),
                "a4" => (595.28, 841.89),
                "a5" => (419.53, 595.28),
                "a6" => (297.64, 419.53),
                _ => bail!("unsupported PDF page format"),
            };
            l.w = w;
            l.h = h;
        } else if inherited.is_some() || p.get("format").is_some() || insert.get("format").is_some()
        {
            if !get("width").is_null() {
                l.w = length(get("width"))?;
            }
            if !get("height").is_null() {
                l.h = length(get("height"))?;
            }
        } // upstream defaults format A4, which takes precedence over width/height
        if get("landscape").as_bool() == Some(true) {
            std::mem::swap(&mut l.w, &mut l.h);
        }
        if let Some(m) = get("margin").as_object() {
            l.m = [0.; 4];
            for (i, k) in ["top", "right", "bottom", "left"].iter().enumerate() {
                if let Some(v) = m.get(*k) {
                    l.m[i] = length(v)?;
                }
            }
        } else if !get("margin").is_null() {
            // Puppeteer expects a margin object, not CSS shorthand.
            bail!("PDF margin must be an object");
        }
        ensure!(
            l.w.is_finite()
                && l.h.is_finite()
                && (72. ..=3400.).contains(&l.w)
                && (72. ..=3400.).contains(&l.h),
            "invalid PDF page dimensions"
        );
        ensure!(
            l.m.iter().all(|v| v.is_finite() && *v >= 0.)
                && l.w - l.m[1] - l.m[3] >= 36.
                && l.h - l.m[0] - l.m[2] >= 36.,
            "invalid PDF page margins"
        );
        Ok(l)
    }
}
fn length(v: &Value) -> Result<f32> {
    let x = if let Some(n) = v.as_f64() {
        n as f32 * 0.75
    } else {
        let s = v.as_str().context("invalid PDF length")?.trim();
        let (number, scale) = if let Some(n) = s.strip_suffix("mm") {
            (n, 72. / 25.4)
        } else if let Some(n) = s.strip_suffix("cm") {
            (n, 72. / 2.54)
        } else if let Some(n) = s.strip_suffix("in") {
            (n, 72.)
        } else if let Some(n) = s.strip_suffix("px") {
            (n, 0.75)
        } else {
            (s, 0.75)
        };
        number.trim().parse::<f32>()? * scale
    };
    ensure!(x.is_finite() && x >= 0., "invalid PDF length");
    Ok(x)
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Style {
    bold: bool,
    italic: bool,
    code: bool,
    strike: bool,
    link: Option<usize>,
    unicode: bool,
}
impl Style {
    fn font(self) -> usize {
        if self.unicode {
            if self.bold { 6 } else { 5 }
        } else if self.code {
            4
        } else {
            usize::from(self.bold) + 2 * usize::from(self.italic)
        }
    }
    fn width(self, c: char, size: f32, fonts: &Fonts) -> f32 {
        if self.unicode {
            return fonts.width(c, self.bold, size);
        }
        if self.code {
            return size * 0.6;
        }
        if c == '•' {
            return size * 0.35;
        }
        let a = match self.font() {
            0 => &metrics::REGULAR,
            1 => &metrics::BOLD,
            2 => &metrics::ITALIC,
            _ => &metrics::BOLD_ITALIC,
        };
        a[(c as usize).saturating_sub(32).min(94)] as f32 * size / 1000.
    }
}
#[derive(Clone, Default)]
struct Span {
    text: String,
    style: Style,
}
type Line = Vec<Span>;
fn push(s: &mut Line, text: &str, style: Style) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = s.last_mut().filter(|v| v.style == style) {
        last.text.push_str(text);
    } else {
        s.push(Span {
            text: text.into(),
            style,
        });
    }
}
fn line_width(line: &Line, size: f32, fonts: &Fonts) -> f32 {
    line.iter()
        .map(|s| {
            s.text
                .chars()
                .map(|c| s.style.width(c, size, fonts))
                .sum::<f32>()
        })
        .sum()
}
// Preserve inline style boundaries while wrapping at words (and split an
// oversize unbroken token safely). Explicit line breaks survive, soft breaks
// are normalized by the Markdown parser.
fn wrap(line: &Line, size: f32, max: f32, fonts: &Fonts) -> Vec<Line> {
    let mut out = Vec::new();
    let mut row = Line::new();
    let mut word = Line::new();
    let mut pending_space: Option<Style> = None;
    let mut row_width = 0.;
    let flush = |word: &mut Line,
                 row: &mut Line,
                 out: &mut Vec<Line>,
                 space: &mut Option<Style>,
                 rw: &mut f32| {
        if word.is_empty() {
            return;
        }
        let sw = space.map(|s| s.width(' ', size, fonts)).unwrap_or(0.);
        if !row.is_empty() && *rw + sw + line_width(word, size, fonts) > max {
            out.push(std::mem::take(row));
            *rw = 0.;
            *space = None;
        }
        if !row.is_empty() {
            if let Some(s) = space.take() {
                push(row, " ", s);
                *rw += s.width(' ', size, fonts);
            }
        } else {
            *space = None;
        }
        for span in std::mem::take(word) {
            for c in span.text.chars() {
                if !row.is_empty() && *rw + span.style.width(c, size, fonts) > max {
                    out.push(std::mem::take(row));
                    *rw = 0.;
                }
                let mut b = [0; 4];
                push(row, c.encode_utf8(&mut b), span.style);
                *rw += span.style.width(c, size, fonts);
            }
        }
    };
    for s in line {
        for c in s.text.chars() {
            if c == '\n' || c == '\r' {
                flush(
                    &mut word,
                    &mut row,
                    &mut out,
                    &mut pending_space,
                    &mut row_width,
                );
                out.push(std::mem::take(&mut row));
                row_width = 0.;
                pending_space = None;
            } else if c == ' ' || c == '\t' {
                flush(
                    &mut word,
                    &mut row,
                    &mut out,
                    &mut pending_space,
                    &mut row_width,
                );
                if s.style.code {
                    let n = if c == '\t' { 4 } else { 1 };
                    for _ in 0..n {
                        if row_width + s.style.width(' ', size, fonts) > max {
                            out.push(std::mem::take(&mut row));
                            row_width = 0.;
                        }
                        push(&mut row, " ", s.style);
                        row_width += s.style.width(' ', size, fonts);
                    }
                } else {
                    pending_space = Some(s.style);
                }
            } else {
                if cjk_break(c) && !s.style.code {
                    // A CJK glyph is a wrapping opportunity, even without spaces.
                    flush(
                        &mut word,
                        &mut row,
                        &mut out,
                        &mut pending_space,
                        &mut row_width,
                    );
                }
                let mut b = [0; 4];
                push(&mut word, c.encode_utf8(&mut b), s.style);
                if cjk_break(c) && !s.style.code {
                    flush(
                        &mut word,
                        &mut row,
                        &mut out,
                        &mut pending_space,
                        &mut row_width,
                    );
                }
            }
        }
    }
    flush(
        &mut word,
        &mut row,
        &mut out,
        &mut pending_space,
        &mut row_width,
    );
    if !row.is_empty() || out.is_empty() {
        out.push(row);
    }
    out
}

// PDF link actions only encode an absolute passive URI. Neither this
// renderer nor its worker follows the destination. Relative/local and
// document-internal destinations are not portable URI actions.
fn link_uri(destination: &str) -> Option<String> {
    let url = url::Url::parse(destination).ok()?;
    match url.scheme() {
        "http" | "https" if url.host_str().is_some() => Some(url.as_str().to_owned()),
        "mailto" | "tel" => Some(url.as_str().to_owned()),
        _ => None,
    }
}
struct LinkAnnotation {
    target: usize,
    rect: [f32; 4],
}
struct Render {
    fonts: Fonts,
    images: Images,
    print_background: bool,
    layout: Layout,
    y: f32,
    pages: Vec<Vec<Operation>>,
    ops: Vec<Operation>,
    link_targets: Vec<Option<String>>,
    page_links: Vec<Vec<LinkAnnotation>>,
    links: Vec<LinkAnnotation>,
    link_count: usize,
}
impl Render {
    fn new(layout: Layout, fonts: Fonts, images: Images, print_background: bool) -> Self {
        Self {
            fonts,
            images,
            print_background,
            layout,
            y: layout.h - layout.m[0],
            pages: vec![],
            ops: vec![],
            link_targets: vec![],
            page_links: vec![],
            links: vec![],
            link_count: 0,
        }
    }
    fn page(&mut self) -> Result<()> {
        ensure!(self.pages.len() < MAX_PAGES, "PDF preview page limit");
        self.pages.push(std::mem::take(&mut self.ops));
        self.page_links.push(std::mem::take(&mut self.links));
        self.y = self.layout.h - self.layout.m[0];
        Ok(())
    }
    fn room(&mut self, h: f32) -> Result<()> {
        ensure!(
            h <= self.layout.h - self.layout.m[0] - self.layout.m[2],
            "PDF content does not fit page"
        );
        if self.y - h < self.layout.m[2] && !self.ops.is_empty() {
            self.page()?;
        }
        Ok(())
    }
    fn op(&mut self, name: &str, v: Vec<Object>) {
        self.ops.push(Operation::new(name, v));
    }
    fn rule(&mut self, x: f32, y: f32, x2: f32, y2: f32, gray: f32) {
        self.op("G", vec![gray.into()]);
        self.op("w", vec![0.5.into()]);
        self.op("m", vec![x.into(), y.into()]);
        self.op("l", vec![x2.into(), y2.into()]);
        self.op("S", vec![]);
    }
    fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, fill: bool) {
        if fill && !self.print_background {
            return;
        }
        self.op(if fill { "g" } else { "G" }, vec![0.94.into()]);
        self.op("re", vec![x.into(), y.into(), w.into(), h.into()]);
        self.op(if fill { "f" } else { "S" }, vec![]);
    }
    fn link(&mut self, destination: &str) -> usize {
        let id = self.link_targets.len();
        self.link_targets.push(link_uri(destination));
        id
    }
    fn annotate(&mut self, target: usize, rect: [f32; 4]) -> Result<()> {
        if self.link_targets[target].is_none() {
            return Ok(());
        }
        let rect = [
            rect[0].max(0.),
            rect[1].max(0.),
            rect[2].min(self.layout.w),
            rect[3].min(self.layout.h),
        ];
        if rect[2] <= rect[0] || rect[3] <= rect[1] {
            return Ok(());
        }
        // Chromium emits a separate annotation for each styled text
        // fragment, as well as each line after wrapping.
        // Stay below the existing parsed-PDF object limit even before the
        // final output-size check; annotations are indirect PDF objects.
        ensure!(self.link_count < 8000, "PDF link annotation limit");
        self.link_count += 1;
        self.links.push(LinkAnnotation { target, rect });
        Ok(())
    }
    fn draw(&mut self, line: &Line, mut x: f32, y: f32, size: f32) -> Result<()> {
        for span in line {
            if span.text.is_empty() {
                continue;
            }
            let w = span
                .text
                .chars()
                .map(|c| span.style.width(c, size, &self.fonts))
                .sum::<f32>();
            if span.style.code {
                self.rect(x, y - size * 0.23, w, size * 1.12, true);
            }
            if span.style.link.is_some() {
                self.op("rg", vec![0.05.into(), 0.25.into(), 0.65.into()]);
            } else {
                self.op("g", vec![0.07.into()]);
            }
            self.op("BT", vec![]);
            self.op(
                "Tf",
                vec![
                    format!("F{}", span.style.font()).as_str().into(),
                    size.into(),
                ],
            );
            self.op(
                "Tm",
                vec![
                    1.into(),
                    0.into(),
                    (if span.style.unicode && span.style.italic {
                        0.20f32
                    } else {
                        0.
                    })
                    .into(),
                    1.into(),
                    x.into(),
                    y.into(),
                ],
            );
            let encoded = if span.style.unicode {
                Object::String(
                    self.fonts.encode(&span.text, span.style.bold),
                    lopdf::StringFormat::Hexadecimal,
                )
            } else {
                Object::string_literal(
                    span.text
                        .chars()
                        .map(|c| if c == '•' { 0x95 } else { c as u8 })
                        .collect::<Vec<_>>(),
                )
            };
            self.op("Tj", vec![encoded]);
            self.op("ET", vec![]);
            if span.style.strike {
                self.rule(x, y + size * 0.3, x + w, y + size * 0.3, 0.35);
            }
            if let Some(target) = span.style.link {
                self.rule(x, y - 1., x + w, y - 1., 0.4);
                self.annotate(target, [x, y - size * 0.25, x + w, y + size])?;
            }
            x += w;
        }
        Ok(())
    }
    fn image(&mut self, reference: &str, indent: f32, link: Option<usize>) -> Result<()> {
        let (name, pixels_w, pixels_h) = self.images.geometry(reference)?;
        let width = pixels_w as f32 * 0.75;
        let height = pixels_h as f32 * 0.75;
        let max_w = self.layout.w - self.layout.m[1] - self.layout.m[3] - indent;
        let max_h = self.layout.h - self.layout.m[0] - self.layout.m[2] - 3.5 * BASE;
        ensure!(max_w > 0. && max_h > 0., "PDF page too small for image");
        let ratio = (max_w / width).min(max_h / height).min(1.);
        let (w, h) = (width * ratio, height * ratio);
        self.room(h + 3.5 * BASE)?;
        self.y -= BASE + h;
        self.op("q", vec![]);
        self.op(
            "cm",
            vec![
                w.into(),
                0.into(),
                0.into(),
                h.into(),
                (self.layout.m[3] + indent).into(),
                self.y.into(),
            ],
        );
        self.op("Do", vec![Object::Name(name.into_bytes())]);
        self.op("Q", vec![]);
        if let Some(target) = link {
            let x = self.layout.m[3] + indent;
            self.annotate(target, [x, self.y, x + w, self.y + h])?;
        }
        // Standalone Markdown images occupy an HTML paragraph in the original.
        self.y -= 2.5 * BASE;
        Ok(())
    }
    fn block(
        &mut self,
        content: &mut Line,
        size: f32,
        indent: f32,
        after: f32,
        code: bool,
    ) -> Result<()> {
        if content.is_empty() {
            return Ok(());
        }
        let x = self.layout.m[3] + indent;
        let width = self.layout.w - self.layout.m[1] - x;
        ensure!(width >= 18., "Markdown nesting exceeds page width");
        let line_h = size * 1.6;
        for row in wrap(
            content,
            size,
            width - if code { 8. } else { 0. },
            &self.fonts,
        ) {
            self.room(line_h)?;
            if code {
                self.rect(x, self.y - line_h, width, line_h, true);
            }
            self.draw(
                &row,
                x + if code { 4. } else { 0. },
                self.y - size,
                line_h / 1.6,
            )?;
            self.y -= line_h;
        }
        self.y -= after;
        content.clear();
        Ok(())
    }
    fn table(&mut self, data: &mut Vec<(bool, Vec<Line>)>, align: &[Alignment]) -> Result<()> {
        let n = align.len();
        ensure!(
            (1..=16).contains(&n) && data.iter().all(|(_, r)| r.len() == n),
            "invalid Markdown table"
        );
        let available = self.layout.w - self.layout.m[1] - self.layout.m[3];
        ensure!(available >= 20. * n as f32, "table is too wide for page");
        // Like HTML's intrinsic table sizing, small tables only occupy their
        // natural width. Long columns share the available page width.
        let mut widths = vec![20_f32; n];
        for (_, row) in data.iter() {
            for (i, c) in row.iter().enumerate() {
                widths[i] = widths[i].max(line_width(c, BASE, &self.fonts) + 2. * BASE);
            }
        }
        let natural = widths.iter().sum::<f32>();
        if natural > available {
            let fraction = (available - 20. * n as f32) / (natural - 20. * n as f32);
            for w in &mut widths {
                *w = 20. + (*w - 20.) * fraction;
            }
        }
        for (row_index, (head, cells)) in data.iter().enumerate() {
            let rows: Vec<_> = cells
                .iter()
                .zip(&widths)
                .map(|(c, w)| wrap(c, BASE, *w - 2. * BASE + 0.02, &self.fonts))
                .collect();
            let h = rows.iter().map(Vec::len).max().unwrap_or(1) as f32 * BASE * 1.6 + BASE;
            self.room(h)?;
            let mut x = self.layout.m[3];
            for (i, lines) in rows.iter().enumerate() {
                let width = widths[i];
                if row_index % 2 == 1 && !*head {
                    self.rect(x, self.y - h, width, h, true);
                }
                self.rect(x, self.y - h, width, h, false);
                for (j, line) in lines.iter().enumerate() {
                    let w = line_width(line, BASE, &self.fonts);
                    let dx = match align[i] {
                        Alignment::Right => width - BASE - w,
                        Alignment::Center => (width - w) / 2.,
                        Alignment::None if *head => (width - w) / 2.,
                        _ => BASE,
                    };
                    self.draw(
                        line,
                        x + dx,
                        self.y - BASE * 1.5 - (j as f32) * BASE * 1.6,
                        BASE,
                    )?;
                }
                x += width;
            }
            self.y -= h;
        }
        data.clear();
        Ok(())
    }
}
#[cfg(test)]
pub(crate) fn generate(
    markdown: &str,
    options: &Value,
    inherited: Option<Layout>,
    insert: &Value,
) -> Result<Vec<u8>> {
    generate_with_assets(markdown, options, inherited, insert, &[])
}
pub(crate) fn generate_with_assets(
    markdown: &str,
    options: &Value,
    inherited: Option<Layout>,
    insert: &Value,
    assets: &[Vec<u8>],
) -> Result<Vec<u8>> {
    ensure!(markdown.len() <= 100_000, "PDF markdown input limit");
    // Do not evaluate scripts, stylesheets, or front matter. Unicode is
    // validated after Markdown parsing (including entity decoding).
    ensure!(
        markdown
            .chars()
            .all(|c| c == '\n' || c == '\r' || c == '\t' || !c.is_control()),
        "PDF input contains control characters"
    );
    let (markdown, options) = pdf_render_options::resolve(markdown, options, insert)?;
    let pdf = &options["pdf_options"];
    ensure!(
        options["as_html"].as_bool() != Some(true),
        "native PDF renderer does not output HTML"
    );
    ensure!(
        pdf["displayHeaderFooter"].as_bool() != Some(true),
        "PDF header/footer templates are not yet supported"
    );
    ensure!(
        pdf["outline"].as_bool() != Some(true),
        "PDF outlines are not yet supported"
    );
    for k in ["css", "stylesheet", "script", "marked_extensions"] {
        if let Some(v) = options.get(k) {
            ensure!(
                v.is_null() || v.as_str() == Some("") || v.as_array().is_some_and(Vec::is_empty),
                "PDF custom {k} not supported by native renderer"
            );
        }
    }
    let physical_layout = Layout::resolved(inherited, &options, &Value::Null)?;
    let scale = pdf_render_options::scale(pdf)?;
    let print_background = pdf_render_options::print_background(pdf)?;
    // Scale the logical content coordinates while keeping physical paper
    // dimensions and margins fixed, just as the original print renderer.
    let layout = Layout {
        w: physical_layout.w / scale,
        h: physical_layout.h / scale,
        m: physical_layout.m.map(|v| v / scale),
    };
    let parser_options = parser_options();
    let images = Images::prepare(markdown, assets)?;
    let mut chars = BTreeSet::new();
    let mut in_image = false;
    for e in Parser::new_ext(markdown, parser_options) {
        match e {
            Event::Start(Tag::Image { .. }) => {
                in_image = true;
                continue;
            }
            Event::End(TagEnd::Image) => {
                in_image = false;
                continue;
            }
            _ => {}
        }
        if in_image {
            continue;
        }
        if let Event::Text(t) | Event::Code(t) = e {
            ensure!(
                t.chars()
                    .all(|c| c == '\n' || c == '\r' || c == '\t' || !c.is_control()),
                "PDF text contains control characters"
            );
            if t.chars().any(needs_font) {
                chars.extend(t.chars().filter(|c| !matches!(c, '\n' | '\r' | '\t')));
                chars.insert(' ');
            }
        }
    }
    let mut r = Render::new(layout, Fonts::prepare(&chars)?, images, print_background);
    let mut row = Line::new();
    let mut style = Style::default();
    let mut size = BASE;
    let mut lists: Vec<Option<u64>> = vec![];
    let mut quote = 0usize;
    let mut code = false;
    let mut table: Option<Vec<Alignment>> = None;
    let mut cells = Vec::new();
    let mut table_data = Vec::new();
    let mut head = false;
    let mut strong_depth = 0usize;
    let mut emphasis_depth = 0usize;
    let mut heading = false;
    let indent = |lists: &Vec<Option<u64>>, quote: usize| (lists.len() * 14 + quote * 10) as f32;
    let mut in_image = false;
    for e in Parser::new_ext(markdown, parser_options) {
        if in_image {
            if matches!(e, Event::End(TagEnd::Image)) {
                in_image = false;
            }
            continue;
        }
        match e {
            Event::Start(Tag::Heading { level, .. }) => {
                r.block(&mut row, size, indent(&lists, quote), 4., code)?;
                size = match level as u8 {
                    1 => 16.5,
                    2 => 12.4,
                    3 => 10.,
                    _ => BASE,
                };
                style.bold = true;
                heading = true;
            }
            Event::End(TagEnd::Heading(_)) => {
                r.block(&mut row, size, indent(&lists, quote), 4., false)?;
                size = BASE;
                style.bold = false;
                heading = false;
            }
            Event::End(TagEnd::Paragraph) => {
                r.block(&mut row, size, indent(&lists, quote), BASE, false)?;
            }
            Event::Start(Tag::List(n)) => {
                r.block(&mut row, size, indent(&lists, quote), 2., code)?;
                lists.push(n);
                ensure!(lists.len() <= 8, "Markdown list nesting limit");
            }
            Event::End(TagEnd::List(_)) => {
                r.block(&mut row, size, indent(&lists, quote), 2., code)?;
                lists.pop();
            }
            Event::Start(Tag::Item) => {
                r.block(&mut row, size, indent(&lists, quote), 2., code)?;
                let marker = match lists.last_mut() {
                    Some(Some(n)) => {
                        let marker = format!("{}. ", *n);
                        *n = n.saturating_add(1);
                        marker
                    }
                    _ => "• ".to_string(),
                };
                push(&mut row, &marker, style);
            }
            Event::End(TagEnd::Item) => r.block(&mut row, size, indent(&lists, quote), 2., code)?,
            Event::Start(Tag::BlockQuote(_)) => {
                quote += 1;
                style.italic = true;
                ensure!(quote <= 8, "Markdown quote nesting limit");
            }
            Event::End(TagEnd::BlockQuote(_)) => {
                r.block(&mut row, size, indent(&lists, quote), 4., code)?;
                quote = quote.saturating_sub(1);
                style.italic = quote > 0;
            }
            Event::Start(Tag::CodeBlock(_)) => {
                r.block(&mut row, size, indent(&lists, quote), 4., false)?;
                code = true;
                style.code = true;
                size = BASE * 1.2;
            }
            Event::End(TagEnd::CodeBlock) => {
                r.block(&mut row, size, indent(&lists, quote), 4., true)?;
                code = false;
                style.code = false;
                size = BASE;
            }
            Event::Start(Tag::Strong) => {
                strong_depth += 1;
                style.bold = true;
            }
            Event::End(TagEnd::Strong) => {
                strong_depth = strong_depth.saturating_sub(1);
                style.bold = head || heading || strong_depth > 0;
            }
            Event::Start(Tag::Emphasis) => {
                emphasis_depth += 1;
                style.italic = true;
            }
            Event::End(TagEnd::Emphasis) => {
                emphasis_depth = emphasis_depth.saturating_sub(1);
                style.italic = quote > 0 || emphasis_depth > 0;
            }
            Event::Start(Tag::Strikethrough) => style.strike = true,
            Event::End(TagEnd::Strikethrough) => style.strike = false,
            Event::Start(Tag::Link { dest_url, .. }) => style.link = Some(r.link(&dest_url)),
            Event::End(TagEnd::Link) => style.link = None,
            Event::Start(Tag::Table(a)) => {
                r.block(&mut row, size, indent(&lists, quote), 4., false)?;
                table = Some(a);
            }
            Event::Start(Tag::TableHead) => {
                head = true;
                style.bold = true;
            }
            Event::End(TagEnd::TableCell) => cells.push(std::mem::take(&mut row)),
            Event::End(TagEnd::TableHead) | Event::End(TagEnd::TableRow) => {
                table_data.push((head, std::mem::take(&mut cells)));
                head = false;
                style.bold = false;
            }
            Event::End(TagEnd::Table) => {
                r.table(&mut table_data, &table.take().context("invalid table")?)?;
                r.y -= BASE;
            }
            Event::Text(t) => {
                push(
                    &mut row,
                    &t,
                    Style {
                        unicode: t.chars().any(needs_font),
                        ..style
                    },
                );
            }
            Event::Code(t) => push(
                &mut row,
                &t,
                Style {
                    code: true,
                    unicode: t.chars().any(needs_font),
                    ..style
                },
            ),
            Event::SoftBreak => push(&mut row, " ", style),
            Event::HardBreak => push(&mut row, "\n", style),
            Event::TaskListMarker(checked) => {
                push(&mut row, if checked { "[x] " } else { "[ ] " }, style)
            }
            Event::Rule => {
                r.block(&mut row, size, indent(&lists, quote), 4., code)?;
                r.room(8.)?;
                r.rule(layout.m[3], r.y - 4., layout.w - layout.m[1], r.y - 4., 0.7);
                r.y -= 8.;
            }
            Event::Html(h) | Event::InlineHtml(h) => {
                if h.trim() == "<div class=\"page-break\"></div>" {
                    r.block(&mut row, size, indent(&lists, quote), 4., code)?;
                    if !r.ops.is_empty() {
                        r.page()?;
                    }
                } else {
                    bail!("native PDF renderer does not execute raw HTML");
                }
            }
            Event::Start(Tag::Image { dest_url, .. }) => {
                ensure!(
                    table.is_none(),
                    "Markdown images inside tables are not supported yet"
                );
                r.block(&mut row, size, indent(&lists, quote), 0., code)?;
                r.image(&dest_url, indent(&lists, quote), style.link)?;
                in_image = true;
            }
            _ => {}
        }
    }
    r.block(&mut row, size, indent(&lists, quote), 0., code)?;
    if !r.ops.is_empty() || r.pages.is_empty() {
        r.page()?;
    }
    if let Some(indices) = pdf_render_options::ranges(pdf, r.pages.len())? {
        r.pages = std::mem::take(&mut r.pages)
            .into_iter()
            .enumerate()
            .filter_map(|(i, p)| indices.contains(&i).then_some(p))
            .collect();
        r.page_links = std::mem::take(&mut r.page_links)
            .into_iter()
            .enumerate()
            .filter_map(|(i, p)| indices.contains(&i).then_some(p))
            .collect();
        r.fonts.retain_selected(&r.pages)?;
    }
    let mut doc = Document::with_version(if chars.is_empty() { "1.5" } else { "1.6" });
    let root = doc.new_object_id();
    let mut fonts = Dictionary::new();
    for (i, base) in [
        "Helvetica",
        "Helvetica-Bold",
        "Helvetica-Oblique",
        "Helvetica-BoldOblique",
        "Courier",
    ]
    .iter()
    .enumerate()
    {
        let id=doc.add_object(dictionary!{"Type"=>"Font","Subtype"=>"Type1","BaseFont"=>*base,"Encoding"=>"WinAnsiEncoding"});
        fonts.set(format!("F{i}"), id);
    }
    r.fonts.install(&mut doc, &mut fonts)?;
    let xobjects = r.images.install(&mut doc, &r.pages)?;
    let resources = doc.add_object(dictionary! {"Font"=>fonts,"XObject"=>xobjects});
    let mut pages = vec![];
    for (mut operations, links) in r.pages.into_iter().zip(r.page_links) {
        if scale != 1. {
            operations.insert(
                0,
                Operation::new(
                    "cm",
                    vec![
                        scale.into(),
                        0.into(),
                        0.into(),
                        scale.into(),
                        0.into(),
                        0.into(),
                    ],
                ),
            );
            operations.insert(0, Operation::new("q", vec![]));
            operations.push(Operation::new("Q", vec![]));
        }
        let stream = doc.add_object(Stream::new(
            dictionary! {},
            Content { operations }.encode()?,
        ));
        let mut page =
            dictionary! {"Type"=>"Page","Parent"=>root,"Resources"=>resources,"Contents"=>stream};
        if !links.is_empty() {
            let mut annots = Vec::with_capacity(links.len());
            for link in links {
                let uri = r.link_targets[link.target]
                    .as_ref()
                    .context("missing PDF link target")?;
                let rect = link.rect.map(|v| Object::from(v * scale)).to_vec();
                let action = dictionary! {
                    "S"=>"URI",
                    "URI"=>Object::string_literal(uri.as_bytes().to_vec()),
                };
                annots.push(Object::Reference(doc.add_object(dictionary! {
                    "Type"=>"Annot",
                    "Subtype"=>"Link",
                    "Rect"=>rect,
                    "Border"=>vec![0.into(),0.into(),0.into()],
                    "F"=>4,
                    "A"=>action,
                })));
            }
            page.set("Annots", annots);
        }
        pages.push(Object::Reference(doc.add_object(page)));
    }
    doc.objects.insert(root,Object::Dictionary(dictionary!{"Type"=>"Pages","Kids"=>pages.clone(),"Count"=>pages.len() as i64,"MediaBox"=>vec![0.into(),0.into(),physical_layout.w.into(),physical_layout.h.into()]}));
    let catalog = doc.add_object(dictionary! {"Type"=>"Catalog","Pages"=>root});
    doc.trailer.set("Root", catalog);
    if let Some(title) = options["document_title"].as_str() {
        ensure!(
            title.len() <= 1024 && !title.chars().any(char::is_control),
            "unsupported PDF title"
        );
        let mut encoded = vec![0xfe, 0xff];
        for unit in title.encode_utf16() {
            encoded.extend(unit.to_be_bytes());
        }
        let info = doc.add_object(
            dictionary! {"Title"=>Object::String(encoded,lopdf::StringFormat::Hexadecimal)},
        );
        doc.trailer.set("Info", info);
    }
    doc.compress();
    let mut bytes = vec![];
    doc.save_to(&mut bytes)?;
    ensure!(
        bytes.len() <= 1024 * 1024,
        "PDF output exceeds preview limit"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn annotations(doc: &Document, page: u32) -> Vec<(String, [f32; 4])> {
        let page = doc.get_dictionary(doc.get_pages()[&page]).unwrap();
        let Ok(items) = page.get(b"Annots") else {
            return vec![];
        };
        items
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                let annotation = doc.get_dictionary(item.as_reference().unwrap()).unwrap();
                assert_eq!(
                    annotation.get(b"Subtype").unwrap().as_name().unwrap(),
                    b"Link"
                );
                let action = annotation.get(b"A").unwrap().as_dict().unwrap();
                assert_eq!(action.get(b"S").unwrap().as_name().unwrap(), b"URI");
                let uri = String::from_utf8(action.get(b"URI").unwrap().as_str().unwrap().to_vec())
                    .unwrap();
                let values = annotation.get(b"Rect").unwrap().as_array().unwrap();
                let mut rect = [0.; 4];
                for (i, v) in values.iter().enumerate() {
                    rect[i] = v.as_float().unwrap();
                }
                (uri, rect)
            })
            .collect()
    }
    #[test]
    fn plain_styled_and_wrapped_links_have_physical_hit_boxes() {
        let data = generate(
            "outside [alpha **bold** end](https://example.invalid/first) tail [two](mailto:demo@example.invalid)\n\n[wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide wide](https://example.invalid/wrapped)\n\n<div class=\"page-break\"></div>\n\n[page2](https://example.invalid/page2)",
            &json!({"pdf_options":{"format":null,"width":"3in","height":"4in","margin":{"left":"0.2in","right":"0.2in","top":"0.2in","bottom":"0.2in"},"scale":1.25}}),
            None,
            &Value::Null,
        )
        .unwrap();
        let doc = Document::load_mem(&data).unwrap();
        assert_eq!(doc.get_pages().len(), 2);
        let first = annotations(&doc, 1);
        assert_eq!(
            first.iter().filter(|(u, _)| u.ends_with("/first")).count(),
            3
        );
        let fragments: Vec<_> = first
            .iter()
            .filter(|(u, _)| u.ends_with("/first"))
            .collect();
        assert!(fragments.windows(2).all(|w| {
            (w[0].1[2] - w[1].1[0]).abs() < 0.02 && (w[0].1[1] - w[1].1[1]).abs() < 0.02
        }));
        assert_eq!(
            first
                .iter()
                .filter(|(u, _)| u.starts_with("mailto:"))
                .count(),
            1
        );
        let wrapped: Vec<_> = first
            .iter()
            .filter(|(u, _)| u.ends_with("/wrapped"))
            .collect();
        assert!(wrapped.len() >= 2);
        assert!(wrapped.windows(2).all(|w| w[0].1[1] > w[1].1[1]));
        for (_, a) in &first {
            assert!(
                a[0] >= 14.39 && a[2] <= 216.01 && a[1] >= 0. && a[3] <= 288.01,
                "{a:?}"
            );
            assert!(a[0] < a[2] && a[1] < a[3]);
        }
        // Compare the first hitbox with the independently decoded physical
        // text position. The surrounding unlinked words must not be clickable.
        let ops = Content::decode(&doc.get_page_content(doc.get_pages()[&1]).unwrap())
            .unwrap()
            .operations;
        let mut x = None;
        let mut found = false;
        for op in ops {
            if op.operator == "Tm" {
                x = Some(op.operands[4].as_float().unwrap() * 1.25);
            } else if op.operator == "Tj" {
                let text = op.operands[0].as_str().unwrap();
                if text.starts_with(b"alpha") {
                    assert!((x.unwrap() - first[0].1[0]).abs() < 0.02);
                    found = true;
                    break;
                }
            }
        }
        assert!(found && first[0].1[0] > 14.4);
        let second = annotations(&doc, 2);
        assert_eq!(second.len(), 1);
        assert!(second[0].0.ends_with("/page2"));
    }
    #[test]
    fn page_ranges_and_inert_destinations() {
        let data = generate(
            "[excluded](https://example.invalid/excluded)\n\n<div class=\"page-break\"></div>\n\n[kept](https://example.invalid/kept) [relative](next.html) [anchor](#part) [local](file:///etc/example) [active](javascript:demo)",
            &json!({"pdf_options":{"pageRanges":"2"}}),
            None,
            &Value::Null,
        )
        .unwrap();
        let doc = Document::load_mem(&data).unwrap();
        assert_eq!(doc.get_pages().len(), 1);
        let items = annotations(&doc, 1);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].0, "https://example.invalid/kept");
        let text = doc.extract_text(&[1]).unwrap();
        for word in ["kept", "relative", "anchor", "local", "active"] {
            assert!(text.contains(word));
        }
        assert!(!data.windows(b"/excluded".len()).any(|w| w == b"/excluded"));
        assert!(
            !data
                .windows(b"file:///etc/example".len())
                .any(|w| w == b"file:///etc/example")
        );
    }
    #[test]
    fn geometry_and_priority() {
        let a = Layout::resolved(None, &Value::Null, &Value::Null).unwrap();
        assert!((a.w - 595.28).abs() < 0.1);
        let b = Layout::resolved(
            Some(Layout {
                w: 500.,
                h: 700.,
                m: [72.; 4],
            }),
            &json!({"pdf_options":{"width":"6in","margin":{"left":"1in"}}}),
            &json!({"height":"8in"}),
        )
        .unwrap();
        assert_eq!((b.w, b.h, b.m), (432., 576., [0., 0., 0., 72.]));
        assert!(
            Layout::resolved(
                None,
                &json!({"pdf_options":{"margin":{"left":"100in"}}}),
                &Value::Null
            )
            .is_err()
        );
    }
    #[test]
    fn rich_markdown_and_safe_declines() {
        let data=generate("# Heading\n\n**Bold** and *italic* with `code`.\n\n| A | B |\n|---|---|\n| One | Two |",&Value::Null,None,&Value::Null).unwrap();
        let doc = Document::load_mem(&data).unwrap();
        let text = doc.extract_text(&[1]).unwrap();
        for s in ["Heading", "Bold", "italic", "code", "One", "Two"] {
            assert!(text.contains(s), "{text}");
        }
        for s in [
            "<script>alert(1)</script>",
            "![img](file:///etc/passwd)",
            "---\ncss: remote\n---\nText",
            "مرحبا",
        ] {
            assert!(generate(s, &Value::Null, None, &Value::Null).is_err());
        }
    }
    #[test]
    fn real_unicode_font_and_text() {
        let data = generate(
            "# 中文标题

你好 Rust，繁體字。**重点内容**，*斜体*。

别名：㶷𤈎，不不。

| 项目 | 内容 |
|---|---|
| 城市 | 深圳 |",
            &json!({"document_title":"中文文档"}),
            None,
            &Value::Null,
        );
        if std::env::var("AIC_TEST_CJK").as_deref() != Ok("1")
            && !std::path::Path::new("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc")
                .exists()
            && !std::path::Path::new("/usr/share/ai-commander/fonts/NotoSansCJKsc-Regular.otf")
                .exists()
        {
            assert!(data.is_err());
            return;
        }
        let bytes = data.unwrap();
        let doc = Document::load_mem(&bytes).unwrap();
        let text = doc.extract_text(&[1]).unwrap();
        for fragment in [
            "中文标题",
            "你好 Rust，繁體字。",
            "重点内容",
            "斜体",
            "㶷𤈎",
            "不不",
            "项目",
            "内容",
            "城市",
            "深圳",
        ] {
            assert!(text.contains(fragment), "{text}");
        }
        assert!(bytes.len() < 256 * 1024);
    }
    #[test]
    fn front_matter_scale_background_and_ranges() {
        let data=generate("---\npdf_options: {format: a5, scale: 1.25, printBackground: false, pageRanges: '2'}\n---\nExcluded\n\n<div class=\"page-break\"></div>\n\nSelected `code`.",&Value::Null,None,&Value::Null).unwrap();
        let doc = Document::load_mem(&data).unwrap();
        assert_eq!(doc.get_pages().len(), 1);
        assert!(doc.extract_text(&[1]).unwrap().contains("Selected"));
        assert!(!doc.extract_text(&[1]).unwrap().contains("Excluded"));
        let ops = Content::decode(&doc.get_page_content(doc.get_pages()[&1]).unwrap())
            .unwrap()
            .operations;
        assert!(
            ops.iter()
                .any(|o| o.operator == "cm" && o.operands[0].as_float().unwrap() == 1.25)
        );
        assert!(!ops.iter().any(|o| o.operator == "f"));
    }
    #[test]
    fn selected_unicode_pages_do_not_embed_excluded_codepoints() {
        if std::env::var("AIC_TEST_CJK").as_deref() != Ok("1") {
            return;
        }
        let data = generate(
            "公开\n\n<div class=\"page-break\"></div>\n\n私密",
            &json!({"pdf_options":{"pageRanges":"1"}}),
            None,
            &Value::Null,
        )
        .unwrap();
        let doc = Document::load_mem(&data).unwrap();
        assert_eq!(doc.extract_text(&[1]).unwrap().trim(), "公开");
        let maps: Vec<_> = doc
            .objects
            .values()
            .filter_map(|o| o.as_stream().ok())
            .filter_map(|s| s.get_plain_content().ok())
            .filter_map(|b| String::from_utf8(b).ok())
            .filter(|v| v.contains("beginbfchar"))
            .collect();
        assert_eq!(maps.len(), 1);
        assert!(maps[0].contains("516C"));
        assert!(!maps[0].contains("79C1"));
        assert!(!maps[0].contains("5BC6"));
    }
}
