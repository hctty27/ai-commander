use super::legacy::is_pdf_space;
use lopdf::{Encoding, Object, content::Operation};
use std::collections::BTreeMap;
// Independent bounded, full-consumption lexical comparison against existing
// parsed Operations. No PDF AST construction, no decoding/dispatch.
use lopdf::StringFormat;
#[derive(Debug)]
struct Lex<'a> {
    data: &'a [u8],
    pos: usize,
    tokens: usize,
    glyphs: usize,
}
type L<T> = std::result::Result<T, &'static str>;
impl<'a> Lex<'a> {
    fn ws(&mut self) {
        while self.data.get(self.pos).is_some_and(|c| is_pdf_space(*c)) {
            self.pos += 1;
        }
    }
    fn token(&mut self) -> L<()> {
        self.tokens += 1;
        if self.tokens > 8192 {
            Err("token cap")
        } else {
            Ok(())
        }
    }
    fn expect(&mut self, c: u8) -> L<()> {
        self.ws();
        if self.data.get(self.pos) == Some(&c) {
            self.pos += 1;
            self.token()
        } else {
            Err("delimiter mismatch")
        }
    }
    fn delimiter(c: u8) -> bool {
        is_pdf_space(c)
            || matches!(
                c,
                b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
            )
    }
    fn bare(&mut self) -> L<&'a [u8]> {
        self.ws();
        let start = self.pos;
        while self
            .data
            .get(self.pos)
            .is_some_and(|c| !Self::delimiter(*c))
        {
            self.pos += 1;
            if self.pos - start > 64 {
                return Err("token length cap");
            }
        }
        if self.pos == start {
            return Err("missing or unsupported token");
        }
        self.token()?;
        Ok(&self.data[start..self.pos])
    }
    fn name(&mut self, v: &Object) -> L<()> {
        let Object::Name(expected) = v else {
            return Err("font name object");
        };
        self.expect(b'/')?;
        // No whitespace between slash and its name.
        if self.data.get(self.pos).is_none_or(|c| Self::delimiter(*c)) {
            return Err("empty or detached font name");
        }
        let name = self.bare()?;
        if !name
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            || name != expected
        {
            return Err("font name mismatch");
        }
        Ok(())
    }
    fn number(&mut self, v: &Object) -> L<f64> {
        let raw = self.bare()?;
        if raw.len() > 24 {
            return Err("number token cap");
        }
        let mut dot = false;
        let mut digits = 0usize;
        for (i, c) in raw.iter().enumerate() {
            if c.is_ascii_digit() {
                digits += 1;
            } else if *c == b'.' && !dot {
                dot = true;
            } else if i == 0 && matches!(c, b'+' | b'-') {
            } else {
                return Err("number grammar");
            }
        }
        if digits == 0 {
            return Err("number digits");
        }
        let text = std::str::from_utf8(raw).map_err(|_| "number UTF8")?;
        let parsed = if dot {
            let Object::Real(expected) = v else {
                return Err("number object type");
            };
            let actual = text.parse::<f32>().map_err(|_| "real parse")?;
            if actual.to_bits() != expected.to_bits() {
                return Err("real mismatch");
            }
            actual as f64
        } else {
            let Object::Integer(expected) = v else {
                return Err("integer object type");
            };
            let actual = text.parse::<i64>().map_err(|_| "integer parse")?;
            if actual != *expected {
                return Err("integer mismatch");
            }
            if !(-3400..=3400).contains(&actual) {
                return Err("integer cap");
            }
            actual as f64
        };
        if !parsed.is_finite() || !(-3400.0..=3400.0).contains(&parsed) {
            return Err("numeric range");
        }
        Ok(parsed)
    }
    fn nibble(c: u8) -> L<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("hex digit"),
        }
    }
    fn hex(&mut self, v: &Object) -> L<()> {
        let Object::String(expected, StringFormat::Hexadecimal) = v else {
            return Err("hex object type");
        };
        if expected.len() % 2 != 0 {
            return Err("CID16 length");
        }
        self.glyphs = self
            .glyphs
            .checked_add(expected.len() / 2)
            .ok_or("glyph overflow")?;
        if self.glyphs > 4096 {
            return Err("glyph cap");
        }
        self.expect(b'<')?;
        for &byte in expected {
            let a = *self.data.get(self.pos).ok_or("hex incomplete")?;
            let b = *self.data.get(self.pos + 1).ok_or("hex incomplete")?;
            if (Self::nibble(a)? << 4) | Self::nibble(b)? != byte {
                return Err("hex operand mismatch");
            }
            self.pos += 2;
        }
        // Delimiter must immediately follow expected bytes: don't accept a
        // padded odd nibble or ignored whitespace; no second allocation.
        if self.data.get(self.pos) != Some(&b'>') {
            return Err("hex length or suffix");
        }
        self.pos += 1;
        self.token()
    }
    fn tj_array(&mut self, v: &Object) -> L<()> {
        let Object::Array(a) = v else {
            return Err("TJ array object");
        };
        if a.len() > 128 {
            return Err("array cap");
        }
        self.expect(b'[')?;
        for item in a {
            match item {
                Object::String(_, StringFormat::Hexadecimal) => self.hex(item)?,
                Object::Integer(_) | Object::Real(_) => {
                    self.number(item)?;
                }
                _ => return Err("TJ child grammar"),
            }
        }
        self.expect(b']')
    }
    fn op_token(&mut self, op: &str) -> L<()> {
        if self.bare()? == op.as_bytes() {
            Ok(())
        } else {
            Err("operator mismatch")
        }
    }
}
fn consume_all(
    bytes: &[u8],
    ops: &[Operation],
    known: &BTreeMap<Vec<u8>, Encoding<'_>>,
) -> L<(usize, usize, usize)> {
    if bytes.len() > 16 * 1024 || ops.len() > 1024 {
        return Err("page byte/op cap");
    }
    let mut l = Lex {
        data: bytes,
        pos: 0,
        tokens: 0,
        glyphs: 0,
    };
    let (mut in_text, mut have_font, mut have_matrix) = (false, false, false);
    let mut depth = 0usize;
    for op in ops {
        let a = &op.operands;
        match op.operator.as_str() {
            "q" if !in_text && a.is_empty() => {
                depth += 1;
                if depth > 8 {
                    return Err("q depth");
                }
            }
            "Q" if !in_text && a.is_empty() => {
                if depth == 0 {
                    return Err("Q underflow");
                }
                depth -= 1;
            }
            "BT" if !in_text && a.is_empty() => {
                in_text = true;
                have_font = false;
                have_matrix = false;
            }
            "ET" if in_text && a.is_empty() => {
                in_text = false;
            }
            "Tf" if in_text && a.len() == 2 => {
                l.name(&a[0])?;
                if !known.contains_key(a[0].as_name().map_err(|_| "font name object")?) {
                    return Err("unresolved font");
                }
                if l.number(&a[1])? <= 0.0 {
                    return Err("font size");
                }
                have_font = true;
            }
            "Tm" if in_text && a.len() == 6 => {
                for v in a {
                    l.number(v)?;
                }
                have_matrix = true;
            }
            "Tj" if in_text && have_font && have_matrix && a.len() == 1 => l.hex(&a[0])?,
            "TJ" if in_text && have_font && have_matrix && a.len() == 1 => l.tj_array(&a[0])?,
            _ => return Err("operator arity/order/grammar"),
        }
        l.op_token(&op.operator)?;
    }
    l.ws();
    if l.pos != bytes.len() {
        return Err("unconsumed suffix");
    }
    if depth != 0 || in_text {
        return Err("unbalanced operators");
    }
    Ok((l.pos, l.tokens, l.glyphs))
}

#[derive(Debug)]
pub(super) struct ValidatedContent {
    pub(super) operations: Vec<Operation>,
    pub(super) bytes: usize,
    pub(super) tokens: usize,
    pub(super) glyphs: usize,
}
pub(super) fn validate(
    bytes: &[u8],
    operations: Vec<Operation>,
    known: &BTreeMap<Vec<u8>, Encoding<'_>>,
) -> L<ValidatedContent> {
    let (consumed, tokens, glyphs) = consume_all(bytes, &operations, known)?;
    Ok(ValidatedContent {
        operations,
        bytes: consumed,
        tokens,
        glyphs,
    })
}
