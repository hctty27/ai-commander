//! One-page legacy equivalence experiment. No production callers.
//! Original behavior reference: lopdf 0.38.0 (MIT, Junfeng Liu 2016).
use super::lexer::{self, ValidatedContent};
use flate2::read::ZlibDecoder;
use lopdf::{
    Document, Encoding, Error, Object, ObjectId, Result, Stream,
    content::{Content, Operation},
};
use std::{
    collections::BTreeMap,
    io::{ErrorKind, Read},
};

const PAGE_BYTES: usize = 16 * 1024;
const PAGE_OPS: usize = 1024;
const PAGE_STREAMS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransportKind {
    Raw,
    SingleFlate,
    LegacyOnly,
}

#[derive(Debug)]
pub(super) struct Transport {
    pub(super) bytes: Vec<u8>,
    pub(super) strict: bool,
    pub(super) kind: TransportKind,
    pub(super) decoder_calls: u32,
    pub(super) consumed: Option<u64>,
    pub(super) produced: Option<u64>,
    pub(super) read_error: Option<ErrorKind>,
}
pub(super) fn read_transport(stream: &Stream) -> Transport {
    let raw = &stream.content;
    if stream.dict.get(b"Filter").is_err() {
        return Transport {
            bytes: raw.clone(),
            strict: stream.dict.get(b"DecodeParms").is_err(),
            kind: TransportKind::Raw,
            decoder_calls: 0,
            consumed: None,
            produced: None,
            read_error: None,
        };
    }
    if stream.dict.get(b"DecodeParms").is_err()
        && stream
            .filters()
            .is_ok_and(|f| f.as_slice() == [b"FlateDecode"])
    {
        // Exact locked legacy allocation/read sequence. read_to_end errors may
        // have delivered partial bytes; retain them without a retry. The legacy
        // worker, not the layout limit, owns its existing decoding resource policy.
        let mut bytes = Vec::with_capacity(raw.len() * 2);
        let mut decoder = ZlibDecoder::new(raw.as_slice());
        let result = if raw.is_empty() {
            Ok(0)
        } else {
            decoder.read_to_end(&mut bytes)
        };
        let consumed = decoder.total_in();
        let produced = decoder.total_out();
        let strict = !raw.is_empty()
            && result.is_ok()
            && consumed == raw.len() as u64
            && produced == bytes.len() as u64;
        return Transport {
            bytes,
            strict,
            kind: TransportKind::SingleFlate,
            decoder_calls: u32::from(!raw.is_empty()),
            consumed: Some(consumed),
            produced: Some(produced),
            read_error: result.err().map(|e| e.kind()),
        };
    }
    let bytes = stream
        .decompressed_content()
        .unwrap_or_else(|_| raw.clone());
    Transport {
        bytes,
        strict: false,
        kind: TransportKind::LegacyOnly,
        decoder_calls: 1,
        consumed: None,
        produced: None,
        read_error: None,
    }
}
pub(super) fn is_pdf_space(c: u8) -> bool {
    matches!(c, 0 | 9 | 10 | 12 | 13 | 32)
}

#[derive(Default, Debug)]
pub(super) struct ReadStats {
    pub(super) font_lookups: u32,
    pub(super) font_encodings: u32,
    pub(super) content_reads: u32,
    pub(super) content_decodes: u32,
    pub(super) stream_occurrences: usize,
    pub(super) decoder_calls: u32,
    pub(super) decoded_bytes: usize,
    pub(super) operations: usize,
    pub(super) strict_transport: bool,
    pub(super) glue: bool,
}
#[derive(Debug)]
pub(super) struct LegacyPage {
    pub(super) plain: Result<String>,
    pub(super) candidate: Option<ValidatedContent>,
    pub(super) rejection: Option<&'static str>,
    pub(super) stats: ReadStats,
}

fn read_page_bytes(doc: &Document, id: ObjectId, c: &mut ReadStats) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut strict = true;
    let mut glue = false;
    for sid in doc.get_page_contents(id) {
        c.stream_occurrences += 1;
        if let Ok(s) = doc.get_object(sid).and_then(Object::as_stream) {
            let t = read_transport(s);
            strict &= t.strict;
            c.decoder_calls += t.decoder_calls;
            if bytes
                .last()
                .zip(t.bytes.first())
                .is_some_and(|(a, b)| !is_pdf_space(*a) && !is_pdf_space(*b))
            {
                glue = true;
            }
            bytes.extend_from_slice(&t.bytes);
        } else {
            strict = false;
        }
    }
    c.strict_transport = strict;
    c.glue = glue;
    bytes
}

fn first_error(slot: &mut Option<Error>, err: Error) {
    if slot.is_none() {
        *slot = Some(err)
    }
}

fn visit_operands(mut values: &[Object], encoding: &Encoding<'_>, buf: &mut String) -> Result<()> {
    let mut pending: Vec<&[Object]> = Vec::new();
    loop {
        if let Some((head, tail)) = values.split_first() {
            values = tail;
            match head {
                Object::String(raw, _) => buf.push_str(&Document::decode_text(encoding, raw)?),
                Object::Array(a) => {
                    pending.push(values);
                    values = a;
                }
                Object::Integer(k) if *k < -100 => buf.push(' '),
                _ => {}
            }
        } else if let Some(parent) = pending.pop() {
            buf.push(' ');
            values = parent;
        } else {
            return Ok(());
        }
    }
}

fn read_inner(
    doc: &Document,
    id: ObjectId,
    want_candidate: bool,
    c: &mut ReadStats,
    rejection: &mut Option<&'static str>,
) -> Result<(String, Option<ValidatedContent>)> {
    c.font_lookups += 1;
    let fonts = doc.get_page_fonts(id)?;
    let mut enc = BTreeMap::new();
    let mut error = None;
    for (key, font) in fonts {
        c.font_encodings += 1;
        match font.get_font_encoding(doc) {
            Ok(v) => {
                enc.insert(key, v);
            }
            Err(e) => first_error(&mut error, e),
        }
    }
    c.content_reads += 1;
    let bytes = read_page_bytes(doc, id, c);
    c.decoded_bytes = bytes.len();
    c.content_decodes += 1;
    let content = Content::decode(&bytes)?;
    c.operations = content.operations.len();
    let mut current = None;
    let (mut plain, mut chunk) = (String::new(), String::new());
    let mut candidate_ok = want_candidate
        && c.strict_transport
        && !c.glue
        && c.stream_occurrences <= PAGE_STREAMS
        && bytes.len() <= PAGE_BYTES
        && c.operations <= PAGE_OPS;
    for Operation { operator, operands } in &content.operations {
        match operator.as_str() {
            "Tf" => {
                let op = operands
                    .first()
                    .ok_or_else(|| Error::Syntax("missing font operand".to_owned()))?;
                current = match op.as_name() {
                    Ok(name) => enc.get(name),
                    Err(e) => {
                        first_error(&mut error, e);
                        None
                    }
                };
                if !chunk.is_empty() {
                    plain.push_str(&chunk);
                    chunk.clear();
                }
            }
            "Tj" | "TJ" => {
                if let Some(encoding) = current {
                    if let Err(e) = visit_operands(operands, encoding, &mut chunk) {
                        first_error(&mut error, e)
                    }
                } else {
                    candidate_ok = false
                }
            }
            "ET" => {
                if !chunk.ends_with('\n') {
                    chunk.push('\n')
                }
            }
            "BT" | "Tm" | "q" | "Q" => {}
            _ => candidate_ok = false,
        }
    }
    if let Some(e) = error {
        return Err(e);
    }
    plain.push_str(&chunk);
    let candidate = if candidate_ok {
        match lexer::validate(&bytes, content.operations, &enc) {
            Ok(v) => Some(v),
            Err(e) => {
                *rejection = Some(e);
                None
            }
        }
    } else {
        *rejection = Some("scope, transport, or lexical preflight");
        None
    };
    Ok((plain, candidate))
}

pub(super) fn read_page(doc: &Document, id: ObjectId, want_candidate: bool) -> LegacyPage {
    let mut stats = ReadStats::default();
    let mut rejection = None;
    match read_inner(doc, id, want_candidate, &mut stats, &mut rejection) {
        Ok((text, candidate)) => LegacyPage {
            plain: Ok(text),
            candidate,
            stats,
            rejection,
        },
        Err(e) => LegacyPage {
            plain: Err(e),
            candidate: None,
            stats,
            rejection: Some("legacy error"),
        },
    }
}
