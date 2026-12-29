// Safe front matter subset for native PDF rendering. YAML is consumed as
// parser events, without alias expansion, tag dispatch or external loaders.
// Only the final merged data is passed to the native layout code.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use yaml_rust2::{
    Yaml,
    parser::{Event, Parser},
    scanner::TScalarStyle,
};

const MAX_HEADER: usize = 16 * 1024;
const MAX_OPTIONS: usize = 32 * 1024;
const MAX_DEPTH: usize = 12;
const MAX_NODES: usize = 512;

fn scalar(text: String, style: TScalarStyle) -> Result<Value> {
    if style != TScalarStyle::Plain {
        return Ok(Value::String(text));
    }
    Ok(match Yaml::from_str(&text) {
        Yaml::Null => Value::Null,
        Yaml::Boolean(v) => Value::Bool(v),
        Yaml::Integer(v) => Value::from(v),
        Yaml::Real(v) => Value::Number(
            serde_json::Number::from_f64(
                v.parse::<f64>()
                    .context("non-finite or unsupported YAML number")?,
            )
            .context("non-finite YAML number")?,
        ),
        _ => Value::String(text),
    })
}
fn yaml_value<'a>(
    p: &mut Parser<std::str::Chars<'a>>,
    event: Event,
    depth: usize,
    nodes: &mut usize,
) -> Result<Value> {
    *nodes += 1;
    ensure!(
        depth <= MAX_DEPTH && *nodes <= MAX_NODES,
        "PDF front matter nesting or node limit"
    );
    let next = |p: &mut Parser<std::str::Chars<'a>>| {
        p.next_token()
            .map(|v| v.0)
            .map_err(|e| anyhow::anyhow!("invalid PDF front matter YAML: {e}"))
    };
    match event {
        Event::Scalar(text, style, anchor, tag) => {
            ensure!(
                anchor == 0 && tag.is_none(),
                "PDF front matter YAML anchors and tags are not supported"
            );
            scalar(text, style)
        }
        Event::MappingStart(anchor, tag) => {
            ensure!(
                anchor == 0 && tag.is_none(),
                "PDF front matter YAML anchors and tags are not supported"
            );
            let mut object = Map::new();
            loop {
                let e = next(p)?;
                if e == Event::MappingEnd {
                    break;
                }
                let key = match e {
                    Event::Scalar(text, _, 0, None) => text,
                    _ => bail!("PDF front matter requires plain string mapping keys"),
                };
                *nodes += 1;
                ensure!(*nodes <= MAX_NODES, "PDF front matter node limit");
                ensure!(
                    !matches!(
                        key.as_str(),
                        "<<" | "__proto__" | "constructor" | "prototype"
                    ),
                    "PDF front matter merge or prototype key refused"
                );
                ensure!(!object.contains_key(&key), "duplicate PDF front matter key");
                let event = next(p)?;
                let v = yaml_value(p, event, depth + 1, nodes)?;
                object.insert(key, v);
            }
            Ok(Value::Object(object))
        }
        Event::SequenceStart(anchor, tag) => {
            ensure!(
                anchor == 0 && tag.is_none(),
                "PDF front matter YAML anchors and tags are not supported"
            );
            let mut list = Vec::new();
            loop {
                let e = next(p)?;
                if e == Event::SequenceEnd {
                    break;
                }
                list.push(yaml_value(p, e, depth + 1, nodes)?);
            }
            Ok(Value::Array(list))
        }
        Event::Alias(_) => bail!("PDF front matter YAML aliases are not supported"),
        _ => bail!("invalid PDF front matter YAML node"),
    }
}
fn parse_yaml(header: &str) -> Result<Value> {
    let mut p = Parser::new_from_str(header);
    let next = |p: &mut Parser<std::str::Chars<'_>>| {
        p.next_token()
            .map(|v| v.0)
            .map_err(|e| anyhow::anyhow!("invalid PDF front matter YAML: {e}"))
    };
    ensure!(next(&mut p)? == Event::StreamStart, "invalid YAML stream");
    let event = next(&mut p)?;
    if event == Event::StreamEnd {
        return Ok(Value::Object(Map::new()));
    }
    ensure!(event == Event::DocumentStart, "invalid YAML document");
    let e = next(&mut p)?;
    let result = yaml_value(&mut p, e, 0, &mut 0)?;
    ensure!(
        next(&mut p)? == Event::DocumentEnd && next(&mut p)? == Event::StreamEnd,
        "PDF front matter must contain only one document"
    );
    Ok(result)
}
fn check_json(v: &Value, depth: usize, nodes: &mut usize) -> Result<()> {
    *nodes += 1;
    ensure!(
        depth <= MAX_DEPTH && *nodes <= MAX_NODES,
        "PDF render options nesting or node limit"
    );
    match v {
        Value::Object(map) => {
            for (key, value) in map {
                ensure!(
                    !matches!(
                        key.as_str(),
                        "<<" | "__proto__" | "constructor" | "prototype"
                    ),
                    "PDF render options merge or prototype key refused"
                );
                check_json(value, depth + 1, nodes)?;
            }
        }
        Value::Array(list) => {
            for item in list {
                check_json(item, depth + 1, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn object(v: &Value) -> Result<Map<String, Value>> {
    if v.is_null() {
        Ok(Map::new())
    } else {
        v.as_object()
            .cloned()
            .context("PDF render options must be an object")
    }
}
fn split_markdown<'a>(markdown: &'a str, default_lang: &str) -> Result<(&'a str, Value)> {
    let markdown = markdown.strip_prefix('\u{feff}').unwrap_or(markdown);
    let Some((opening, rest)) = markdown.split_once('\n') else {
        return Ok((markdown, Value::Null));
    };
    let opening = opening.trim_end_matches('\r').trim_end();
    if !opening.starts_with("---") || opening.starts_with("----") {
        return Ok((markdown, Value::Null));
    }
    let suffix = opening[3..].trim();
    // Only data engines. The original Javascript engine is disabled; never
    // invoke user-selected engines, even when specified via caller options.
    let lang = if suffix.is_empty() {
        default_lang
    } else {
        suffix
    };
    ensure!(
        matches!(lang, "yaml" | "yml" | "json"),
        "unsupported or executable PDF front matter language"
    );
    let mut end = None;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        let trim = line.trim_end_matches(['\r', '\n']).trim_end();
        if trim == "---" {
            end = Some((offset, offset + line.len()));
            break;
        }
        offset += line.len();
        ensure!(offset <= MAX_HEADER, "PDF front matter input limit");
    }
    // gray-matter recognizes a delimiter at the beginning and treats the
    // remainder as the header if no closer is present.
    let (header, body) = if let Some((a, b)) = end {
        (&rest[..a], &rest[b..])
    } else {
        (rest, "")
    };
    ensure!(header.len() <= MAX_HEADER, "PDF front matter input limit");
    let result = if lang == "json" {
        if header.trim().is_empty() {
            Value::Null
        } else {
            let parsed: Value =
                serde_json::from_str(header).context("invalid PDF front matter JSON")?;
            check_json(&parsed, 0, &mut 0)?; // YAML events also reject duplicates/merge keys, while JSON enforces syntax.
            let _ = parse_yaml(header)?;
            parsed
        }
    } else {
        parse_yaml(header)?
    };
    // Original merges only mappings; other front matter data is not options.
    Ok((
        body,
        if result.is_object() {
            result
        } else {
            Value::Null
        },
    ))
}
pub(crate) fn resolve<'a>(
    markdown: &'a str,
    options: &Value,
    insert: &Value,
) -> Result<(&'a str, Value)> {
    ensure!(
        serde_json::to_vec(options)?.len() <= MAX_OPTIONS
            && serde_json::to_vec(insert)?.len() <= MAX_OPTIONS,
        "PDF render options byte limit"
    );
    check_json(options, 0, &mut 0)?;
    check_json(insert, 0, &mut 0)?;
    let mut merged = object(options)?;
    let mut pdf = object(merged.get("pdf_options").unwrap_or(&Value::Null))?;
    pdf.extend(object(insert)?);
    // Match gray-matter language selection for plain YAML or JSON, and
    // explicitly refuse arbitrary delimiters, engines, and callback behavior.
    let gm = object(merged.get("gray_matter_options").unwrap_or(&Value::Null))?;
    ensure!(
        gm.keys().all(|k| k == "language"),
        "unsupported PDF gray_matter_options"
    );
    let lang = gm.get("language").and_then(Value::as_str).unwrap_or("yaml");
    ensure!(
        matches!(lang, "yaml" | "yml" | "json"),
        "unsupported or executable PDF front matter language"
    );
    let (body, front) = split_markdown(markdown, lang)?;
    let mut f = object(&front)?;
    if let Some(front_pdf) = f.remove("pdf_options") {
        pdf.extend(object(&front_pdf)?);
    }
    merged.extend(f);
    // The original strips these after the merge. Native rendering has no
    // subprocess or destination of its own; output stays in the caller's
    // already validated file; never pass launch options to another process.
    for k in ["dest", "devtools", "launch_options", "gray_matter_options"] {
        merged.remove(k);
    }
    pdf.remove("path");
    merged.insert("pdf_options".into(), Value::Object(pdf));
    Ok((body, Value::Object(merged)))
}
pub(crate) fn scale(pdf: &Value) -> Result<f32> {
    let v = &pdf["scale"];
    if v.is_null() {
        return Ok(1.);
    }
    let n = v.as_f64().context("PDF scale must be numeric")?;
    ensure!(
        (0.1..=2.).contains(&n),
        "PDF scale must be between 0.1 and 2"
    );
    Ok(n as f32)
}
pub(crate) fn print_background(pdf: &Value) -> Result<bool> {
    let v = &pdf["printBackground"];
    if v.is_null() {
        return Ok(true);
    }
    v.as_bool().context("PDF printBackground must be boolean")
}
pub(crate) fn ranges(pdf: &Value, total: usize) -> Result<Option<BTreeSet<usize>>> {
    let v = &pdf["pageRanges"];
    if v.is_null() {
        return Ok(None);
    }
    let s = v.as_str().context("PDF pageRanges must be string")?.trim();
    if s.is_empty() {
        return Ok(None);
    }
    ensure!(s.len() <= 1024, "PDF pageRanges input limit");
    let number = |s: &str| -> Result<usize> {
        ensure!(
            !s.is_empty() && s.bytes().all(|v| v.is_ascii_digit()),
            "invalid PDF page range"
        );
        let n = s.parse::<usize>().context("invalid PDF page range")?;
        ensure!(n > 0, "PDF page ranges are one-based");
        Ok(n)
    };
    let mut selected = BTreeSet::new();
    for part in s.split(',') {
        let (start, end) = if let Some((a, b)) = part.trim().split_once('-') {
            let a = a.trim();
            let b = b.trim();
            ensure!(!a.is_empty() || !b.is_empty(), "invalid PDF page range");
            let start = if a.is_empty() { 1 } else { number(a)? };
            let end = if b.is_empty() {
                total.max(start)
            } else {
                number(b)?
            };
            ensure!(start <= end, "invalid reversed PDF page range");
            (start, end)
        } else {
            let i = number(part.trim())?;
            (i, i)
        };
        if start <= total {
            selected.extend((start - 1)..end.min(total));
        }
    }
    ensure!(!selected.is_empty(), "PDF page ranges select no pages");
    Ok(Some(selected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn precedence_and_limits() {
        let (body,options)=resolve("---\ndocument_title: 'front title'\npdf_options:\n  format: a5\n  margin: {left: 10mm}\n  scale: 0.9\n  path: /etc/passwd\nlaunch_options:\n  executablePath: /bin/false\ndest: invalid\n---\n# Body",&json!({"document_title":"call","pdf_options":{"format":"letter","landscape":true,"margin":{"top":"1in"}}}),&json!({"format":"legal","scale":1.1})).unwrap();
        assert_eq!(body, "# Body");
        assert_eq!(
            options,
            json!({"document_title":"front title","pdf_options":{"format":"a5","landscape":true,"margin":{"left":"10mm"},"scale":0.9}})
        );
        for x in [
            "---js\nalert(1)\n---\nbody",
            "---\nfoo: &a 1\nbar: *a\n---\nbody",
            "---\nfoo: !include /etc/passwd\n---\nbody",
            "---\nx: 1\nx: 2\n---\nbody",
            "---\n<<: x\n---\nbody",
        ] {
            assert!(resolve(x, &Value::Null, &Value::Null).is_err(), "{x}");
        }
        let excessive = format!("---\nfoo: {}0{}\n---\nbody", "[".repeat(20), "]".repeat(20));
        assert!(resolve(&excessive, &Value::Null, &Value::Null).is_err());
        let (body, o) = resolve(
            "---json\n{\"pdf_options\":{\"format\":\"a6\"}}\n---\ntext",
            &Value::Null,
            &Value::Null,
        )
        .unwrap();
        assert_eq!(body, "text");
        assert_eq!(o["pdf_options"]["format"], "a6");
        assert_eq!(
            ranges(&json!({"pageRanges":"3,1-2,2,999"}), 4)
                .unwrap()
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert!(ranges(&json!({"pageRanges":"99"}), 3).is_err());
        assert!(ranges(&json!({"pageRanges":"3-1"}), 3).is_err());
    }
}
