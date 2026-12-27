// Text-edit behavior based on DesktopCommanderMCP v0.3.9 (MIT),
// src/tools/edit.ts, fuzzySearchCore.ts and utils/lineEndingHandler.ts.
// Its frozen license is in docs/upstream/LICENSE-local.
use anyhow::{Result, bail, ensure};

pub(crate) fn plan(
    text: &str,
    search: &str,
    replacement: &str,
    expected: u64,
    max_bytes: usize,
) -> Result<(String, String)> {
    ensure!(!search.is_empty(), "Empty search strings are not allowed.");
    ensure!(expected > 0, "expected_replacements must be positive");
    let ending = match text.bytes().position(|b| b == b'\r' || b == b'\n') {
        Some(i) if text.as_bytes()[i] == b'\r' => {
            if text.as_bytes().get(i + 1) == Some(&b'\n') {
                "\r\n"
            } else {
                "\r"
            }
        }
        _ => {
            if cfg!(windows) && !text.contains('\n') {
                "\r\n"
            } else {
                "\n"
            }
        }
    };
    let normalize = |s: &str| {
        s.replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', ending)
    };
    let old = normalize(search);
    let new = normalize(replacement);
    let count = text.matches(&old).count();
    if count == 0 {
        // Original fuzzy suggestions are diagnostic only. Never apply a fuzzy edit.
        // Keep bounded CPU and response size even for large adversarial inputs.
        if search.len() > 4096 {
            bail!(
                "Exact match not found; search is too large for bounded fuzzy matching. No changes made."
            );
        }
        let t: Vec<u16> = text.encode_utf16().collect();
        let q: Vec<u16> = search.encode_utf16().collect();
        let mut budget = 12_000_000usize;
        let Some((start, end, d)) = closest(&t, &q, &mut budget) else {
            bail!(
                "Exact match not found; fuzzy matching exceeded the work limit. No changes made."
            );
        };
        let found = &t[start..end];
        let similarity = 1.0 - d as f64 / q.len().max(found.len()) as f64;
        let percent = (similarity * 100.0).round() as u64;
        if similarity >= 0.7 {
            bail!(
                "Exact match not found, but found a similar text with {percent}% similarity:\n\nDifferences:\n{}\n\nTo replace this text, use the exact text found in the file. No changes made.",
                diff(&q, found)
            );
        }
        bail!(
            "Search content not found. The closest match was \"{}\" with only {percent}% similarity, which is below the 70% threshold. No changes made.",
            String::from_utf16_lossy(&found[..found.len().min(4096)])
        );
    }
    ensure!(
        count as u64 == expected,
        "Expected {expected} occurrences but found {count}. Set expected_replacements to {count} to replace all, or add surrounding lines to make the search unique. No changes made."
    );
    let size = text
        .len()
        .checked_sub(old.len() * count)
        .and_then(|n| new.len().checked_mul(count).and_then(|m| n.checked_add(m)));
    ensure!(
        size.is_some_and(|n| n <= max_bytes),
        "edited file exceeds size limit"
    );
    let first = text.find(&old).unwrap();
    let start_line = text[..first].bytes().filter(|&b| b == b'\n').count();
    let updated = text.replace(&old, &new);
    let lines: Vec<_> = updated.split('\n').collect();
    let from = start_line.saturating_sub(10);
    let to = lines
        .len()
        .min(start_line + replacement.split('\n').count() + 10);
    let where_from = if from == 0 {
        "start".to_owned()
    } else {
        format!("line {from}")
    };
    let preview = lines[from..to].join("\n");
    ensure!(
        preview.len() <= 500_000,
        "edited preview exceeds response limit; use smaller replacement"
    );
    let status = format!(
        "[Reading {} lines from {where_from} (total: {} lines, {} remaining)]\n\n{preview}",
        to - from,
        lines.len(),
        lines.len() - to
    );
    Ok((updated, status))
}

fn distance(a: &[u16], b: &[u16], budget: &mut usize) -> Option<usize> {
    let cost = a.len().checked_mul(b.len())?;
    *budget = budget.checked_sub(cost.max(1))?;
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let old = row[j + 1];
            row[j + 1] = (old + 1)
                .min(row[j] + 1)
                .min(diagonal + usize::from(x != y));
            diagonal = old;
        }
    }
    Some(row[b.len()])
}

fn closest(text: &[u16], q: &[u16], budget: &mut usize) -> Option<(usize, usize, usize)> {
    let (mut start, mut end, mut parent) = (0, text.len(), usize::MAX);
    while end - start > 2 * q.len() {
        let mid = start + (end - start) / 2;
        let left_end = end.min(mid + q.len());
        let right_start = start.max(mid.saturating_sub(q.len()));
        let left = distance(&text[start..left_end], q, budget)?;
        let right = distance(&text[right_start..end], q, budget)?;
        let best = left.min(right).min(parent);
        if best == parent {
            break;
        }
        if left < right {
            end = left_end;
        } else {
            start = right_start;
        }
        parent = best;
    }
    let mut best = distance(&text[start..end], q, budget)?;
    while start < end {
        let n = distance(&text[start + 1..end], q, budget)?;
        if n >= best {
            break;
        }
        best = n;
        start += 1;
    }
    while start < end {
        let n = distance(&text[start..end - 1], q, budget)?;
        if n >= best {
            break;
        }
        best = n;
        end -= 1;
    }
    Some((start, end, best))
}

fn diff(expected: &[u16], actual: &[u16]) -> String {
    let prefix = expected
        .iter()
        .zip(actual)
        .take_while(|(a, b)| a == b)
        .count();
    let suffix = expected[prefix..]
        .iter()
        .rev()
        .zip(actual[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    format!(
        "{}{{-{}-}}{{+{}+}}{}",
        String::from_utf16_lossy(&expected[..prefix]),
        String::from_utf16_lossy(&expected[prefix..expected.len() - suffix]),
        String::from_utf16_lossy(&actual[prefix..actual.len() - suffix]),
        String::from_utf16_lossy(&expected[expected.len() - suffix..])
    )
}
