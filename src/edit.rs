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
        // Bit-parallel Myers operates on 64-unit words, so 24M word-ops covers
        // binary-search fuzzy diagnostics on up to 10 MiB files while keeping
        // worst-case CPU tightly bounded.
        let mut budget = 24_000_000usize;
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

use std::collections::HashMap;

/// Precomputed bit-parallel Myers (1999) pattern representation for UTF-16 code units.
enum MyersPattern {
    Empty,
    Single {
        len: usize,
        high_bit: u64,
        ascii: [u64; 128],
        non_ascii: HashMap<u16, u64>,
    },
    Multi {
        len: usize,
        words: usize,
        high_bit: u64,
        ascii_slot: [u32; 128],
        non_ascii_slot: HashMap<u16, u32>,
        masks: Vec<u64>,
    },
}

impl MyersPattern {
    fn new(pattern: &[u16]) -> Self {
        let len = pattern.len();
        if len == 0 {
            return Self::Empty;
        }
        if len <= 64 {
            let mut ascii = [0u64; 128];
            let mut non_ascii = HashMap::new();
            for (j, &unit) in pattern.iter().enumerate() {
                let bit = 1u64 << j;
                if (unit as usize) < 128 {
                    ascii[unit as usize] |= bit;
                } else {
                    *non_ascii.entry(unit).or_insert(0) |= bit;
                }
            }
            return Self::Single {
                len,
                high_bit: 1u64 << (len - 1),
                ascii,
                non_ascii,
            };
        }
        let words = len.div_ceil(64);
        let mut ascii_slot = [u32::MAX; 128];
        let mut non_ascii_slot: HashMap<u16, u32> = HashMap::new();
        let mut masks: Vec<u64> = Vec::new();
        for (j, &unit) in pattern.iter().enumerate() {
            let word = j / 64;
            let bit = 1u64 << (j % 64);
            let slot = if (unit as usize) < 128 {
                let s = &mut ascii_slot[unit as usize];
                if *s == u32::MAX {
                    *s = (masks.len() / words) as u32;
                    masks.resize(masks.len() + words, 0);
                }
                *s as usize
            } else if let Some(&s) = non_ascii_slot.get(&unit) {
                s as usize
            } else {
                let s = (masks.len() / words) as u32;
                non_ascii_slot.insert(unit, s);
                masks.resize(masks.len() + words, 0);
                s as usize
            };
            masks[slot * words + word] |= bit;
        }
        Self::Multi {
            len,
            words,
            high_bit: 1u64 << ((len - 1) % 64),
            ascii_slot,
            non_ascii_slot,
            masks,
        }
    }

    fn distance(&self, text: &[u16], budget: &mut usize) -> Option<usize> {
        match self {
            Self::Empty => {
                *budget = budget.checked_sub(1)?;
                Some(text.len())
            }
            Self::Single {
                len,
                high_bit,
                ascii,
                non_ascii,
            } => {
                let work = text.len().max(1);
                *budget = budget.checked_sub(work)?;
                if text.is_empty() {
                    return Some(*len);
                }
                let mut pv = !0u64;
                let mut mv = 0u64;
                let mut score = *len;
                let has_non_ascii = !non_ascii.is_empty();
                for &unit in text {
                    let eq = if (unit as usize) < 128 {
                        ascii[unit as usize]
                    } else if has_non_ascii {
                        non_ascii.get(&unit).copied().unwrap_or(0)
                    } else {
                        0
                    };
                    let xv = eq | mv;
                    let xh = (((eq & pv).wrapping_add(pv)) ^ pv) | eq;
                    let mut ph = mv | !(xh | pv);
                    let mut mh = pv & xh;
                    if (ph & *high_bit) != 0 {
                        score += 1;
                    } else if (mh & *high_bit) != 0 {
                        score -= 1;
                    }
                    ph = (ph << 1) | 1;
                    mh <<= 1;
                    pv = mh | !(xv | ph);
                    mv = ph & xv;
                }
                Some(score)
            }
            Self::Multi {
                len,
                words,
                high_bit,
                ascii_slot,
                non_ascii_slot,
                masks,
            } => {
                let words = *words;
                let work = text.len().checked_mul(words)?.max(1);
                *budget = budget.checked_sub(work)?;
                if text.is_empty() {
                    return Some(*len);
                }
                let mut pv = vec![!0u64; words];
                let mut mv = vec![0u64; words];
                let mut score = *len;
                let last_word = words - 1;
                let has_non_ascii = !non_ascii_slot.is_empty();
                for &unit in text {
                    let slot = if (unit as usize) < 128 {
                        let s = ascii_slot[unit as usize];
                        if s == u32::MAX {
                            None
                        } else {
                            Some(s as usize * words)
                        }
                    } else if has_non_ascii {
                        non_ascii_slot.get(&unit).map(|&s| s as usize * words)
                    } else {
                        None
                    };
                    let mut carry_ph = 1u64;
                    let mut carry_mh = 0u64;
                    for k in 0..words {
                        let eq = match slot {
                            Some(base) => masks[base + k],
                            None => 0,
                        };
                        let pv_k = pv[k];
                        let mv_k = mv[k];
                        let xv = eq | mv_k;
                        let eq_eff = eq | carry_mh;
                        let xh = (((eq_eff & pv_k).wrapping_add(pv_k)) ^ pv_k) | eq_eff;
                        let ph = mv_k | !(xh | pv_k);
                        let mh = pv_k & xh;
                        if k == last_word {
                            if (ph & *high_bit) != 0 {
                                score += 1;
                            } else if (mh & *high_bit) != 0 {
                                score -= 1;
                            }
                        }
                        let next_carry_ph = ph >> 63;
                        let next_carry_mh = mh >> 63;
                        let ph_s = (ph << 1) | carry_ph;
                        let mh_s = (mh << 1) | carry_mh;
                        carry_ph = next_carry_ph;
                        carry_mh = next_carry_mh;
                        pv[k] = mh_s | !(xv | ph_s);
                        mv[k] = ph_s & xv;
                    }
                }
                Some(score)
            }
        }
    }
}

fn closest(text: &[u16], q: &[u16], budget: &mut usize) -> Option<(usize, usize, usize)> {
    let pattern = MyersPattern::new(q);
    let (mut start, mut end, mut parent) = (0, text.len(), usize::MAX);
    while end - start > 2 * q.len() {
        let mid = start + (end - start) / 2;
        let left_end = end.min(mid + q.len());
        let right_start = start.max(mid.saturating_sub(q.len()));
        let left = pattern.distance(&text[start..left_end], budget)?;
        let right = pattern.distance(&text[right_start..end], budget)?;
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
    let mut best = pattern.distance(&text[start..end], budget)?;
    while start < end {
        let n = pattern.distance(&text[start + 1..end], budget)?;
        if n >= best {
            break;
        }
        best = n;
        start += 1;
    }
    while start < end {
        let n = pattern.distance(&text[start..end - 1], budget)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn naive_distance(a: &[u16], b: &[u16]) -> usize {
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
        row[b.len()]
    }

    #[test]
    fn myers_matches_naive_levenshtein_across_word_boundaries_and_unicode() {
        let samples = [
            "",
            "a",
            "ab",
            "你好世界🚀",
            &"a".repeat(63),
            &"a".repeat(64),
            &"a".repeat(65),
            &"ab".repeat(64),
            &"xyz😀中文".repeat(25),
        ];
        for s1 in samples {
            let u1: Vec<u16> = s1.encode_utf16().collect();
            let pat = MyersPattern::new(&u1);
            for s2 in samples {
                let u2: Vec<u16> = s2.encode_utf16().collect();
                let mut budget = usize::MAX;
                let got = pat.distance(&u2, &mut budget).unwrap();
                let want = naive_distance(&u2, &u1);
                assert_eq!(
                    got,
                    want,
                    "mismatch for len1={} len2={}",
                    u1.len(),
                    u2.len()
                );
            }
        }

        // Deterministic PRNG stress across 0..220 length covering 64-bit word boundaries.
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };
        let alphabet: Vec<u16> = "abcde012\n\t中文🚀".encode_utf16().collect();
        for case in 0..400 {
            let plen = match case % 10 {
                0 => 63,
                1 => 64,
                2 => 65,
                3 => 127,
                4 => 128,
                5 => 129,
                6 => 192,
                _ => (next() as usize) % 210,
            };
            let tlen = (next() as usize) % 240;
            let mut p = Vec::with_capacity(plen);
            for _ in 0..plen {
                p.push(alphabet[(next() as usize) % alphabet.len()]);
            }
            let mut t = Vec::with_capacity(tlen);
            for _ in 0..tlen {
                t.push(alphabet[(next() as usize) % alphabet.len()]);
            }
            let pat = MyersPattern::new(&p);
            let mut budget = usize::MAX;
            let got = pat.distance(&t, &mut budget).unwrap();
            let want = naive_distance(&t, &p);
            assert_eq!(got, want, "PRNG case {case}: tlen={tlen} plen={plen}");
        }
    }

    #[test]
    fn fuzzy_edit_finds_close_match_in_large_file_within_budget() {
        let mut big = String::with_capacity(2 * 1024 * 1024);
        for i in 0..25_000 {
            big.push_str(&format!(
                "line_{i:06}: alpha beta gamma delta epsilon zeta\n"
            ));
        }
        big.push_str("fn compute_target_value(input: usize) -> usize { input + 42 }\n");
        for i in 25_000..45_000 {
            big.push_str(&format!("line_{i:06}: omega psi chi phi upsilon tau\n"));
        }
        let err = plan(
            &big,
            "fn compute_target_value(input: usize) -> usize { input + 43 }",
            "fn compute_target_value(input: usize) -> usize { input + 99 }",
            1,
            10 * 1024 * 1024,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("98% similarity:") && err.contains("4{-3-}{+2+}"),
            "expected close fuzzy match diagnostic, got: {err}"
        );
    }
}
