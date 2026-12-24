// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
// Modified: translated from Python to Rust, December 2026.

//! Small re-implementations of the Python string behaviour that flawfinder's
//! output depends on.

/// `str.isspace()`: Unicode White_Space plus the \x1c-\x1f separators.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// The first `n` characters (not bytes) of `s`.
pub fn take_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

pub fn is_control(c: char) -> bool {
    c < ' ' || ('\x7f'..='\u{9f}').contains(&c)
}

/// Make control characters visible, so hostile filenames can't drive a terminal.
pub fn strip_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_control(c) {
            out.push_str(&format!("\\x{:02x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// `repr()` of a string.
pub fn repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::from(quote);
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if is_control(c) || c == '\u{a0}' || c == '\u{ad}' => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// C's `%g` with the default precision of 6.
pub fn percent_g(x: f64) -> String {
    if x == 0.0 {
        return "0".into();
    }
    let sci = format!("{x:.5e}");
    let (mantissa, exp) = sci.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let trim = |s: &str| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s.to_string()
        }
    };
    if (-4..6).contains(&exp) {
        trim(&format!("{:.*}", (5 - exp) as usize, x))
    } else {
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{}e{}{:02}", trim(mantissa), sign, exp.abs())
    }
}

/// `int()` on a command-line value.
pub fn parse_int(s: &str) -> Option<i64> {
    let t = strip(s);
    let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
    let ok = !digits.is_empty()
        && !digits.starts_with('_')
        && !digits.ends_with('_')
        && !digits.contains("__")
        && digits.bytes().all(|b| b.is_ascii_digit() || b == b'_');
    if ok { t.replace('_', "").parse().ok() } else { None }
}

/// The message of the UnicodeDecodeError Python raises when reading `bytes`
/// as text. Python decodes in 8 KiB chunks and reports positions relative to
/// the current chunk.
pub fn decode_error(bytes: &[u8]) -> String {
    const CHUNK: usize = 8192;
    let msg = |at: usize, len: usize, base: usize, why: &str| {
        let pos = at - base;
        if len == 1 {
            format!("'utf-8' codec can't decode byte 0x{:02x} in position {}: {}", bytes[at], pos, why)
        } else {
            format!("'utf-8' codec can't decode bytes in position {}-{}: {}", pos, pos + len - 1, why)
        }
    };
    let (mut start, mut pos) = (0, 0);
    while pos < bytes.len() {
        let end = (pos + CHUNK).min(bytes.len());
        match std::str::from_utf8(&bytes[start..end]) {
            Ok(_) => start = end,
            Err(e) => {
                let at = start + e.valid_up_to();
                if let Some(len) = e.error_len() {
                    let lead = matches!(bytes[at], 0xc2..=0xf4);
                    let why = if lead { "invalid continuation byte" } else { "invalid start byte" };
                    return msg(at, len, start, why);
                }
                start = at; // Incomplete sequence, carried into the next chunk.
            }
        }
        pos = end;
    }
    msg(start, bytes.len() - start, start, "unexpected end of data")
}

/// `fnmatch.fnmatchcase()`.
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    enum Tok {
        Star,
        Any,
        Lit(char),
        Set(bool, Vec<(char, char)>),
    }
    let p: Vec<char> = pattern.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < p.len() {
        let c = p[i];
        i += 1;
        match c {
            '*' => toks.push(Tok::Star),
            '?' => toks.push(Tok::Any),
            '[' => {
                let mut j = i;
                if p.get(j) == Some(&'!') {
                    j += 1;
                }
                if p.get(j) == Some(&']') {
                    j += 1;
                }
                while j < p.len() && p[j] != ']' {
                    j += 1;
                }
                if j >= p.len() {
                    toks.push(Tok::Lit('['));
                    continue;
                }
                let negate = p[i] == '!';
                let set = &p[i + negate as usize..j];
                let mut ranges = Vec::new();
                let mut k = 0;
                while k < set.len() {
                    if k + 2 < set.len() && set[k + 1] == '-' {
                        ranges.push((set[k], set[k + 2]));
                        k += 3;
                    } else {
                        ranges.push((set[k], set[k]));
                        k += 1;
                    }
                }
                toks.push(Tok::Set(negate, ranges));
                i = j + 1;
            }
            c => toks.push(Tok::Lit(c)),
        }
    }
    let n: Vec<char> = name.chars().collect();
    let (mut ni, mut ti) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    loop {
        if ti < toks.len() {
            if let Tok::Star = toks[ti] {
                ti += 1;
                back = Some((ti, ni));
                continue;
            }
        }
        if ni == n.len() {
            if ti == toks.len() {
                return true;
            }
            return false;
        }
        let ok = ti < toks.len()
            && match &toks[ti] {
                Tok::Star => unreachable!(),
                Tok::Any => true,
                Tok::Lit(c) => *c == n[ni],
                Tok::Set(neg, r) => r.iter().any(|&(a, b)| a <= n[ni] && n[ni] <= b) != *neg,
            };
        if ok {
            ni += 1;
            ti += 1;
        } else if let Some((bt, bn)) = back {
            ti = bt;
            ni = bn + 1;
            back = Some((bt, bn + 1));
        } else {
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g_format() {
        for (x, want) in [
            (0.0, "0"), (6.10421, "6.10421"), (1000.0, "1000"), (0.5, "0.5"),
            (1e6, "1e+06"), (999999.9, "1e+06"), (0.0000123, "1.23e-05"), (58.8235294, "58.8235"),
        ] {
            assert_eq!(percent_g(x), want);
        }
    }

    #[test]
    fn globs() {
        assert!(fnmatch("a/third_party/b.c", "*/third_party/*"));
        assert!(!fnmatch("a/third/b.c", "*/third_party/*"));
        assert!(fnmatch("x1.c", "x[0-9].c"));
        assert!(!fnmatch("x1.c", "x[!0-9].c"));
        assert!(fnmatch("[a", "[a"));
        assert!(fnmatch("a-b", "a[a-]b"));
    }
}
