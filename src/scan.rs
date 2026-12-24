// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
// Modified: translated from Python to Rust, December 2026.

//! The C/C++ lexer. It finds words outside comments, strings and numbers and
//! hands the ones named in the ruleset to their hook.

use crate::hit::Hit;
use crate::hooks::{self, Hook, Patterns};
use crate::opts::Opts;
use crate::output;
use crate::pyfmt::{is_space, strip, take_chars};
use crate::rules::{Rule, NAMES, RULES};
use memchr::{memchr, memchr2, memchr3, memrchr};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const MAX_LOOKAHEAD: usize = 500;

const WORD_START: u8 = 1;
const WORD: u8 = 2;
const NUM_BODY: u8 = 4;
const BLANK: u8 = 8; // Horizontal whitespace.
const SPACE: u8 = 16; // Python's string.whitespace.

static CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_alphabetic() || b == b'_' {
            t[i] |= WORD_START | WORD;
        }
        if b.is_ascii_digit() || b == b'$' {
            t[i] |= WORD;
        }
        if b.is_ascii_hexdigit() || matches!(b, b'.' | b'p' | b'P' | b'\'') {
            t[i] |= NUM_BODY;
        }
        if matches!(b, b' ' | b'\t' | 0x0b | 0x0c) {
            t[i] |= BLANK | SPACE;
        }
        if matches!(b, b'\n' | b'\r') {
            t[i] |= SPACE;
        }
        i += 1;
    }
    t
};

#[inline]
fn is(b: u8, class: u8) -> bool {
    CLASS[b as usize] & class != 0
}

/// Lookup from function name to rule. A bitmap of name lengths per first byte
/// rejects nearly every ordinary identifier without hashing.
pub struct RuleTable {
    lengths: [u64; 256],
    map: HashMap<&'static str, (&'static str, &'static Rule)>,
}

impl RuleTable {
    pub fn new() -> Self {
        let mut t = RuleTable { lengths: [0; 256], map: HashMap::with_capacity(NAMES.len()) };
        for &(name, idx) in NAMES {
            assert!(name.len() < 64);
            t.lengths[name.as_bytes()[0] as usize] |= 1 << name.len();
            t.map.insert(name, (name, &RULES[idx as usize]));
        }
        t
    }

    #[inline]
    fn get(&self, word: &str) -> Option<(&'static str, &'static Rule)> {
        let bits = self.lengths[word.as_bytes()[0] as usize];
        if word.len() >= 64 || bits >> word.len() & 1 == 0 {
            return None;
        }
        self.map.get(word).copied()
    }
}

pub struct Scanner<'a> {
    pub opts: &'a Opts,
    pub rules: &'a RuleTable,
    pub patterns: Patterns,
}

#[derive(Default)]
pub struct Tally {
    pub lines: u64,
    pub sloc: u64,
    pub ignored: u64,
    /// Text for stdout (hits shown immediately) and stderr.
    pub out: String,
    pub err: String,
}

impl Scanner<'_> {
    /// Scan one file's text. New hits are appended to `hits`, which may already
    /// hold hits from an earlier pass over the same file.
    pub fn scan(
        &self,
        filename: &Arc<str>,
        job: usize,
        text: &str,
        only_lines: Option<&HashSet<i64>>,
        hits: &mut Vec<Hit>,
    ) -> Tally {
        let t = text.as_bytes();
        let n = t.len();
        let mut tally = Tally::default();
        let mut line: i64 = 1;
        let mut ignore_line: i64 = -1;
        let mut in_comment = false;
        let mut in_string = 0u8; // The closing quote, or 0.
        let mut line_begin = true;
        let mut code_in_line = false;
        let mut i = 0;

        while i < n {
            while i < n && is(t[i], BLANK) {
                i += 1;
            }
            // Trailing blanks without a newline still end a line.
            let c = if i < n { t[i] } else { b'\n' };
            if line_begin {
                line_begin = false;
                if c == b'#' {
                    code_in_line = true;
                    if let Some(end) = match_include(text, i) {
                        i = end;
                        continue;
                    }
                }
            }
            i += 1;
            if c == b'\n' {
                line += 1;
                tally.lines += 1;
                line_begin = true;
                tally.sloc += code_in_line as u64;
                code_in_line = false;
                continue;
            }
            let next = t.get(i).copied();

            if in_comment {
                if c == b'*' && next == Some(b'/') {
                    i += 1;
                    in_comment = false;
                } else {
                    i = skip_to(t, i, memchr2(b'*', b'\n', &t[i..]));
                }
                continue;
            }
            if in_string != 0 {
                if c == b'\\' && next != Some(b'\n') {
                    i += 1;
                } else if c == in_string {
                    in_string = 0;
                } else {
                    i = skip_to(t, i, memchr3(b'\\', in_string, b'\n', &t[i..]));
                }
                continue;
            }

            match c {
                b'/' if next == Some(b'*') || next == Some(b'/') => {
                    if is_directive(&text[i + 1..]) && !self.opts.never_ignore {
                        // Ignore hits on this line; if there are none, on the next.
                        let before = hits.len();
                        hits.retain(|h| h.line != line);
                        let removed = before - hits.len();
                        tally.ignored += removed as u64;
                        if removed == 0 {
                            ignore_line = line + 1;
                        }
                    }
                    if next == Some(b'*') {
                        i += 1;
                        in_comment = true;
                    } else {
                        i = memchr(b'\n', &t[i..]).map_or(n, |k| i + k);
                    }
                }
                b'"' | b'\'' => {
                    in_string = c;
                    code_in_line = true;
                }
                _ if is(c, WORD_START) => {
                    code_in_line = true;
                    let start = i - 1;
                    while i < n && is(t[i], WORD) {
                        i += 1;
                    }
                    let word = &text[start..i];
                    if word == "__attribute__" {
                        i = skip_attribute_args(t, i);
                        continue;
                    }
                    let Some((name, rule)) = self.rules.get(word) else { continue };
                    if is_member_call(t, start)
                        || !self.is_valid_match(t, i)
                        || only_lines.is_some_and(|l| !l.contains(&line))
                    {
                        continue;
                    }

                    let mut hit = Hit::new(rule, name);
                    let bol = memrchr(b'\n', &t[..start]).map_or(0, |k| k + 1);
                    let eol = memchr(b'\n', &t[start..]).map_or(n, |k| start + k);
                    hit.filename = filename.clone();
                    hit.job = job;
                    hit.line = line;
                    hit.column = text[bol..start].chars().count() + 1;
                    hit.context_text = text[bol..eol].to_string();
                    let params = self.extract_params(text, i, &mut tally.err);
                    let lookahead = match rule.hook {
                        Hook::StaticArray | Hook::System => take_chars(&text[start..], MAX_LOOKAHEAD),
                        _ => "",
                    };
                    let times = hooks::run(&self.patterns, rule, &mut hit, &params, lookahead);
                    if times == 0 || !self.wanted(rule, &hit) {
                        continue;
                    }
                    if line == ignore_line {
                        tally.ignored += times as u64;
                        continue;
                    }
                    for _ in 0..times {
                        if self.opts.show_immediately {
                            output::show(&mut tally.out, self.opts, &hit);
                        }
                        hits.push(hit.clone());
                    }
                }
                _ => {
                    code_in_line = true;
                    if c.is_ascii_digit() || (c == b'.' && next.is_some_and(|d| d.is_ascii_digit())) {
                        i = skip_number(t, i, c);
                    }
                }
            }
        }
        tally.sloc += code_in_line as u64;
        if in_comment {
            tally.err.push_str("Error: File ended while in comment.\n");
        }
        if in_string != 0 {
            tally.err.push_str("Error: File ended while in string.\n");
        }
        tally
    }

    fn wanted(&self, rule: &Rule, hit: &Hit) -> bool {
        if self.opts.show_inputs && !rule.input {
            return false;
        }
        match &self.opts.required_regex {
            Some((_, re)) => re.is_match(&hit.warning).unwrap_or(false),
            None => true,
        }
    }

    /// Does what follows the name look like a use of the function?
    fn is_valid_match(&self, t: &[u8], mut i: usize) -> bool {
        while i < t.len() && is(t[i], SPACE) {
            i += 1;
        }
        match t.get(i) {
            Some(b'(') => true,
            None => false,
            Some(_) if self.opts.false_positive => false,
            // Assignments and arithmetic mean it's a variable.
            Some(c) => !matches!(c, b'=' | b'+' | b'-'),
        }
    }

    /// Split a call's arguments. "(a,b)" gives ["", "a", "b"].
    fn extract_params<'t>(&self, text: &'t str, pos: usize, err: &mut String) -> Vec<&'t str> {
        let t = text.as_bytes();
        let n = t.len();
        let mut i = pos;
        while i < n && is(t[i], SPACE) {
            i += 1;
        }
        if t.get(i) != Some(&b'(') {
            return vec![];
        }
        i += 1;
        let mut params = vec![""];
        let mut start = i;
        let (mut parens, mut curlies) = (1, 0);
        let mut in_string = 0u8;
        let mut in_comment = false;
        while i < n {
            let c = t[i];
            let next = t.get(i + 1).copied();
            if in_string != 0 {
                if c == in_string {
                    in_string = 0;
                } else if c == b'\\' {
                    i += 1;
                }
            } else if in_comment {
                if c == b'*' && next == Some(b'/') {
                    in_comment = false;
                    i += 1;
                }
            } else {
                match c {
                    b'"' | b'\'' => in_string = c,
                    b'/' if next == Some(b'*') => {
                        in_comment = true;
                        i += 1;
                    }
                    b'/' if next == Some(b'/') => {
                        i = memchr(b'\n', &t[i..]).map_or(n, |k| i + k);
                    }
                    b'\\' if next == Some(b'"') => i += 1,
                    b'(' => parens += 1,
                    b',' if parens == 1 => {
                        params.push(clean_param(&text[start..i]));
                        start = i + 1;
                    }
                    b')' => {
                        parens -= 1;
                        if parens == 0 {
                            params.push(clean_param(&text[start..i]));
                            return params;
                        }
                    }
                    b'{' => curlies += 1,
                    b'}' => curlies -= 1,
                    b';' if curlies < 1 => {
                        self.parse_failed(err, "; semicolon terminated it", &text[pos..]);
                        return params;
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        self.parse_failed(err, "", &text[pos..]);
        vec![]
    }

    fn parse_failed(&self, err: &mut String, why: &str, at: &str) {
        let msg = format!(
            "Parsing failed to find end of parameter list{why} in {}",
            take_chars(at, 200)
        );
        err.push_str(&output::clean(self.opts, &msg));
        err.push('\n');
    }
}

/// Where a fast skip through a comment or string lands. When nothing is found,
/// stop on a trailing blank so that it still counts as ending a line.
#[inline]
fn skip_to(t: &[u8], i: usize, found: Option<usize>) -> usize {
    match found {
        Some(k) => i + k,
        None if t.len() > i && is(t[t.len() - 1], BLANK) => t.len() - 1,
        None => t.len(),
    }
}

/// Match `#\s*include\s+(<.*?>|".*?")` at `i`, returning the end.
fn match_include(text: &str, i: usize) -> Option<usize> {
    let rest = text[i + 1..].trim_start_matches(is_space).strip_prefix("include")?;
    let arg = rest.trim_start_matches(is_space);
    if arg.len() == rest.len() {
        return None;
    }
    let close = match arg.as_bytes().first()? {
        b'<' => b'>',
        b'"' => b'"',
        _ => return None,
    };
    let start = text.len() - arg.len() + 1;
    let k = memchr2(close, b'\n', &text.as_bytes()[start..])?;
    (text.as_bytes()[start + k] == close).then_some(start + k + 1)
}

/// Does the comment start with an "ignore" directive?
fn is_directive(comment: &str) -> bool {
    let s = comment.trim_start_matches(is_space).as_bytes();
    [&b"its4:"[..], b"flawfinder:", b"rats:"]
        .iter()
        .any(|d| s.len() >= d.len() && s[..d.len()].eq_ignore_ascii_case(d))
}

/// True for obj.f and ptr->f. Namespaced calls (ns::f) are left to the hooks.
fn is_member_call(t: &[u8], start: usize) -> bool {
    let mut j = start;
    while j > 0 && matches!(t[j - 1], b' ' | b'\t') {
        j -= 1;
    }
    t[..j].ends_with(b".") || t[..j].ends_with(b"->")
}

fn skip_attribute_args(t: &[u8], mut i: usize) -> usize {
    while i < t.len() && matches!(t[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if t.get(i) != Some(&b'(') {
        return i;
    }
    let mut depth = 0;
    while i < t.len() {
        match t[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    i
}

fn skip_number(t: &[u8], mut i: usize, first: u8) -> usize {
    if first == b'0' && i < t.len() && matches!(t[i], b'b' | b'B' | b'x' | b'X') {
        i += 1;
    }
    while i < t.len() && is(t[i], NUM_BODY) {
        if matches!(t[i], b'p' | b'P' | b'e' | b'E')
            && matches!(t.get(i + 1), Some(b'+' | b'-'))
        {
            i += 1;
        }
        i += 1;
    }
    i
}

/// Drop trailing whitespace and line continuations, then trim.
fn clean_param(mut s: &str) -> &str {
    while let Some(c) = s.chars().next_back() {
        if !is_space(c) {
            break;
        }
        s = &s[..s.len() - c.len_utf8()];
        if matches!(c, '\n' | '\r') {
            s = s.strip_suffix('\\').unwrap_or(s);
        }
    }
    strip(s)
}
