// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
// Modified: translated from Python to Rust, December 2026.

//! The per-function checks. Each one inspects a call and decides whether to
//! report it, and at what risk level.

use crate::hit::Hit;
use crate::pyfmt::{is_space, strip};
use crate::rules::Rule;
use regex::Regex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hook {
    Normal,
    Buffer,
    Memcpy,
    Strncat,
    Printf,
    Sprintf,
    Scanf,
    MultiByte,
    HitIfNull,
    StaticArray,
    UnsafeStl,
    LoadLibraryEx,
    Strlen,
    System,
}

/// Compiled patterns. Each worker thread clones its own set, which avoids
/// contention on the regex crate's internal scratch-space pool.
#[derive(Clone)]
pub struct Patterns {
    gettext: Regex,
    underscore: Regex,
    singleton: Regex,
    constant: Regex,
    sizeof: Regex,
    dangerous_sizeof: Regex,
    looks_constant: Regex,
    sprintf_s: Regex,
    scanf_limit: Regex,
    safe_multi_byte: Regex,
    null_text: Regex,
    static_array: Regex,
    ranges: Regex,
}

/// Compile a pattern written in Python's dialect: `\s` also covers
/// \x1c-\x1f, and a final `$` may match before a trailing newline.
fn py(pattern: &str) -> Regex {
    let mut p = String::new();
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let n = chars.next().unwrap();
                if n == 's' {
                    p.push_str(if in_class { r"\s\x1c-\x1f" } else { r"[\s\x1c-\x1f]" });
                } else {
                    p.push('\\');
                    p.push(n);
                }
            }
            '[' if !in_class => {
                in_class = true;
                p.push('[');
            }
            ']' if in_class => {
                in_class = false;
                p.push(']');
            }
            '$' if !in_class && chars.peek().is_none() => p.push_str(r"\n?\z"),
            c => p.push(c),
        }
    }
    Regex::new(&p).unwrap()
}

impl Patterns {
    pub fn new() -> Self {
        Patterns {
            gettext: py(r"(?s)^\s*gettext\s*\((.*)\)\s*$"),
            underscore: py(r"(?s)^\s*_(T(EXT)?)?\s*\((.*)\)\s*$"),
            singleton: py(r#"^\s*L?"([^\\]|\\[^0-6]|\\[0-6]+)?"\s*$"#),
            constant: py(r#"^\s*(u8?|U|L)?"([^\\]|\\[^0-6]|\\[0-6]+)*"$"#),
            sizeof: py(r"sizeof\s*\(\s*([^)\s]*)\s*\)"),
            dangerous_sizeof: py(r"^\s*sizeof\s*(\(\s*)?[A-Za-z_$0-9]+\s*(\)\s*)?(-\s*1\s*)?$"),
            looks_constant: py(r"^\s*[A-Z][A-Z_$0-9]+\s*(-\s*1\s*)?$"),
            sprintf_s: py(r"%-?([0-9]+|\*)?s"),
            scanf_limit: py(r"%[0-9]+s"),
            safe_multi_byte: py(
                r"^\s*sizeof\s*(\(\s*)?[A-Za-z_$0-9]+\s*(\)\s*)?/\s*sizeof\s*\(\s*?[A-Za-z_$0-9]+\s*\[\s*0\s*\]\)\s*(-\s*1\s*)?$",
            ),
            null_text: py(r"^ *(NULL|0|0x0) *$"),
            static_array: py(r"^[A-Za-z_]+\s+[A-Za-z0-9_$,\s\*()]+\[[^\]]"),
            ranges: py(r"ranges::\s*(equal|mismatch|is_permutation)\b"),
        }
    }

    /// Strip a gettext() or _() call surrounding the text.
    fn strip_i18n<'a>(&self, text: &'a str) -> &'a str {
        // Cheap rejection: both patterns need a leading '_' or 'g'.
        let start = text.trim_start_matches(is_space);
        if !start.starts_with(['_', 'g']) {
            return text;
        }
        if let Some(m) = self.gettext.captures(text) {
            return strip(m.get(1).unwrap().as_str());
        }
        if let Some(m) = self.underscore.captures(text) {
            return strip(m.get(3).unwrap().as_str());
        }
        text
    }

    fn is_singleton(&self, text: &str) -> bool {
        self.singleton.is_match(text)
    }

    fn is_constant(&self, text: &str) -> bool {
        self.constant.is_match(text)
    }
}

const SAFE_LOAD_FLAGS: &[&str] = &[
    "LOAD_LIBRARY_SEARCH_APPLICATION_DIR",
    "LOAD_LIBRARY_SEARCH_DEFAULT_DIRS",
    "LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR",
    "LOAD_LIBRARY_SEARCH_SYSTEM32",
    "LOAD_LIBRARY_SEARCH_USER_DIRS",
    "LOAD_LIBRARY_SAFE_CURRENT_DIRS",
];

/// Everything after '&' and whitespace, up to the end of the line.
fn memcpy_target(param: &str) -> &str {
    let p = param.strip_prefix('&').unwrap_or(param).trim_start_matches(is_space);
    p.split('\n').next().unwrap()
}

/// Run the rule's check. `params[0]` is always empty, so `params[1]` is the
/// call's first argument; the list is empty if there was no argument list.
/// `lookahead` is the source text starting at the function name.
/// Returns how many times to report the hit.
pub fn run(p: &Patterns, rule: &Rule, hit: &mut Hit, params: &[&str], lookahead: &str) -> usize {
    match rule.hook {
        Hook::Normal => 1,
        Hook::Buffer => buffer(p, rule, hit, params),
        Hook::Memcpy => {
            if params.len() >= 4 {
                if let Some(m) = p.sizeof.captures(params[3]) {
                    if memcpy_target(params[1]) == m.get(1).unwrap().as_str() {
                        return 0;
                    }
                }
            }
            1
        }
        Hook::Strncat => {
            // strncat's length is the space left, not the buffer size, so
            // sizeof(dest) or a constant there is a classic mistake.
            if params.len() > 3
                && (p.dangerous_sizeof.is_match(params[3]) || p.looks_constant.is_match(params[3]))
            {
                hit.level = 5;
                hit.note = "Risk is high; the length parameter appears to be a constant, \
                            instead of computing the number of characters left."
                    .into();
                return 1;
            }
            buffer(p, rule, hit, params)
        }
        Hook::Printf => {
            if let Some(format) = params.get(rule.format_position) {
                if p.is_constant(p.strip_i18n(format)) {
                    hit.level = 0;
                    hit.note = "Constant format string, so not considered risky.".into();
                }
            }
            1
        }
        Hook::Sprintf => {
            if let Some(source) = params.get(rule.source_position) {
                if p.is_singleton(source) {
                    hit.level = 1;
                    hit.note = "Risk is low because the source is a constant character.".into();
                } else {
                    let source = p.strip_i18n(source);
                    if !p.is_constant(source) {
                        hit.warning = "Potential format string problem (CWE-134)".into();
                        hit.suggestion = "Make format string constant".into();
                        hit.level = 4;
                        hit.category = "format".into();
                    } else if !p.sprintf_s.is_match(source) {
                        hit.level = hit.level.saturating_sub(2).max(1);
                        hit.note =
                            "Risk is low because the source has a constant maximum length.".into();
                    }
                }
            }
            1
        }
        Hook::Scanf => {
            if let Some(format) = params.get(rule.format_position) {
                let format = p.strip_i18n(format);
                if !p.is_constant(format) {
                    hit.note = "If the scanf format is influenceable \
                                by an attacker, it's exploitable."
                        .into();
                } else if format.contains("%s") {
                    // Unlimited %s: keep the default level.
                } else if p.scanf_limit.is_match(format) {
                    hit.level = 1;
                    hit.warning = "It's unclear if the %s limit in the \
                                   format string is small enough (CWE-120)"
                        .into();
                    hit.suggestion = "Check that the limit is sufficiently \
                                      small, or use a different input function"
                        .into();
                } else {
                    hit.level = 0;
                    hit.note = "No risky scanf format detected.".into();
                }
            }
            1
        }
        Hook::MultiByte => {
            if let Some(count) = params.get(6) {
                if p.dangerous_sizeof.is_match(count) {
                    hit.level = 5;
                    hit.note = "Risk is high, it appears that the size is given as bytes, but the \
                                function requires size as characters."
                        .into();
                } else if p.safe_multi_byte.is_match(count) {
                    hit.level = 1;
                    hit.note =
                        "Risk is very low, the length appears to be in characters not bytes."
                            .into();
                }
            }
            1
        }
        Hook::HitIfNull => match params.get(rule.check_for_null) {
            // Upstream reports a NULL argument twice; kept for identical output.
            Some(param) if p.null_text.is_match(param) => 2,
            Some(_) => 0,
            None => 1,
        },
        Hook::StaticArray => p.static_array.is_match(lookahead) as usize,
        Hook::UnsafeStl => {
            // No parameters: an identifier, not a call. ranges:: is checked.
            (!params.is_empty() && params.len() <= 4 && !p.ranges.is_match(&hit.context_text))
                as usize
        }
        Hook::LoadLibraryEx => {
            !(params.len() >= 4 && SAFE_LOAD_FLAGS.iter().any(|f| params[3].contains(f))) as usize
        }
        Hook::Strlen => !(params.len() >= 2 && p.is_constant(params[1])) as usize,
        Hook::System => {
            let after = lookahead[hit.name.len()..].trim_start_matches(is_space);
            !after.starts_with("::") as usize
        }
    }
}

fn buffer(p: &Patterns, rule: &Rule, hit: &mut Hit, params: &[&str]) -> usize {
    if let Some(source) = params.get(rule.source_position) {
        if p.is_singleton(source) {
            hit.level = 1;
            hit.note = "Risk is low because the source is a constant character.".into();
        } else if p.is_constant(p.strip_i18n(source)) {
            hit.level = hit.level.saturating_sub(2).max(1);
            hit.note = "Risk is low because the source is a constant string.".into();
        }
    }
    1
}
