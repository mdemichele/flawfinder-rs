// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
// Modified: translated from Python to Rust, December 2026.

//! Reads a unified diff (GNU, git or Subversion) to find which lines it adds.

use crate::opts::Opts;
use crate::output::clean;
use crate::pyfmt::strip;
use regex::Regex;
use std::collections::{HashMap, HashSet};

pub type Patch = HashMap<String, HashSet<i64>>;

/// On failure, prints the reason and returns the exit status.
pub fn load(o: &Opts, out: &mut String) -> Result<Patch, i32> {
    let Ok(bytes) = std::fs::read(&o.patch_file) else {
        out.push_str(&format!("Error: failed to open {}\n", clean(o, &o.patch_file)));
        return Err(10);
    };
    let text = String::from_utf8_lossy(&bytes).replace("\r\n", "\n").replace('\r', "\n");
    parse(&text, out)
}

fn parse(text: &str, out: &mut String) -> Result<Patch, i32> {
    let re = |p: &str| Regex::new(p).unwrap();
    let new_file = re(r"^\+\+\+\s(.*)\n?\z");
    // GNU and svn put a timestamp or " (comment)" after the file name.
    let find_junk = re(concat!(
        r"^(.*)(",
        r"(\s\d\d\d\d+-\d\d-\d\d\s+\d\d:\d[0-9:.]+Z?(\s+[\-\+0-9A-Z]+)?)|",
        r"(\s[A-Za-z][a-z]+\s[A-za-z][a-z]+\s\d+\s\d+:\d[0-9:.]+Z?(\s[\-\+0-9]*)?\s\d\d\d\d+)|",
        r"(\s\(.*\)))\s*\z"
    ));
    let hunk = re(r"^@@ -\d+(,\d+)?\s+\+(\d+)[, ].*@@");
    let index = re(r"^Index:\s+(.*)");
    let git = re(r"^diff --git a/.* b/(.*)\n?\z");

    let first = text.split_inclusive('\n').next().unwrap_or("");
    #[derive(PartialEq)]
    enum Kind {
        Svn,
        Git,
        Gnu,
    }
    let kind = if first.contains("Index:") {
        Kind::Svn
    } else if first.starts_with("diff --git a") {
        Kind::Git
    } else if first.starts_with("--- ") {
        Kind::Gnu
    } else {
        out.push_str("Error: Unrecognized patch format\n");
        return Err(11);
    };

    let mut patch = Patch::new();
    let mut current = String::new();
    let mut initial: i64 = 0;
    let mut counter: i64 = 0;
    for line in text.split_inclusive('\n') {
        let name = match kind {
            Kind::Svn => index.captures(line).map(|m| m[1].to_string()),
            Kind::Git => git.captures(line).map(|m| m[1].to_string()),
            Kind::Gnu => new_file.captures(line).and_then(|m| {
                find_junk.captures(strip(&m[1])).map(|j| j[1].to_string())
            }),
        };
        if let Some(name) = name {
            current = strip(&name).to_string();
            if patch.insert(current.clone(), HashSet::new()).is_some() {
                eprintln!("Error: filename occurs more than once in the patch: {current}");
                return Err(12);
            }
        } else if let Some(m) = hunk.captures(line) {
            if current.is_empty() {
                eprintln!(
                    "Error: wrong type of patch file : \
                     we have a line number without having seen a filename"
                );
                return Err(13);
            }
            initial = m[2].parse().unwrap_or(0);
            counter = 0;
        } else if is_change(line, '+') {
            let Some(lines) = patch.get_mut(&current) else {
                eprintln!("Error: patch adds a line before naming a file");
                return Err(13);
            };
            // Include the neighbours, to catch errors that leak across lines.
            let added = initial + counter;
            lines.extend([added - 1, added, added + 1]);
            counter += 1;
        } else if !is_change(line, '-') {
            counter += 1;
        }
    }
    Ok(patch)
}

/// The sign followed by any character other than another sign.
fn is_change(line: &str, sign: char) -> bool {
    line.strip_prefix(sign).is_some_and(|r| !r.is_empty() && !r.starts_with(sign))
}
