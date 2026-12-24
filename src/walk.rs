// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
// Modified: translated from Python to Rust, December 2026.

//! Finds the files to scan.

use crate::opts::Opts;
use crate::output::{clean, Totals};
use crate::patch::Patch;
use crate::pyfmt::{fnmatch, is_control, repr};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

/// Things to do, in the order upstream would do them.
pub enum Step {
    Warn(String),
    Scan(Arc<str>, PathBuf),
}

const EXTENSIONS: &[&str] = &[
    ".c", ".h", ".ec", ".ecp", ".pgc", ".C", ".cpp", ".CPP", ".cxx", ".cc", ".CC", ".c++", ".pcc",
    ".pc", ".sc", ".hpp", ".H",
];

pub struct Walker<'a> {
    pub opts: &'a Opts,
    pub patch: Option<&'a Patch>,
    pub steps: Vec<Step>,
    pub totals: Totals,
}

#[derive(Clone, Copy)]
struct Kind {
    link: bool,
    dir: bool,
    file: bool,
}

fn kind_of(path: &PathBuf) -> Kind {
    let link = fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink());
    let meta = fs::metadata(path).ok();
    Kind {
        link,
        dir: meta.as_ref().is_some_and(|m| m.is_dir()),
        file: meta.is_some_and(|m| m.is_file()),
    }
}

impl Walker<'_> {
    fn warn(&mut self, message: String) {
        self.steps.push(Step::Warn(format!("Warning: {message}\n")));
    }

    fn warn_loud(&mut self, message: &str, name: &str) {
        if !self.opts.quiet {
            let name = clean(self.opts, name);
            self.warn(format!("{message} {name}"));
        }
    }

    /// Control characters in a name are almost certainly an attempt to forge
    /// terminal output, so such files are reported and skipped.
    fn is_hostile(&mut self, name: &str) -> bool {
        let bad = name.chars().any(is_control);
        if bad {
            self.warn(format!(
                "Skipping file with control characters in filename: {}",
                repr(name)
            ));
        }
        bad
    }

    fn is_excluded(&self, name: &str) -> bool {
        self.opts.exclude.iter().any(|p| fnmatch(name, p))
    }

    fn scan(&mut self, name: &str, path: PathBuf) {
        if self.patch.is_none_or(|p| p.contains_key(name)) {
            self.steps.push(Step::Scan(name.into(), path));
        }
    }

    /// Files named on the command line are scanned whatever their extension.
    pub fn arguments(&mut self) {
        let opts = self.opts;
        for f in &opts.files {
            if self.is_hostile(f) {
                continue;
            }
            let path = PathBuf::from(f);
            let kind = kind_of(&path);
            if !opts.allow_link && kind.link {
                self.warn_loud("Skipping symbolic link", f);
                self.totals.links_skipped += 1;
            } else if kind.file || f == "-" {
                self.scan(f, path);
            } else if kind.dir {
                self.visit(f, path, kind);
            } else if !path.exists() {
                // Text pasted from a web page can turn "--" into a dash.
                if f.starts_with(['\u{2013}', '\u{2014}']) {
                    self.warn_loud(
                        "Skipping non-existent filename starting with em dash or en dash",
                        f,
                    );
                } else {
                    self.warn_loud("Skipping non-existent file", f);
                }
            } else {
                self.warn_loud("Skipping non-regular file", f);
            }
        }
    }

    fn visit(&mut self, name: &str, path: PathBuf, kind: Kind) {
        if self.is_hostile(name) {
            return;
        }
        if kind.dir {
            if !self.opts.allow_link && kind.link {
                self.warn_loud("Skipping symbolic link directory", name);
                self.totals.links_skipped += 1;
                return;
            }
            let base = name.rsplit('/').next().unwrap();
            if !self.opts.follow_dot_dir && base.len() > 1 && base.starts_with('.') {
                self.warn_loud("Skipping directory with initial dot", name);
                self.totals.dot_dirs_skipped += 1;
                return;
            }
            if self.is_excluded(name) {
                return;
            }
            self.read_dir(name, &path);
        }
        // A directory called "x.c" falls through to the warning below.
        let Some(dot) = name.rfind('.') else { return };
        if name[..dot].chars().nth(1).is_none() || !EXTENSIONS.contains(&&name[dot..]) {
            return;
        }
        if !self.opts.allow_link && kind.link {
            self.warn_loud("Skipping symbolic link file", name);
            self.totals.links_skipped += 1;
        } else if !kind.file {
            self.warn_loud("Skipping non-regular file", name);
        } else if !self.is_excluded(name) {
            self.scan(name, path);
        }
    }

    fn read_dir(&mut self, name: &str, path: &PathBuf) {
        let entries = match fs::read_dir(path) {
            Ok(e) => e,
            Err(e) => {
                self.warn(format!("Cannot read directory {}: {e}", clean(self.opts, name)));
                return;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // The directory listing usually says what each entry is; only
            // symlinks and odd file systems need a separate lookup.
            let kind = match entry.file_type() {
                Ok(t) if t.is_file() => Kind { link: false, dir: false, file: true },
                Ok(t) if t.is_dir() => Kind { link: false, dir: true, file: false },
                _ => kind_of(&path),
            };
            let sep = if name.ends_with('/') { "" } else { "/" };
            let child = format!("{name}{sep}{}", entry.file_name().to_string_lossy());
            self.visit(&child, path, kind);
        }
    }
}
