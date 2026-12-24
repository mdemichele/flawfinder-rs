// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
// Modified: translated from Python to Rust, December 2026.

//! flawfinder-rs: a Rust port of flawfinder.
//!
//! Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
//! This program is free software; you can redistribute it and/or modify it
//! under the terms of the GNU General Public License, version 2 or (at your
//! option) any later version. It comes with ABSOLUTELY NO WARRANTY; see the
//! COPYING file for details.

mod hit;
mod hooks;
mod opts;
mod output;
mod patch;
mod pyfmt;
mod rules;
mod scan;
mod walk;

use hit::Hit;
use opts::Opts;
use output::Totals;
use patch::Patch;
use scan::{RuleTable, Scanner};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Instant;
use walk::{Step, Walker};

const ENCODING_HELP: &str = "
This file isn't valid UTF-8, so it was not scanned.
Convert it first, for example with: iconv -f ISO-8859-1 -t UTF-8
";

struct Report {
    out: String,
    err: String,
    hits: Vec<Hit>,
    lines: u64,
    sloc: u64,
    ignored: u64,
    encoding_error: bool,
    /// The file could not be opened, which stops the whole run.
    fatal: bool,
}

fn read_source(name: &str, path: &Path) -> std::io::Result<Vec<u8>> {
    if name == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf)?;
        return Ok(buf);
    }
    std::fs::read(path)
}

fn process_file(
    s: &Scanner,
    job: usize,
    name: &Arc<str>,
    path: &Path,
    patch: Option<&Patch>,
    hits: &mut Vec<Hit>,
) -> Report {
    let mut r = Report {
        out: String::new(),
        err: String::new(),
        hits: vec![],
        lines: 0,
        sloc: 0,
        ignored: 0,
        encoding_error: false,
        fatal: false,
    };
    let shown = output::clean(s.opts, name);
    let bytes = match read_source(name, path) {
        Ok(b) => b,
        Err(_) => {
            r.out = format!("Error: failed to open {shown}\n");
            r.fatal = true;
            return r;
        }
    };
    if !s.opts.quiet {
        let br = if s.opts.html { " <br>" } else { "" };
        r.out = format!("Examining {shown}{br}\n");
    }
    let mut text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            let why = pyfmt::decode_error(e.as_bytes());
            r.out.push_str(&format!(
                "Warning: encoding error in {shown} -- skipping file.\n{why}\n{ENCODING_HELP}"
            ));
            r.encoding_error = true;
            return r;
        }
    };
    if memchr::memchr(b'\r', text.as_bytes()).is_some() {
        text = text.replace("\r\n", "\n").replace('\r', "\n");
    }
    let only_lines = patch.map(|p| &p[&**name]);
    let tally = s.scan(name, job, &text, only_lines, hits);
    r.out.push_str(&tally.out);
    r.err = tally.err;
    r.lines = tally.lines;
    r.sloc = tally.sloc;
    r.ignored = tally.ignored;
    r
}

/// Scan every file on a pool of threads, printing in order as results arrive.
fn scan_all(
    o: &Opts,
    steps: &[Step],
    patch: Option<&Patch>,
    totals: &mut Totals,
    out: &mut dyn Write,
) -> Result<Vec<Hit>, i32> {
    // A file named twice is scanned twice, by one thread, because an ignore
    // comment also applies to that file's earlier hits.
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for (i, step) in steps.iter().enumerate() {
        if let Step::Scan(name, _) = step {
            let g = *by_name.entry(name).or_insert(groups.len());
            if g == groups.len() {
                groups.push(vec![]);
            }
            groups[g].push(i);
        }
    }

    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = o.jobs.unwrap_or(cores).min(groups.len()).max(1);
    let rules = RuleTable::new();
    let patterns = hooks::Patterns::new();
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<(usize, Report)>();
    let mut all = Vec::new();

    std::thread::scope(|scope| {
        for _ in 0..threads {
            let tx = tx.clone();
            let s = Scanner { opts: o, rules: &rules, patterns: patterns.clone() };
            let (groups, next) = (&groups, &next);
            scope.spawn(move || {
                while let Some(group) = groups.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let mut hits = Vec::new();
                    let mut reports: Vec<(usize, Report)> = Vec::new();
                    for &i in group {
                        let Step::Scan(name, path) = &steps[i] else { unreachable!() };
                        reports.push((i, process_file(&s, i, name, path, patch, &mut hits)));
                    }
                    for hit in hits {
                        let r = reports.iter_mut().find(|(i, _)| *i == hit.job).unwrap();
                        r.1.hits.push(hit);
                    }
                    for r in reports {
                        if tx.send(r).is_err() {
                            return;
                        }
                    }
                }
            });
        }
        drop(tx);

        let mut waiting: BTreeMap<usize, Report> = BTreeMap::new();
        for (i, step) in steps.iter().enumerate() {
            let Step::Scan(..) = step else {
                if let Step::Warn(w) = step {
                    eprint!("{w}");
                }
                continue;
            };
            let r = loop {
                if let Some(r) = waiting.remove(&i) {
                    break r;
                }
                let (j, r) = rx.recv().expect("a scanning thread stopped early");
                waiting.insert(j, r);
            };
            emit(out, &r.out);
            if !r.err.is_empty() {
                eprint!("{}", r.err);
            }
            if r.fatal {
                let _ = out.flush();
                std::process::exit(14);
            }
            all.extend(r.hits);
            totals.lines += r.lines;
            totals.sloc += r.sloc;
            totals.ignored += r.ignored;
            totals.encoding_errors += r.encoding_error as u64;
        }
    });
    Ok(all)
}

/// Write to stdout, stopping quietly if the reader (such as `head`) has gone.
fn emit(out: &mut dyn Write, text: &str) {
    if out.write_all(text.as_bytes()).is_err() {
        std::process::exit(1);
    }
}

fn fail(e: String) -> i32 {
    eprintln!("Error: {e}");
    1
}

fn run(out: &mut dyn Write) -> Result<i32, i32> {
    let start = Instant::now();
    let args: Vec<String> =
        std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let mut o = opts::parse(&args, out)?;

    let mut buf = String::new();
    output::header(&mut buf, &mut o);
    if !o.no_heading {
        buf.push_str(&format!(
            "Number of rules (primarily dangerous function names) in C/C++ ruleset: {}\n",
            rules::NAMES.len()
        ));
        if o.html {
            buf.push_str("<p>\n");
        }
    }
    if o.list_rules {
        output::list_rules(&mut buf, &o);
        emit(out, &buf);
        return Ok(0);
    }
    emit(out, &buf);

    let mut totals = Totals::default();
    let mut hits;
    if let Some(path) = &o.load_hitlist {
        hits = hit::load(path).map_err(fail)?;
    } else {
        let patch = if o.patch_file.is_empty() {
            None
        } else {
            let mut msg = String::new();
            let loaded = patch::load(&o, &mut msg);
            emit(out, &msg);
            Some(loaded?)
        };
        if o.files.is_empty() {
            emit(out, "*** No input files\n");
            return Ok(0);
        }
        let mut w =
            Walker { opts: &o, patch: patch.as_ref(), steps: vec![], totals: Totals::default() };
        w.arguments();
        totals = w.totals;
        hits = scan_all(&o, &w.steps, patch.as_ref(), &mut totals, out)?;
    }

    let mut exceeded = false;
    let mut buf = String::new();
    if o.sarif {
        output::sarif(&mut buf, &hits);
    } else if o.sonar {
        output::sonar(&mut buf, &hits);
    } else {
        hits.sort_by(|a, b| {
            (b.level, &a.filename, a.line, a.column, &a.name)
                .cmp(&(a.level, &b.filename, b.line, b.column, &b.name))
        });
        let diff = match &o.diff_hitlist {
            Some(path) => Some(hit::load(path).map_err(fail)?),
            None => None,
        };
        exceeded = output::final_results(&mut buf, &o, &hits, diff.as_deref(), &totals, start);
    }
    emit(out, &buf);
    if let Some(path) = &o.save_hitlist {
        if !o.quiet {
            emit(out, &format!("Saving hitlist to {path}\n"));
        }
        hit::save(path, &hits).map_err(fail)?;
    }
    Ok(if totals.encoding_errors > 0 { 15 } else { exceeded as i32 })
}

fn main() {
    let mut out = std::io::BufWriter::with_capacity(1 << 16, std::io::stdout().lock());
    let status = run(&mut out).unwrap_or_else(|e| e);
    let _ = out.flush();
    std::process::exit(status);
}

