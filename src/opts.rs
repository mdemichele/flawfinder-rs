// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
// Modified: translated from Python to Rust, December 2026.

//! Command-line parsing, following Python's getopt rules: options stop at the
//! first file name, and long options may be shortened to a unique prefix.

use crate::output;
use crate::pyfmt::parse_int;
use crate::rules::VERSION;
use std::io::Write;

#[derive(Default)]
pub struct Opts {
    pub show_context: bool,
    pub show_columns: bool,
    pub quiet: bool,
    pub no_heading: bool,
    pub show_inputs: bool,
    pub false_positive: bool,
    pub allow_link: bool,
    pub omit_time: bool,
    pub follow_dot_dir: bool,
    pub list_rules: bool,
    pub html: bool,
    pub single_line: bool,
    pub csv: bool,
    pub sarif: bool,
    pub sonar: bool,
    pub show_immediately: bool,
    pub never_ignore: bool,
    pub minimum_level: i64,
    pub error_level: i64,
    pub exclude: Vec<String>,
    pub required_regex: Option<(String, fancy_regex::Regex)>,
    pub patch_file: String,
    pub load_hitlist: Option<String>,
    pub save_hitlist: Option<String>,
    pub diff_hitlist: Option<String>,
    pub jobs: Option<usize>,
    pub files: Vec<String>,
    pub displayed_header: bool,
}

const SHORT: &str = "ce:m:nih?CSDQHIFP:";
const LONG: &[&str] = &[
    "context", "minlevel=", "immediate", "inputs", "input", "nolink", "falsepositive",
    "falsepositives", "columns", "listrules", "omittime", "allowlink", "patch=", "followdotdir",
    "neverignore", "regex=", "quiet", "dataonly", "html", "singleline", "csv", "error-level=",
    "sarif", "sonar", "loadhitlist=", "savehitlist=", "diffhitlist=", "version", "help",
    "exclude=", "jobs=",
];

pub fn usage() -> String {
    let extra = "  Added in the Rust version:\n  --jobs=N    Scan N files at a time (default: one per CPU core).\n\n";
    include_str!("usage.txt").replacen("  Hitlist Management:", &format!("{extra}  Hitlist Management:"), 1)
}

type Parsed = (Vec<(String, String)>, Vec<String>);

fn getopt(args: &[String]) -> Result<Parsed, String> {
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') && args[i] != "-" {
        let arg = &args[i];
        i += 1;
        if arg == "--" {
            break;
        }
        if let Some(body) = arg.strip_prefix("--") {
            let (name, value) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let matches: Vec<&&str> = LONG.iter().filter(|o| o.starts_with(name)).collect();
            let full = if matches.is_empty() {
                return Err(format!("option --{name} not recognized"));
            } else if let Some(exact) = matches.iter().find(|o| o.trim_end_matches('=') == name) {
                exact
            } else if matches.len() > 1 {
                return Err(format!("option --{name} not a unique prefix"));
            } else {
                matches[0]
            };
            let value = match (full.strip_suffix('='), value) {
                (Some(_), Some(v)) => v,
                (Some(f), None) => {
                    i += 1;
                    args.get(i - 1).cloned().ok_or(format!("option --{f} requires argument"))?
                }
                (None, Some(_)) => return Err(format!("option --{full} must not have an argument")),
                (None, None) => String::new(),
            };
            opts.push((format!("--{}", full.trim_end_matches('=')), value));
        } else {
            let mut rest = &arg[1..];
            while let Some(c) = rest.chars().next() {
                rest = &rest[c.len_utf8()..];
                let at = SHORT.find(c).filter(|_| c != ':');
                let at = at.ok_or(format!("option -{c} not recognized"))?;
                let mut value = String::new();
                if SHORT[at + 1..].starts_with(':') {
                    if rest.is_empty() {
                        i += 1;
                        value = args.get(i - 1).cloned().ok_or(format!("option -{c} requires argument"))?;
                    } else {
                        value = rest.to_string();
                        rest = "";
                    }
                }
                opts.push((format!("-{c}"), value));
            }
        }
    }
    Ok((opts, args[i..].to_vec()))
}

/// Parse the command line, or return the exit status to stop with.
pub fn parse(args: &[String], out: &mut dyn Write) -> Result<Opts, i32> {
    let mut o = Opts { minimum_level: 1, error_level: 999, ..Default::default() };
    let (parsed, files) = match getopt(args) {
        Ok(p) => p,
        Err(e) => {
            let _ = write!(out, "*** getopt error: {e}\n{}", usage());
            return Err(16);
        }
    };
    o.files = files;
    let int = |opt: &str, v: &str| {
        parse_int(v).ok_or_else(|| {
            eprintln!("Error: {opt} needs a whole number, not {v:?}");
            1
        })
    };
    for (opt, value) in parsed {
        match opt.as_str() {
            "--context" | "-c" => o.show_context = true,
            "--columns" | "-C" => o.show_columns = true,
            "--quiet" | "-Q" => o.quiet = true,
            "--dataonly" | "-D" => o.no_heading = true,
            "--inputs" | "--input" | "-I" => {
                o.show_inputs = true;
                o.minimum_level = 0;
            }
            "--falsepositive" | "-F" => o.false_positive = true,
            // Upstream accepts this spelling but, by a typo, never acts on it.
            "--falsepositives" => {}
            "--nolink" => o.allow_link = false,
            "--allowlink" => o.allow_link = true,
            "--omittime" => o.omit_time = true,
            "--followdotdir" => o.follow_dot_dir = true,
            "--listrules" => o.list_rules = true,
            "--html" | "-H" => {
                o.html = true;
                o.single_line = false;
            }
            "--minlevel" | "-m" => o.minimum_level = int(&opt, &value)?,
            "--error-level" => o.error_level = int(&opt, &value)?,
            "--jobs" => o.jobs = Some(int(&opt, &value)?.clamp(1, 1024) as usize),
            "--singleline" | "-S" => o.single_line = true,
            "--csv" => {
                o.csv = true;
                o.quiet = true;
                o.no_heading = true;
            }
            "--sarif" | "--sonar" => {
                o.sarif = opt == "--sarif";
                o.sonar = !o.sarif;
                o.quiet = true;
                o.no_heading = true;
            }
            "--exclude" => o.exclude.push(value),
            "--immediate" | "-i" => o.show_immediately = true,
            "--neverignore" | "-n" => o.never_ignore = true,
            "--regex" | "-e" => match fancy_regex::Regex::new(&value) {
                Ok(re) if !value.is_empty() => o.required_regex = Some((value, re)),
                Ok(_) => o.required_regex = None,
                Err(e) => {
                    eprintln!("Error: invalid regular expression: {e}");
                    return Err(1);
                }
            },
            "--patch" | "-P" => {
                // Patched lines may sit under old ignore comments, so show all.
                o.patch_file = value;
                o.never_ignore = true;
            }
            "--loadhitlist" => {
                hitlist_notice(&mut o, out, "Loading hits from", &value);
                o.load_hitlist = Some(value).filter(|v| !v.is_empty());
            }
            "--savehitlist" => {
                hitlist_notice(&mut o, out, "Saving hitlist to", &value);
                o.save_hitlist = Some(value).filter(|v| !v.is_empty());
            }
            "--diffhitlist" => {
                hitlist_notice(&mut o, out, "Showing hits not in", &value);
                o.diff_hitlist = Some(value).filter(|v| !v.is_empty());
            }
            "--version" => {
                let _ = writeln!(out, "{VERSION}");
                return Err(0);
            }
            "--help" | "-h" | "-?" => {
                let _ = write!(out, "{}", usage());
                return Err(0);
            }
            _ => unreachable!("option {opt} not handled"),
        }
    }
    if o.html && o.list_rules {
        let _ = writeln!(out, "You cannot list rules in HTML format");
        return Err(20);
    }
    Ok(o)
}

fn hitlist_notice(o: &mut Opts, out: &mut dyn Write, what: &str, path: &str) {
    let mut s = String::new();
    output::header(&mut s, o);
    if !o.no_heading {
        s.push_str(&format!("{what} {path}\n"));
    }
    let _ = out.write_all(s.as_bytes());
}
