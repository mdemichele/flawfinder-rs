// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
// Modified: translated from Python to Rust, December 2026.

//! Text, HTML, CSV, SARIF and SonarQube output.

use crate::hit::Hit;
use crate::opts::Opts;
use crate::pyfmt::{is_space, percent_g, strip_controls};
use crate::rules::{NAMES, RULES, VERSION};
use std::collections::HashSet;
use std::fmt::Write;

fn htmlize(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Make text safe to print: no control characters, and escaped for HTML.
pub fn clean(o: &Opts, s: &str) -> String {
    let s = strip_controls(s);
    if o.html { htmlize(&s) } else { s }
}

fn csv_row(out: &mut String, fields: &[&str]) {
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if f.contains([',', '"', '\r', '\n']) {
            let _ = write!(out, "\"{}\"", f.replace('"', "\"\""));
        } else {
            out.push_str(f);
        }
    }
    out.push_str("\r\n");
}

pub fn header(out: &mut String, o: &mut Opts) {
    if o.csv {
        csv_row(out, &[
            "File", "Line", "Column", "DefaultLevel", "Level", "Category", "Name", "Warning",
            "Suggestion", "Note", "CWEs", "Context", "Fingerprint", "ToolVersion", "RuleId",
            "HelpUri",
        ]);
        return;
    }
    if o.sarif || o.sonar || o.no_heading || o.displayed_header {
        return;
    }
    if o.html {
        let _ = write!(
            out,
            r#"<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">
<html>
<head>
<meta http-equiv="Content-type" content="text/html; charset=utf8">
<title>Flawfinder Results</title>
<meta name="author" content="David A. Wheeler">
<meta name="keywords" lang="en" content="flawfinder results, security scan">
</head>
<body>
<h1>Flawfinder Results</h1>
Here are the security scan results from
<a href="https://dwheeler.com/flawfinder">Flawfinder version {VERSION}</a>,
(C) 2001-2026 <a href="https://dwheeler.com">David A. Wheeler</a>.
"#
        );
    } else {
        let _ = writeln!(out, "Flawfinder version {VERSION}, (C) 2001-2026 David A. Wheeler.");
    }
    o.displayed_header = true;
}

/// Turn "CWE-120," into a link. Matches (CWE-([1-9][0-9]+))([,()!/]).
fn link_cwes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("CWE-") {
        out.push_str(&rest[..i]);
        let num = &rest[i + 4..];
        let len = num.bytes().take_while(u8::is_ascii_digit).count();
        let ends = matches!(num.as_bytes().get(len), Some(b',' | b'(' | b')' | b'!' | b'/'));
        if len >= 2 && !num.starts_with('0') && ends {
            let n = &num[..len];
            let _ = write!(
                out,
                "<a href=\"https://cwe.mitre.org/data/definitions/{n}.html\">CWE-{n}</a>"
            );
        } else {
            out.push_str(&rest[i..i + 4 + len]);
        }
        rest = &num[len..];
    }
    out.push_str(rest);
    out
}

fn multi_line(out: &mut String, text: &str) {
    const WIDTH: usize = 78;
    out.push(' ');
    let mut position = 2;
    for w in text.split(is_space).filter(|w| !w.is_empty()) {
        let len = w.chars().count();
        if len + position >= WIDTH {
            out.push_str("\n ");
            position = 2;
        }
        out.push(' ');
        out.push_str(w);
        position += len + 1;
    }
}

pub fn show(out: &mut String, o: &Opts, hit: &Hit) {
    if o.csv {
        let dot = |s: &str| if s.is_empty() { String::new() } else { strip_controls(s) + "." };
        csv_row(out, &[
            &strip_controls(&hit.filename),
            &hit.line.to_string(),
            &hit.column.to_string(),
            &hit.default_level.to_string(),
            &hit.level.to_string(),
            &strip_controls(&hit.category),
            &strip_controls(&hit.name),
            &(strip_controls(&hit.warning) + "."),
            &dot(&hit.suggestion),
            &strip_controls(&hit.note),
            hit.cwes(),
            &strip_controls(&hit.context_text),
            &hit.fingerprint(),
            VERSION,
            &hit.rule_id,
            &hit.help_uri(),
        ]);
        return;
    }
    if o.sarif || o.sonar {
        return;
    }
    let tag = |s: &'static str| if o.html { s } else { "" };
    let _ = write!(out, "{}{}:{}:", tag("<li>"), clean(o, &hit.filename), hit.line);
    if o.show_columns {
        let _ = write!(out, "{}:", hit.column);
    }
    let _ = write!(
        out,
        "{}  [{}] {}({}) {}{}",
        tag(" <b>"),
        hit.level,
        tag("</b> "),
        strip_controls(&hit.category),
        tag("<i> "),
        clean(o, &format!("{}:", hit.name)),
    );
    let mut main = clean(o, &format!("{}. ", hit.warning));
    if o.html {
        main = link_cwes(&main);
    }
    let suggestion = clean(o, &hit.suggestion);
    let note = clean(o, &hit.note);
    if o.single_line {
        out.push_str(&main);
        if !suggestion.is_empty() {
            let _ = write!(out, " {suggestion}.");
        }
        let _ = write!(out, " {note}");
    } else {
        if !suggestion.is_empty() {
            let _ = write!(main, "{suggestion}. ");
        }
        main.push_str(&note);
        out.push('\n');
        multi_line(out, &main);
    }
    let _ = writeln!(out, "{}", tag(" </i></li>"));
    if o.show_context {
        if o.html {
            out.push_str("<pre>\n");
        }
        let _ = writeln!(out, "{}", clean(o, &hit.context_text));
        if o.html {
            out.push_str("</pre>\n");
        }
    }
}

#[derive(Default)]
pub struct Totals {
    pub lines: u64,
    pub sloc: u64,
    pub ignored: u64,
    pub links_skipped: u64,
    pub dot_dirs_skipped: u64,
    pub encoding_errors: u64,
}

/// Print the hits and summary. Returns true if --error-level was reached.
pub fn final_results(
    out: &mut String,
    o: &Opts,
    hits: &[Hit],
    diff: Option<&[Hit]>,
    totals: &Totals,
    start: std::time::Instant,
) -> bool {
    if o.show_immediately || !o.quiet {
        out.push('\n');
        if !o.no_heading {
            out.push_str(if o.html { "<h2>Final Results</h2>\n" } else { "FINAL RESULTS:\n\n" });
        }
    }
    let known: HashSet<_> = diff.unwrap_or_default().iter().map(Hit::identity).collect();
    let mut count = 0;
    let mut per_level = [0u64; 6];
    let mut exceeded = false;
    if o.html {
        out.push_str("<ul>\n");
    }
    for hit in hits {
        if known.contains(&hit.identity()) {
            continue;
        }
        per_level[hit.level as usize] += 1;
        if hit.level as i64 >= o.minimum_level {
            show(out, o, hit);
            count += 1;
        }
        exceeded |= hit.level as i64 >= o.error_level;
    }
    if o.html {
        out.push_str("</ul>\n");
    }
    if o.no_heading {
        return exceeded;
    }

    // Lines end in <br> for HTML; some paragraphs end in <br> or a blank line.
    let br = if o.html { "<br>\n" } else { "" };
    let para = if o.html { "<br>\n" } else { "\n" };
    let eol = if o.html { " <br>\n" } else { "\n" };
    out.push_str(if o.html {
        "<h2>Analysis Summary</h2>\n<p>\n"
    } else {
        "\nANALYSIS SUMMARY:\n\n"
    });
    if count > 0 {
        let _ = write!(out, "Hits = {count}\n{br}");
    } else {
        let _ = write!(out, "No hits found.\n{br}");
    }
    if let Some((pattern, _)) = &o.required_regex {
        let _ = writeln!(out, "Hits limited to regular expression {pattern}");
    }
    let _ = write!(out, "Lines analyzed = {}", totals.lines);
    let secs = start.elapsed().as_secs_f64();
    if secs > 0.0 && !o.omit_time {
        let rate = totals.lines as f64 / secs;
        let _ = write!(out, " in approximately {secs:.2} seconds ({rate:.0} lines/second)");
    }
    let _ = write!(out, "\n{br}Physical Source Lines of Code (SLOC) = {}\n{br}", totals.sloc);
    out.push_str("Hits@level =");
    for (i, n) in per_level.iter().enumerate() {
        let _ = write!(out, " [{i}] {n:3}");
    }
    let _ = write!(out, "{eol}Hits@level+ =");
    let and_up: Vec<u64> = (0..6).map(|i| per_level[i..].iter().sum()).collect();
    for (i, n) in and_up.iter().enumerate() {
        let _ = write!(out, " [{i}+] {n:3}");
    }
    out.push_str(eol);
    if totals.sloc > 0 {
        out.push_str("Hits/KSLOC@level+ =");
        for (i, n) in and_up.iter().enumerate() {
            let rate = percent_g(*n as f64 * 1000.0 / totals.sloc as f64);
            let _ = write!(out, " [{i}+] {rate:>3}");
        }
    }
    out.push_str(eol);
    if totals.links_skipped > 0 {
        let _ = write!(
            out,
            "Symlinks skipped = {} (--allowlink overrides but see doc for security issue)\n{br}",
            totals.links_skipped
        );
    }
    if totals.dot_dirs_skipped > 0 {
        let _ = write!(
            out,
            "Dot directories skipped = {} (--followdotdir overrides)\n{br}",
            totals.dot_dirs_skipped
        );
    }
    if totals.encoding_errors > 0 {
        let _ = write!(
            out,
            "Files with encoding errors (skipped) = {}\n{br}",
            totals.encoding_errors
        );
    }
    if totals.ignored > 0 {
        let _ = write!(
            out,
            "Suppressed hits = {} (use --neverignore to show them)\n{br}",
            totals.ignored
        );
    }
    let _ = write!(out, "Minimum risk level = {}\n{para}", o.minimum_level);
    if count > 0 {
        let _ = write!(
            out,
            "Not every hit is necessarily a security vulnerability.\n\
             You can inhibit a report by adding a comment in this form:\n\
             // flawfinder: ignore\n\
             Make *sure* it's a false positive!\n\
             You can use the option --neverignore to show these.\n{para}"
        );
    }
    let _ = write!(
        out,
        "There may be other security vulnerabilities; review your code!\n{br}"
    );
    out.push_str(if o.html {
        "See '<a href=\"https://dwheeler.com/secure-programs\">Secure Programming HOWTO</a>'\n\
         (<a href=\"https://dwheeler.com/secure-programs\">https://dwheeler.com/secure-programs</a>) for more information.\n\
         </body>\n</html>\n"
    } else {
        "See 'Secure Programming HOWTO'\n\
         (https://dwheeler.com/secure-programs) for more information.\n"
    });
    exceeded
}

pub fn list_rules(out: &mut String, o: &Opts) {
    if !o.sonar {
        let mut names: Vec<_> = NAMES.to_vec();
        names.sort();
        for (name, idx) in names {
            let r = &RULES[idx as usize];
            let _ = writeln!(out, "{name}\t{}\t{}", r.level, r.warning);
        }
        return;
    }
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rules>\n");
    for (name, idx) in NAMES {
        let r = &RULES[*idx as usize];
        let title = match r.category {
            "access" => "Unsafe privileges could occur using function",
            "buffer" => "Buffer overflow using function",
            "crypto" => "Insecure cryptography using function",
            "format" => "Format string vulnerability using function",
            "input" => "Input from outside program using function",
            "integer" => "Integer overflow could occur using function",
            "misc" => "Miscellaneous finding using function",
            "obsolete" => "Obsolete function",
            "race" => "Race condition using function",
            "random" => "Insecure random function",
            "shell" => "Program execution using function",
            "tmpfile" => "Temporary file vulnerability using function",
            "free" => "Avoid usage of function",
            other => unreachable!("category {other}"),
        };
        let severity = ["INFO", "INFO", "MINOR", "MAJOR", "CRITICAL", "BLOCKER"][r.level as usize];
        let gap = if r.suggestion.is_empty() { "" } else { " " };
        let _ = write!(
            out,
            "\t<rule>\n\t\t<key>flawfinder.{name}</key>\n\
             \t\t<name>{title} \"{name}\"</name>\n\
             \t\t<description><![CDATA[{}.{gap}{}]]></description>\n\
             \t\t<internalKey>flawfinder/{name}</internalKey>\n\
             \t\t<severity>{severity}</severity>\n\
             \t\t<type>VULNERABILITY</type>\n\
             \t\t<tag>cwe</tag>\n\t\t<tag>flawfinder</tag>\n\
             \t\t<remediationFunction>CONSTANT_ISSUE</remediationFunction>\n\
             \t\t<remediationFunctionBaseEffort>2min</remediationFunctionBaseEffort>\n\
             \t</rule>\n",
            r.warning, r.suggestion
        );
    }
    out.push_str("</rules>\n");
}

/// `xml.sax.saxutils.quoteattr()`.
fn quote_attr(s: &str) -> String {
    let s = htmlize(s).replace('\n', "&#10;").replace('\r', "&#13;").replace('\t', "&#9;");
    match (s.contains('"'), s.contains('\'')) {
        (true, true) => format!("\"{}\"", s.replace('"', "&quot;")),
        (true, false) => format!("'{s}'"),
        _ => format!("\"{s}\""),
    }
}

pub fn sonar(out: &mut String, hits: &[Hit]) {
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<results>\n");
    let mut last: Option<(&str, String)> = None;
    for hit in hits {
        let path = match &last {
            Some((name, path)) if *name == &*hit.filename => path.clone(),
            _ => {
                let p = std::fs::canonicalize(&*hit.filename)
                    .or_else(|_| std::path::absolute(&*hit.filename))
                    .map_or(hit.filename.to_string(), |p| p.to_string_lossy().into_owned());
                last = Some((&hit.filename, p.clone()));
                p
            }
        };
        let _ = writeln!(
            out,
            "\t<error id={} file={} line=\"{}\" column=\"{}\" msg={} />",
            quote_attr(&format!("flawfinder.{}", hit.name)),
            quote_attr(&path),
            hit.line,
            hit.column,
            quote_attr(&hit.warning)
        );
    }
    out.push_str("</results>\n");
}

/// Ordered JSON, printed like Python's json.dumps(indent=2).
enum Json {
    Str(String),
    Int(i64),
    Float(f64),
    Arr(Vec<Json>),
    Obj(Vec<(&'static str, Json)>),
}

fn s(v: impl Into<String>) -> Json {
    Json::Str(v.into())
}

impl Json {
    fn write(&self, out: &mut String, depth: usize) {
        let pad = |out: &mut String, d: usize| {
            out.push('\n');
            out.extend(std::iter::repeat_n("  ", d));
        };
        match self {
            Json::Str(v) => json_str(out, v),
            Json::Int(v) => {
                let _ = write!(out, "{v}");
            }
            Json::Float(v) => {
                let _ = write!(out, "{v:?}");
            }
            Json::Arr(v) if v.is_empty() => out.push_str("[]"),
            Json::Arr(v) => {
                out.push('[');
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    pad(out, depth + 1);
                    x.write(out, depth + 1);
                }
                pad(out, depth);
                out.push(']');
            }
            Json::Obj(v) => {
                out.push('{');
                for (i, (k, x)) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    pad(out, depth + 1);
                    json_str(out, k);
                    out.push_str(": ");
                    x.write(out, depth + 1);
                }
                pad(out, depth);
                out.push('}');
            }
        }
    }
}

fn json_str(out: &mut String, v: &str) {
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            c => {
                for u in c.encode_utf16(&mut [0; 2]) {
                    let _ = write!(out, "\\u{u:04x}");
                }
            }
        }
    }
    out.push('"');
}

fn sarif_level(level: u8) -> Json {
    s(match level {
        4.. => "error",
        3 => "warning",
        _ => "note",
    })
}

fn with_period(text: &str) -> String {
    if text.ends_with('.') { text.to_string() } else { format!("{text}.") }
}

fn uri_path(path: &str) -> String {
    let p = path.replace('\\', "/");
    let mut p = p.as_str();
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    let mut out = String::from(if p.starts_with('-') { "./" } else { "" });
    for b in p.bytes() {
        if b.is_ascii_alphanumeric() || b"_.-~/".contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

const TAXONOMY_GUID: &str = "FFC64C90-42B6-44CE-8BEB-F6B7DAE649E5";

fn sarif_rule(hit: &Hit) -> Json {
    let relationships = hit
        .cwes()
        .split([',', '/'])
        .map(crate::pyfmt::strip)
        .filter(|c| !c.is_empty())
        .map(|cwe| {
            Json::Obj(vec![
                ("target", Json::Obj(vec![
                    ("id", s(cwe.replace('!', ""))),
                    ("toolComponent", Json::Obj(vec![
                        ("name", s("CWE")),
                        ("guid", s(TAXONOMY_GUID)),
                    ])),
                ])),
                ("kinds", Json::Arr(vec![s(if cwe.ends_with('!') {
                    "incomparable"
                } else {
                    "relevant"
                })])),
            ])
        })
        .collect();
    Json::Obj(vec![
        ("id", s(&*hit.rule_id)),
        ("name", s(format!("{}/{}", hit.category, hit.name))),
        ("shortDescription", Json::Obj(vec![("text", s(with_period(&hit.warning)))])),
        ("defaultConfiguration", Json::Obj(vec![("level", sarif_level(hit.default_level))])),
        ("helpUri", s(hit.help_uri())),
        ("relationships", Json::Arr(relationships)),
    ])
}

fn sarif_result(hit: &Hit) -> Json {
    let message = with_period(&format!("{}/{}:{}", hit.category, hit.name, hit.warning));
    Json::Obj(vec![
        ("ruleId", s(&*hit.rule_id)),
        ("level", sarif_level(hit.level)),
        ("message", Json::Obj(vec![("text", s(message))])),
        ("locations", Json::Arr(vec![Json::Obj(vec![("physicalLocation", Json::Obj(vec![
            ("artifactLocation", Json::Obj(vec![
                ("uri", s(uri_path(&hit.filename))),
                ("uriBaseId", s("SRCROOT")),
            ])),
            ("region", Json::Obj(vec![
                ("startLine", Json::Int(hit.line)),
                ("startColumn", Json::Int(hit.column as i64)),
                ("endColumn", Json::Int(hit.context_text.chars().count() as i64 + 1)),
                ("snippet", Json::Obj(vec![("text", s(&*hit.context_text))])),
            ])),
        ]))])])),
        ("fingerprints", Json::Obj(vec![("contextHash/v1", s(hit.fingerprint()))])),
        ("rank", Json::Float(hit.level as f64 * 0.2)),
    ])
}

pub fn sarif(out: &mut String, hits: &[Hit]) {
    let mut seen = HashSet::new();
    let rules = hits.iter().filter(|h| seen.insert(&*h.rule_id)).map(sarif_rule).collect();
    let driver = Json::Obj(vec![
        ("name", s("Flawfinder")),
        ("version", s(VERSION)),
        ("informationUri", s("https://dwheeler.com/flawfinder/")),
        ("rules", Json::Arr(rules)),
        ("supportedTaxonomies", Json::Arr(vec![Json::Obj(vec![
            ("name", s("CWE")),
            ("guid", s(TAXONOMY_GUID)),
        ])])),
    ]);
    let taxonomy = Json::Obj(vec![
        ("location", Json::Obj(vec![(
            "uri",
            s("https://raw.githubusercontent.com/sarif-standard/taxonomies/main/CWE_v4.4.sarif"),
        )])),
        ("guid", s(TAXONOMY_GUID)),
    ]);
    Json::Obj(vec![
        ("$schema", s("https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json")),
        ("version", s("2.1.0")),
        ("runs", Json::Arr(vec![Json::Obj(vec![
            ("tool", Json::Obj(vec![("driver", driver)])),
            ("columnKind", s("utf16CodeUnits")),
            ("results", Json::Arr(hits.iter().map(sarif_result).collect())),
            ("externalPropertyFileReferences", Json::Obj(vec![(
                "taxonomies",
                Json::Arr(vec![taxonomy]),
            )])),
        ])])),
    ])
    .write(out, 0);
    out.push('\n');
}
