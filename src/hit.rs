// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from flawfinder, Copyright (C) 2001-2026 David A. Wheeler.
// Modified: translated from Python to Rust, December 2026.

//! A reported warning, and saving/loading lists of them.

use crate::pyfmt::strip;
use crate::rules::Rule;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::sync::Arc;

type Text = Cow<'static, str>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hit {
    #[serde(with = "arc_str")]
    pub filename: Arc<str>,
    pub line: i64,
    pub column: usize,
    pub level: u8,
    pub default_level: u8,
    pub category: Text,
    pub name: Text,
    pub warning: Text,
    pub suggestion: Text,
    pub note: Text,
    pub rule_id: Text,
    pub context_text: String,
    /// Which input file produced this; only meaningful during a scan.
    #[serde(skip)]
    pub job: usize,
}

mod arc_str {
    use super::*;
    pub fn serialize<S: serde::Serializer>(v: &Arc<str>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(v)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Arc<str>, D::Error> {
        String::deserialize(d).map(Arc::from)
    }
}

impl Hit {
    pub fn new(rule: &'static Rule, name: &'static str) -> Self {
        Hit {
            filename: Arc::from(""),
            line: 0,
            column: 0,
            level: rule.level,
            default_level: rule.level,
            category: rule.category.into(),
            name: name.into(),
            warning: rule.warning.into(),
            suggestion: rule.suggestion.into(),
            note: "".into(),
            rule_id: rule.ruleid.into(),
            context_text: String::new(),
            job: 0,
        }
    }

    /// The CWE identifiers in the warning, e.g. "CWE-119!/CWE-120".
    pub fn cwes(&self) -> &str {
        self.warning
            .find("(CWE-")
            .and_then(|i| self.warning[i + 1..].split_once(')'))
            .map_or("", |(cwes, _)| cwes)
    }

    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(strip(&self.context_text).as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn help_uri(&self) -> String {
        let first = self.cwes().split("CWE-").skip(1).find_map(|s| {
            let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
            (end > 0).then(|| &s[..end])
        });
        match first {
            Some(n) => format!("https://cwe.mitre.org/data/definitions/{n}.html"),
            None => format!("https://dwheeler.com/flawfinder#{}", self.rule_id),
        }
    }

    /// Upstream's definition of "the same hit", used by --diffhitlist.
    pub fn identity(&self) -> (&str, i64, usize, u8, &str) {
        (&self.filename, self.line, self.column, self.level, &self.name)
    }
}

#[derive(Serialize, Deserialize)]
struct HitFile<T> {
    format: String,
    hits: T,
}
const FORMAT: &str = "flawfinder-rs-hitlist-1";

pub fn save(path: &str, hits: &[Hit]) -> Result<(), String> {
    let file = HitFile { format: FORMAT.into(), hits };
    let json = serde_json::to_vec(&file).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| format!("cannot write {path}: {e}"))
}

pub fn load(path: &str) -> Result<Vec<Hit>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    if bytes.first() == Some(&0x80) {
        return Err(format!(
            "{path} is a Python pickle saved by the original flawfinder; \
             save the hitlist again with this version"
        ));
    }
    let file: HitFile<Vec<Hit>> =
        serde_json::from_slice(&bytes).map_err(|e| format!("cannot parse {path}: {e}"))?;
    if file.format != FORMAT {
        return Err(format!("{path}: unknown hitlist format {:?}", file.format));
    }
    if file.hits.iter().any(|h| h.level > 5) {
        return Err(format!("{path}: hit with an invalid risk level"));
    }
    Ok(file.hits)
}
