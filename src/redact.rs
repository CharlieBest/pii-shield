//! Redaction with a per-request vault so the original values can be put back into the model's reply.

use crate::detect::{Detector, Finding, Kind};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Reversible: `[EMAIL_1]`, restored in the reply. Default.
    #[default]
    Token,
    /// Irreversible: `[EMAIL]`.
    Mask,
    /// Irreversible but consistent across requests: `[EMAIL:3f9a1c2e]` (salted SHA-256).
    Hash,
}

/// Holds token -> original for one request. Same value always gets the same token.
#[derive(Debug, Default)]
pub struct Vault {
    by_value: HashMap<String, String>,
    by_token: HashMap<String, String>,
    counters: HashMap<String, usize>,
    pub counts: BTreeMap<String, usize>,
}

impl Vault {
    fn token_for(&mut self, f: &Finding, mode: Mode, salt: &str) -> String {
        let label = f.kind.label();
        *self.counts.entry(label.clone()).or_default() += 1;
        match mode {
            Mode::Mask => format!("[{label}]"),
            Mode::Hash => {
                let h = Sha256::digest(format!("{salt}:{}", f.value.to_lowercase()).as_bytes());
                format!(
                    "[{label}:{}]",
                    h.iter()
                        .take(4)
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                )
            }
            Mode::Token => {
                let key = format!("{label}\u{0}{}", f.value.to_lowercase());
                if let Some(t) = self.by_value.get(&key) {
                    return t.clone();
                }
                let n = self.counters.entry(label.clone()).or_default();
                *n += 1;
                let t = format!("[{label}_{n}]");
                self.by_value.insert(key, t.clone());
                self.by_token.insert(t.clone(), f.value.clone());
                t
            }
        }
    }

    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }

    pub fn kinds(&self) -> Vec<String> {
        self.counts.keys().cloned().collect()
    }

    /// Put original values back. Longest tokens first so [EMAIL_10] isn't clobbered by [EMAIL_1].
    pub fn restore(&self, text: &str) -> String {
        let mut toks: Vec<(&String, &String)> = self.by_token.iter().collect();
        toks.sort_by_key(|(t, _)| std::cmp::Reverse(t.len()));
        let mut out = text.to_string();
        for (t, v) in toks {
            out = out.replace(t.as_str(), v);
        }
        out
    }
}

pub struct Redactor {
    pub detector: Detector,
    pub mode: Mode,
    pub salt: String,
    pub block: Vec<Kind>,
}

pub struct Redacted {
    pub text: String,
    pub blocked: Vec<String>,
}

impl Redactor {
    pub fn redact(&self, text: &str, vault: &mut Vault) -> Redacted {
        let findings = self.detector.find(text);
        let blocked: Vec<String> = findings
            .iter()
            .filter(|f| self.block.contains(&f.kind))
            .map(|f| f.kind.label())
            .collect();
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for f in &findings {
            out.push_str(&text[last..f.start]);
            out.push_str(&vault.token_for(f, self.mode, &self.salt));
            last = f.end;
        }
        out.push_str(&text[last..]);
        Redacted { text: out, blocked }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::DetectConfig;

    fn redactor(mode: Mode) -> Redactor {
        Redactor {
            detector: Detector::new(&DetectConfig::default()).unwrap(),
            mode,
            salt: "s".into(),
            block: vec![Kind::Secret],
        }
    }

    #[test]
    fn token_round_trip_and_consistency() {
        let r = redactor(Mode::Token);
        let mut v = Vault::default();
        let out = r
            .redact(
                "Mail a@x.com, then b@y.com, then A@X.com again. Call 07700 900101.",
                &mut v,
            )
            .text;
        assert_eq!(
            out,
            "Mail [EMAIL_1], then [EMAIL_2], then [EMAIL_1] again. Call [PHONE_1]."
        );
        assert_eq!(
            v.restore("I've emailed [EMAIL_1] and [EMAIL_2] and called [PHONE_1]"),
            "I've emailed a@x.com and b@y.com and called 07700 900101"
        );
        assert_eq!(v.counts["EMAIL"], 3);
    }

    #[test]
    fn restore_handles_double_digit_tokens() {
        let r = redactor(Mode::Token);
        let mut v = Vault::default();
        let text: String = (1..=11).map(|i| format!("u{i}@x.com ")).collect();
        let red = r.redact(&text, &mut v).text;
        assert!(red.contains("[EMAIL_11]"));
        assert_eq!(v.restore(&red), text);
    }

    #[test]
    fn mask_and_hash_modes() {
        let mut v = Vault::default();
        assert_eq!(
            redactor(Mode::Mask).redact("x a@x.com", &mut v).text,
            "x [EMAIL]"
        );
        let h1 = redactor(Mode::Hash)
            .redact("a@x.com", &mut Vault::default())
            .text;
        let h2 = redactor(Mode::Hash)
            .redact("A@x.com", &mut Vault::default())
            .text;
        assert_eq!(h1, h2);
        assert!(h1.starts_with("[EMAIL:") && !h1.contains("a@x"));
    }

    #[test]
    fn secrets_are_flagged_for_blocking() {
        let r =
            redactor(Mode::Token).redact("use AKIAABCDEFGHIJKLMNOP please", &mut Vault::default());
        assert_eq!(r.blocked, vec!["SECRET"]);
    }
}
