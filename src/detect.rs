//! PII detectors. Regex finds candidates; checksums (Luhn, IBAN mod-97) remove false positives.

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Kind {
    Email,
    Phone,
    Card,
    NiNumber,
    Postcode,
    Iban,
    IpAddress,
    Secret,
    Name,
    Custom(String),
}

impl Kind {
    pub fn label(&self) -> String {
        match self {
            Kind::Email => "EMAIL".into(),
            Kind::Phone => "PHONE".into(),
            Kind::Card => "CARD".into(),
            Kind::NiNumber => "NI_NUMBER".into(),
            Kind::Postcode => "POSTCODE".into(),
            Kind::Iban => "IBAN".into(),
            Kind::IpAddress => "IP".into(),
            Kind::Secret => "SECRET".into(),
            Kind::Name => "NAME".into(),
            Kind::Custom(l) => l.to_uppercase(),
        }
    }

    pub fn parse(s: &str) -> Kind {
        match s.to_uppercase().as_str() {
            "EMAIL" => Kind::Email,
            "PHONE" => Kind::Phone,
            "CARD" => Kind::Card,
            "NI_NUMBER" | "NI" => Kind::NiNumber,
            "POSTCODE" => Kind::Postcode,
            "IBAN" => Kind::Iban,
            "IP" | "IP_ADDRESS" => Kind::IpAddress,
            "SECRET" => Kind::Secret,
            "NAME" => Kind::Name,
            other => Kind::Custom(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
    pub value: String,
}

struct Rule {
    kind: Kind,
    re: Regex,
    validate: fn(&str) -> bool,
    priority: u8, // higher wins on overlap
}

pub struct Detector {
    rules: Vec<Rule>,
    allow: Vec<String>,
}

fn always(_: &str) -> bool {
    true
}

pub fn luhn(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 {
                    x - 9
                } else {
                    x
                }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

pub fn iban_valid(s: &str) -> bool {
    let s: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_uppercase();
    if s.len() < 15 || s.len() > 34 {
        return false;
    }
    let rearranged = format!("{}{}", &s[4..], &s[..4]);
    let mut rem: u64 = 0;
    for c in rearranged.chars() {
        let v = match c {
            '0'..='9' => c as u64 - '0' as u64,
            'A'..='Z' => c as u64 - 'A' as u64 + 10,
            _ => return false,
        };
        rem = if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    rem == 1
}

fn re(p: &str, ci: bool) -> Regex {
    RegexBuilder::new(p)
        .case_insensitive(ci)
        .build()
        .expect("valid builtin regex")
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CustomRule {
    pub label: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetectConfig {
    /// Which built-in kinds to detect. Default: all.
    #[serde(default = "all_kinds")]
    pub kinds: Vec<String>,
    /// Names to always redact (staff, VIP guests, client names...). Matched as whole words, any case.
    #[serde(default)]
    pub names: Vec<String>,
    /// Also catch "Mr Smith", "Dr Jane Doe" style names.
    #[serde(default = "yes")]
    pub titled_names: bool,
    #[serde(default)]
    pub custom: Vec<CustomRule>,
    /// Values that are fine to send (your business's public email/phone...).
    #[serde(default)]
    pub allow: Vec<String>,
}

fn yes() -> bool {
    true
}

pub fn all_kinds() -> Vec<String> {
    [
        "EMAIL",
        "PHONE",
        "CARD",
        "NI_NUMBER",
        "POSTCODE",
        "IBAN",
        "IP",
        "SECRET",
        "NAME",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

impl Default for DetectConfig {
    fn default() -> Self {
        Self {
            kinds: all_kinds(),
            names: vec![],
            titled_names: true,
            custom: vec![],
            allow: vec![],
        }
    }
}

impl Detector {
    pub fn new(cfg: &DetectConfig) -> anyhow::Result<Self> {
        let on = |k: &str| cfg.kinds.iter().any(|x| x.eq_ignore_ascii_case(k));
        let mut rules = Vec::new();
        if on("SECRET") {
            rules.push(Rule {
                kind: Kind::Secret,
                re: re(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})", false),
                validate: always,
                priority: 9,
            });
        }
        if on("EMAIL") {
            rules.push(Rule {
                kind: Kind::Email,
                re: re(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", false),
                validate: always,
                priority: 8,
            });
        }
        if on("IBAN") {
            rules.push(Rule {
                kind: Kind::Iban,
                re: re(
                    r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b",
                    false,
                ),
                validate: iban_valid,
                priority: 7,
            });
        }
        if on("CARD") {
            rules.push(Rule {
                kind: Kind::Card,
                re: re(r"\b(?:\d[ -]?){12,18}\d\b", false),
                validate: luhn,
                priority: 7,
            });
        }
        if on("NI_NUMBER") {
            rules.push(Rule {
                kind: Kind::NiNumber,
                re: re(
                    r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b",
                    true,
                ),
                validate: always,
                priority: 6,
            });
        }
        if on("PHONE") {
            rules.push(Rule {
                kind: Kind::Phone,
                re: re(
                    r"(?:\+44[\s-]?(?:\(0\)\s?)?|\b0)\d{2,4}[\s-]?\d{3,4}[\s-]?\d{3,4}\b",
                    false,
                ),
                validate: always,
                priority: 5,
            });
        }
        if on("IP") {
            rules.push(Rule {
                kind: Kind::IpAddress,
                re: re(
                    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
                    false,
                ),
                validate: always,
                priority: 4,
            });
        }
        if on("POSTCODE") {
            rules.push(Rule {
                kind: Kind::Postcode,
                re: re(r"\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b", false),
                validate: always,
                priority: 3,
            });
        }
        if on("NAME") {
            if cfg.titled_names {
                rules.push(Rule {
                    kind: Kind::Name,
                    re: re(
                        r"\b(?:Mr|Mrs|Ms|Miss|Mx|Dr)\.?\s+[A-Z][a-z'-]+(?:\s+[A-Z][a-z'-]+)?",
                        false,
                    ),
                    validate: always,
                    priority: 2,
                });
            }
            if !cfg.names.is_empty() {
                let alts: Vec<String> = cfg
                    .names
                    .iter()
                    .map(|n| regex::escape(n.trim()))
                    .filter(|n| !n.is_empty())
                    .collect();
                rules.push(Rule {
                    kind: Kind::Name,
                    re: re(&format!(r"\b(?:{})\b", alts.join("|")), true),
                    validate: always,
                    priority: 2,
                });
            }
        }
        for c in &cfg.custom {
            rules.push(Rule {
                kind: Kind::Custom(c.label.clone()),
                re: Regex::new(&c.pattern)
                    .map_err(|e| anyhow::anyhow!("custom rule {}: {e}", c.label))?,
                validate: always,
                priority: 10,
            });
        }
        Ok(Self {
            rules,
            allow: cfg.allow.iter().map(|a| a.to_lowercase()).collect(),
        })
    }

    /// All non-overlapping findings, in order. On overlap the higher-priority (then longer) match wins.
    pub fn find(&self, text: &str) -> Vec<Finding> {
        let mut cands: Vec<(u8, Finding)> = Vec::new();
        for r in &self.rules {
            for m in r.re.find_iter(text) {
                let v = m.as_str();
                if (r.validate)(v) && !self.allow.contains(&v.to_lowercase()) {
                    cands.push((
                        r.priority,
                        Finding {
                            kind: r.kind.clone(),
                            start: m.start(),
                            end: m.end(),
                            value: v.to_string(),
                        },
                    ));
                }
            }
        }
        cands.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then((b.1.end - b.1.start).cmp(&(a.1.end - a.1.start)))
        });
        let mut chosen: Vec<Finding> = Vec::new();
        for (_, f) in cands {
            if !chosen.iter().any(|c| f.start < c.end && c.start < f.end) {
                chosen.push(f);
            }
        }
        chosen.sort_by_key(|f| f.start);
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<String> {
        Detector::new(&DetectConfig {
            names: vec!["Asha Patel".into()],
            ..Default::default()
        })
        .unwrap()
        .find(text)
        .into_iter()
        .map(|f| format!("{}={}", f.kind.label(), f.value))
        .collect()
    }

    #[test]
    fn detects_common_uk_pii() {
        let got = kinds("Email asha.patel@example.com or call 07700 900101 / +44 161 000 0000, NI AB 12 34 56 C, M4 1AB");
        assert_eq!(
            got,
            vec![
                "EMAIL=asha.patel@example.com",
                "PHONE=07700 900101",
                "PHONE=+44 161 000 0000",
                "NI_NUMBER=AB 12 34 56 C",
                "POSTCODE=M4 1AB"
            ]
        );
    }

    #[test]
    fn cards_need_valid_luhn() {
        assert_eq!(
            kinds("card 4111 1111 1111 1111"),
            vec!["CARD=4111 1111 1111 1111"]
        );
        assert!(kinds("order 4111 1111 1111 1112")
            .iter()
            .all(|k| !k.starts_with("CARD")));
        assert!(luhn("4242424242424242") && !luhn("1234"));
    }

    #[test]
    fn iban_needs_valid_checksum() {
        assert_eq!(
            kinds("pay GB82 WEST 1234 5698 7654 32 today"),
            vec!["IBAN=GB82 WEST 1234 5698 7654 32"]
        );
        assert!(!iban_valid("GB00 WEST 1234 5698 7654 32"));
    }

    #[test]
    fn secrets_names_ips() {
        let got = kinds("key sk-proj-abcdefghijklmnopqrstuvwx from 10.0.0.12 for Mr Daniel Okafor and asha patel");
        assert_eq!(
            got,
            vec![
                "SECRET=sk-proj-abcdefghijklmnopqrstuvwx",
                "IP=10.0.0.12",
                "NAME=Mr Daniel Okafor",
                "NAME=asha patel"
            ]
        );
    }

    #[test]
    fn no_false_positives_on_normal_text() {
        assert!(kinds(
            "Open 12:00-02:00 on 2026-12-19, table for 4, fish & chips £16.00, version 1.2.3"
        )
        .is_empty());
    }

    #[test]
    fn allowlist_and_custom_rules() {
        let d = Detector::new(&DetectConfig {
            allow: vec!["events@copperlantern.example".into()],
            custom: vec![CustomRule {
                label: "booking_ref".into(),
                pattern: r"\bCL-\d{4}\b".into(),
            }],
            ..Default::default()
        })
        .unwrap();
        let f = d.find("Email events@copperlantern.example about CL-1001");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind.label(), "BOOKING_REF");
    }
}
