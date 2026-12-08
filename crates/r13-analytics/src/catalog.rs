//! Machine-readable catalogue of every code this crate puts in front of a
//! person: risk reasons, patterns, the bases of the clipper pattern and the
//! alternative explanations.
//!
//! The interface localises by code and the documentation explains by code.
//! Both keep dictionaries of their own; [`catalog`] is what those
//! dictionaries are checked against, so a code added, renamed or reweighted
//! here shows up as a failing check there instead of as an untranslated word
//! on the screen.
//!
//! # Where it comes from
//!
//! Nothing in the catalogue is written twice. It is assembled from the
//! tables the scoring itself reads:
//!
//! | part | source |
//! |---|---|
//! | `levels` | [`ATTENTION_THRESHOLD`], [`SUSPICIOUS_THRESHOLD`] |
//! | `mitigation_cap` | [`MITIGATION_CAP`] |
//! | `groups` | [`FactorGroup::ALL`] |
//! | `reasons` | every row of [`WEIGHTS`], in table order, then [`MITIGATION_CAP_CODE`] (weight `null`: it is computed per summary) |
//! | `patterns` | the pattern rows of [`WEIGHTS`], with their alternatives from [`ALTERNATIVES`] |
//! | `clipper_bases` | [`ClipperBasis::ALL`] |
//! | `alternatives` | every row of [`ALTERNATIVE_TEXTS`], with the capabilities, patterns and findings that list it |
//!
//! The reasons include the two findings about inbound traffic (group
//! `finding`, codes `net.scan_lan` and `net.scan_internet`, since model v4):
//! they are the reasons of a port-scan record, whose level follows from its
//! scope alone (see *Findings about inbound traffic* in [`crate::risk`]).
//!
//! # The JSON file
//!
//! The example `dump_codes` prints the catalogue as pretty-printed JSON:
//!
//! ```text
//! ./tools/dev/cargo.cmd run -p r13-analytics --example dump_codes > lab/results/catalog/risk-codes.json
//! ```
//!
//! The file is kept in the repository for the front-end tests and the
//! documentation; a unit test of this module fails when it differs from what
//! the example prints, so the file cannot silently fall behind the code.
//! [`CATALOG_VERSION`] changes when a field of the structure is added,
//! renamed or removed; a new code is not a new version.
//!
//! # What the catalogue does NOT say
//!
//! The English sentences are neutral source texts for translation, not
//! user-interface wording: the wording rules of [`crate::risk`] (say "worth a
//! look", never "infected"; show the reasons; a pattern is a hypothesis)
//! apply to whatever is built from them. A weight is a starting assumption of
//! the project, not a measured probability.

use r13_model::{Evidence, RiskLevel};
use serde::Serialize;

use crate::dossier::ClipperBasis;
use crate::risk::{
    ALTERNATIVE_TEXTS, ALTERNATIVES, ATTENTION_THRESHOLD, FactorGroup, MITIGATION_CAP, MITIGATION_CAP_CODE,
    MITIGATION_CAP_EXPLANATION, PATTERN_FACTORS, SUSPICIOUS_THRESHOLD, WEIGHTS, alternatives_for,
};

/// Version of the [`Catalog`] structure. Bumped when a field is added,
/// renamed or removed; adding a code does not change it.
pub const CATALOG_VERSION: u32 = 2;

/// The whole vocabulary. See the [module documentation](self).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Catalog {
    /// [`CATALOG_VERSION`].
    pub version: u32,
    /// The attention levels and the lowest score of each, lowest level first.
    pub levels: Vec<LevelEntry>,
    /// Largest number of points that mitigating weights may remove from one score.
    pub mitigation_cap: i16,
    /// The groups of the reasons.
    pub groups: Vec<CodeText>,
    /// Every reason code that a risk summary can contain.
    pub reasons: Vec<ReasonEntry>,
    /// Every pattern of the dossier. Each is also listed among `reasons`.
    pub patterns: Vec<PatternEntry>,
    /// The two inputs that can complete the `clipper_suspect` pattern.
    pub clipper_bases: Vec<CodeText>,
    /// Every alternative-explanation code that a risk summary can contain.
    pub alternatives: Vec<AlternativeEntry>,
    /// OS findings whose score depends on the combined evidence.
    pub security_findings: Vec<CodeText>,
}

/// One attention level and the score from which it applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct LevelEntry {
    /// The level, in its wire form (`info`, `attention`, `suspicious`).
    pub level: RiskLevel,
    /// Lowest score of the level.
    pub min_score: u8,
}

/// A code with its English explanation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct CodeText {
    /// Stable code.
    pub code: &'static str,
    /// English explanation. The interface localises by `code`.
    pub explanation: &'static str,
}

/// One reason code of a risk summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ReasonEntry {
    /// Stable code, as in `RiskReason::code`.
    pub code: &'static str,
    /// Fixed weight; `None` for [`MITIGATION_CAP_CODE`], whose weight is computed per summary.
    pub weight: Option<i16>,
    /// The part of the scoring the reason belongs to.
    pub group: FactorGroup,
    /// English explanation. The interface localises by `code`.
    pub explanation: &'static str,
}

/// One pattern of the dossier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PatternEntry {
    /// Stable code: the reason code and the JSON `type` of the pattern.
    pub code: &'static str,
    /// Weight of the pattern's reason.
    pub weight: i16,
    /// How the pattern must be presented: always `hypothesis`.
    pub evidence: Evidence,
    /// English explanation. The interface localises by `code`.
    pub explanation: &'static str,
    /// Alternative explanations that a summary with this pattern lists.
    pub alternatives: Vec<&'static str>,
}

/// One alternative-explanation code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AlternativeEntry {
    /// Stable code, as in `RiskSummary::alternatives`.
    pub code: &'static str,
    /// English explanation. The interface localises by `code`.
    pub explanation: &'static str,
    /// Capability wire names, pattern codes and finding codes for which it is listed.
    pub triggers: Vec<&'static str>,
}

/// Explanation of each [`ClipperBasis`]. The follow-up window is quoted from
/// [`CLIPPER_FOLLOW_UP_MS`](crate::dossier::CLIPPER_FOLLOW_UP_MS) (a unit
/// test keeps the two in step).
const fn basis_explanation(basis: ClipperBasis) -> &'static str {
    match basis {
        ClipperBasis::ReadThenRewrite => {
            "The clipboard changed right after the application read it, and no other program's write explains the change. Clearing the clipboard is invisible to the sensor, so another program may have changed it."
        }
        ClipperBasis::FollowUpWrite => {
            "The application wrote the clipboard at most 1500 ms after another application did, and it was at least the second such input within an hour."
        }
    }
}

/// The catalogue of every code. Deterministic: two calls give equal values,
/// and the order of every list follows the source tables.
pub fn catalog() -> Catalog {
    let mut reasons: Vec<ReasonEntry> = WEIGHTS
        .iter()
        .map(|row| ReasonEntry {
            code: row.code,
            weight: Some(row.weight),
            group: row.group,
            explanation: row.explanation,
        })
        .collect();
    reasons.push(ReasonEntry {
        code: MITIGATION_CAP_CODE,
        weight: None,
        group: FactorGroup::Limit,
        explanation: MITIGATION_CAP_EXPLANATION,
    });

    let patterns = PATTERN_FACTORS
        .iter()
        .map(|factor| {
            let row = factor.row();
            PatternEntry {
                code: row.code,
                weight: row.weight,
                evidence: Evidence::Hypothesis,
                explanation: row.explanation,
                alternatives: alternatives_for(row.code).to_vec(),
            }
        })
        .collect();

    let alternatives = ALTERNATIVE_TEXTS
        .iter()
        .map(|text| AlternativeEntry {
            code: text.code,
            explanation: text.explanation,
            triggers: ALTERNATIVES.iter().filter(|row| row.codes.contains(&text.code)).map(|row| row.trigger).collect(),
        })
        .collect();

    Catalog {
        version: CATALOG_VERSION,
        levels: vec![
            LevelEntry { level: RiskLevel::Info, min_score: 0 },
            LevelEntry { level: RiskLevel::Attention, min_score: ATTENTION_THRESHOLD },
            LevelEntry { level: RiskLevel::Suspicious, min_score: SUSPICIOUS_THRESHOLD },
        ],
        mitigation_cap: MITIGATION_CAP,
        groups: FactorGroup::ALL
            .into_iter()
            .map(|group| CodeText { code: group.code(), explanation: group.explanation() })
            .collect(),
        reasons,
        patterns,
        clipper_bases: ClipperBasis::ALL
            .into_iter()
            .map(|basis| CodeText { code: basis.code(), explanation: basis_explanation(basis) })
            .collect(),
        alternatives,
        security_findings: crate::security::SECURITY_FINDINGS
            .iter()
            .map(|(code, explanation)| CodeText { code, explanation })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use r13_model::Capability;

    use super::*;
    use crate::dossier::CLIPPER_FOLLOW_UP_MS;
    use crate::risk::{explain, level_for};

    /// Whether a trigger of [`ALTERNATIVES`] is a capability wire name.
    fn is_capability_name(trigger: &str) -> bool {
        Capability::ALL.iter().any(|capability| capability.as_str() == trigger)
    }

    /// The file the example writes, relative to this crate.
    const JSON_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lab/results/catalog/risk-codes.json");

    fn is_code(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }

    /// A reason code: one word, or for a finding `<capability wire name>.<word>`.
    fn is_reason_code(entry: &ReasonEntry) -> bool {
        match entry.group {
            FactorGroup::Finding => entry
                .code
                .split_once('.')
                .is_some_and(|(capability, word)| is_capability_name(capability) && is_code(word)),
            _ => is_code(entry.code),
        }
    }

    #[test]
    fn every_reason_of_the_weight_table_is_listed_once_and_the_computed_one_last() {
        let c = catalog();
        assert_eq!(c.reasons.len(), WEIGHTS.len() + 1);
        for (entry, row) in c.reasons.iter().zip(WEIGHTS) {
            assert_eq!(
                (entry.code, entry.weight, entry.group, entry.explanation),
                (row.code, Some(row.weight), row.group, row.explanation)
            );
            assert_eq!(explain(entry.code).map(|row| row.weight), entry.weight);
        }
        let last = c.reasons.last().unwrap();
        assert_eq!((last.code, last.weight, last.group), (MITIGATION_CAP_CODE, None, FactorGroup::Limit));
        let codes: BTreeSet<&str> = c.reasons.iter().map(|entry| entry.code).collect();
        assert_eq!(codes.len(), c.reasons.len(), "reason codes are unique");
        assert!(c.reasons.iter().all(|entry| is_reason_code(entry) && !entry.explanation.is_empty()));
        // Every group a reason uses is described.
        let groups: Vec<&str> = c.groups.iter().map(|group| group.code).collect();
        for entry in &c.reasons {
            assert!(groups.contains(&entry.group.code()), "{}", entry.code);
            assert_eq!(serde_json::to_value(entry.group).unwrap(), entry.group.code());
        }
    }

    #[test]
    fn patterns_are_the_pattern_reasons_and_are_hypotheses() {
        let c = catalog();
        let from_reasons: Vec<(&str, Option<i16>)> =
            c.reasons.iter().filter(|entry| entry.group == FactorGroup::Pattern).map(|e| (e.code, e.weight)).collect();
        let patterns: Vec<(&str, Option<i16>)> = c.patterns.iter().map(|p| (p.code, Some(p.weight))).collect();
        assert_eq!(patterns, from_reasons);
        assert_eq!(c.patterns.len(), 4);
        for pattern in &c.patterns {
            assert_eq!(pattern.evidence, Evidence::Hypothesis);
            assert!(!pattern.alternatives.is_empty(), "{} has no alternative explanation", pattern.code);
        }
        // The clipper hypothesis names the three alternatives of the clipboard-write decision.
        let clipper = c.patterns.iter().find(|p| p.code == "clipper_suspect").unwrap();
        assert_eq!(
            clipper.alternatives,
            ["clipboard_cleared_by_another_program", "clipboard_manager", "remote_desktop_client"]
        );
    }

    #[test]
    fn alternatives_are_complete_and_name_their_triggers() {
        let c = catalog();
        assert_eq!(c.alternatives.len(), ALTERNATIVE_TEXTS.len());
        let reason_codes: BTreeSet<&str> = c.reasons.iter().map(|entry| entry.code).collect();
        let pattern_codes: BTreeSet<&str> = c.patterns.iter().map(|entry| entry.code).collect();
        let finding_codes: BTreeSet<&str> =
            c.reasons.iter().filter(|entry| entry.group == FactorGroup::Finding).map(|entry| entry.code).collect();
        for entry in &c.alternatives {
            assert!(is_code(entry.code));
            assert!(!reason_codes.contains(entry.code), "{} is also a reason code", entry.code);
            assert!(!entry.triggers.is_empty(), "{} is never listed", entry.code);
            for trigger in &entry.triggers {
                assert!(
                    is_capability_name(trigger) || pattern_codes.contains(trigger) || finding_codes.contains(trigger),
                    "{trigger}"
                );
                assert!(alternatives_for(trigger).contains(&entry.code));
            }
        }
        // Every finding has alternative explanations.
        for code in &finding_codes {
            assert!(!alternatives_for(code).is_empty(), "{code}");
        }
        // Every code a pattern lists is in the catalogue.
        let alternative_codes: BTreeSet<&str> = c.alternatives.iter().map(|entry| entry.code).collect();
        for pattern in &c.patterns {
            assert!(pattern.alternatives.iter().all(|code| alternative_codes.contains(code)));
        }
    }

    #[test]
    fn levels_bases_and_constants_follow_the_code() {
        let c = catalog();
        assert_eq!(c.version, CATALOG_VERSION);
        assert_eq!(c.mitigation_cap, MITIGATION_CAP);
        for entry in &c.levels {
            assert_eq!(level_for(entry.min_score), entry.level);
            if entry.min_score > 0 {
                assert_ne!(level_for(entry.min_score - 1), entry.level);
            }
        }
        assert_eq!(c.groups.len(), FactorGroup::ALL.len());
        assert!(c.groups.iter().all(|group| is_code(group.code) && !group.explanation.is_empty()));
        let bases: Vec<&str> = c.clipper_bases.iter().map(|basis| basis.code).collect();
        assert_eq!(bases, ["read_then_rewrite", "follow_up_write"]);
        assert!(basis_explanation(ClipperBasis::FollowUpWrite).contains(&format!("{CLIPPER_FOLLOW_UP_MS} ms")));
        assert_eq!(catalog(), c, "deterministic");
    }

    #[test]
    fn the_json_shape_is_stable() {
        let json = serde_json::to_value(catalog()).unwrap();
        assert_eq!(json["version"], 2);
        assert_eq!(json["levels"][1]["level"], "attention");
        assert_eq!(json["levels"][1]["min_score"], 30);
        assert_eq!(json["reasons"][0]["code"], "unsigned");
        assert_eq!(json["reasons"][0]["group"], "identity");
        let last = json["reasons"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(last["code"], "mitigation_cap");
        assert!(last["weight"].is_null());
        assert_eq!(json["patterns"][0]["evidence"], "hypothesis");
        assert!(json["alternatives"][0]["triggers"].is_array());
        assert_eq!(json["security_findings"].as_array().unwrap().len(), crate::security::SECURITY_FINDINGS.len());
        // The findings about inbound traffic (model v4) are reasons of their own group.
        let reasons = json["reasons"].as_array().unwrap();
        let scan_lan = reasons.iter().find(|r| r["code"] == "net.scan_lan").unwrap();
        assert_eq!((scan_lan["weight"].as_i64(), scan_lan["group"].as_str()), (Some(60), Some("finding")));
        let scan_internet = reasons.iter().find(|r| r["code"] == "net.scan_internet").unwrap();
        assert_eq!((scan_internet["weight"].as_i64(), scan_internet["group"].as_str()), (Some(0), Some("finding")));
        assert!(json["groups"].as_array().unwrap().iter().any(|g| g["code"] == "finding"));
    }

    /// The file in `lab/results/catalog` is exactly what the example prints.
    #[test]
    fn the_json_file_in_the_repository_is_current() {
        let expected = format!("{}\n", serde_json::to_string_pretty(&catalog()).unwrap());
        let stored = std::fs::read_to_string(JSON_FILE).unwrap_or_default().replace("\r\n", "\n");
        assert!(
            stored == expected,
            "{JSON_FILE} is missing or out of date; regenerate it with \
             `./tools/dev/cargo.cmd run -p r13-analytics --example dump_codes > lab/results/catalog/risk-codes.json`"
        );
    }
}
