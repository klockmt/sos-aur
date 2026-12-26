//! What is remembered about one package base, and its JSON form. Reading is
//! strict: anything unexpected is an error, which means nothing is approved.

use serde_json::{Value, json};

use crate::verdict::{Finding, Severity};

/// Bumped when a stored record would be read differently.
const VERSION: u64 = 2;

/// Findings accepted for one recipe digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub digest: String,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Record {
    /// AUR maintainer when the package was last admitted.
    pub maintainer: Option<String>,
    /// Where its programs came from then, and their signing keys.
    pub origins: Vec<String>,
    /// Suspicious findings the user said yes to, under the answer digest.
    pub answered: Option<Approval>,
    /// The same for those that need the exact recipe.
    pub answered_exact: Option<Approval>,
    /// Findings let through by `allow`.
    pub allowed: Option<Approval>,
    /// What was shown the last time the package was blocked.
    pub blocked: Option<Approval>,
}

pub fn to_json(record: &Record) -> Vec<u8> {
    let value = json!({
        "version": VERSION,
        "maintainer": record.maintainer,
        "origins": record.origins,
        "answered": record.answered.as_ref().map(approval_value),
        "answered_exact": record.answered_exact.as_ref().map(approval_value),
        "allowed": record.allowed.as_ref().map(approval_value),
        "blocked": record.blocked.as_ref().map(approval_value),
    });
    value.to_string().into_bytes()
}

pub fn from_json(bytes: &[u8]) -> Result<Record, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if value["version"].as_u64() != Some(VERSION) {
        return Err(format!("version {}, expected {VERSION}", value["version"]));
    }
    Ok(Record {
        maintainer: optional(&value["maintainer"], text)?,
        // Absent from records written before origins were kept.
        origins: optional(&value["origins"], texts)?.unwrap_or_default(),
        answered: optional(&value["answered"], approval)?,
        answered_exact: optional(&value["answered_exact"], approval)?,
        allowed: optional(&value["allowed"], approval)?,
        blocked: optional(&value["blocked"], approval)?,
    })
}

pub fn findings_to_json(findings: &[Finding]) -> Vec<u8> {
    let values: Vec<Value> = findings.iter().map(finding_value).collect();
    Value::from(values).to_string().into_bytes()
}

pub fn findings_from_json(bytes: &[u8]) -> Result<Vec<Finding>, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    findings(&value)
}

fn findings(value: &Value) -> Result<Vec<Finding>, String> {
    let listed = value
        .as_array()
        .ok_or_else(|| format!("findings {value}, expected a list"))?;
    listed.iter().map(finding).collect()
}

fn approval_value(approval: &Approval) -> Value {
    let findings: Vec<Value> = approval.findings.iter().map(finding_value).collect();
    json!({ "digest": approval.digest, "findings": findings })
}

fn finding_value(finding: &Finding) -> Value {
    json!({
        "id": finding.id,
        "dangerous": finding.severity == Severity::Dangerous,
        "message": finding.message,
        "detail": finding.detail,
        "rememberable": finding.rememberable,
        "exact_only": finding.exact_only,
    })
}

fn optional<T>(
    value: &Value,
    read: impl Fn(&Value) -> Result<T, String>,
) -> Result<Option<T>, String> {
    if value.is_null() {
        return Ok(None);
    }
    read(value).map(Some)
}

fn approval(value: &Value) -> Result<Approval, String> {
    Ok(Approval {
        digest: text(&value["digest"])?,
        findings: findings(&value["findings"])?,
    })
}

fn finding(value: &Value) -> Result<Finding, String> {
    let severity = if flag(&value["dangerous"])? {
        Severity::Dangerous
    } else {
        Severity::Suspicious
    };
    Ok(Finding {
        id: text(&value["id"])?,
        severity,
        message: text(&value["message"])?,
        detail: optional(&value["detail"], text)?,
        rememberable: flag(&value["rememberable"])?,
        exact_only: flag(&value["exact_only"])?,
    })
}

fn texts(value: &Value) -> Result<Vec<String>, String> {
    let listed = value
        .as_array()
        .ok_or_else(|| format!("{value}, expected a list of texts"))?;
    listed.iter().map(text).collect()
}

fn text(value: &Value) -> Result<String, String> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{value}, expected text"))
}

fn flag(value: &Value) -> Result<bool, String> {
    value
        .as_bool()
        .ok_or_else(|| format!("{value}, expected true or false"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> Record {
        let finding = Finding {
            id: "P-X".into(),
            severity: Severity::Dangerous,
            message: "m \"quoted\"\n".into(),
            detail: Some("d".into()),
            rememberable: true,
            exact_only: false,
        };
        let approval = Approval {
            digest: "abc".into(),
            findings: vec![finding],
        };
        Record {
            maintainer: Some("someone".into()),
            origins: vec!["github.com/o/r".into()],
            answered: Some(approval.clone()),
            answered_exact: Some(approval.clone()),
            allowed: None,
            blocked: Some(approval),
        }
    }

    #[test]
    fn what_is_written_is_read_back() {
        for record in [Record::default(), full()] {
            assert_eq!(from_json(&to_json(&record)), Ok(record));
        }
    }

    #[test]
    fn a_record_without_origins_is_still_read() {
        let old = br#"{"version":2,"maintainer":"a","answered":null,
            "answered_exact":null,"allowed":null,"blocked":null}"#;
        assert_eq!(from_json(old).map(|record| record.origins), Ok(Vec::new()));
    }

    #[test]
    fn anything_unexpected_is_an_error() {
        let good = String::from_utf8(to_json(&full())).expect("text");
        let broken = [
            String::new(),
            "[]".into(),
            good[..good.len() - 2].into(),
            good.replace("\"version\":2", "\"version\":1"),
            good.replace("\"someone\"", "7"),
            good.replace("[\"github.com/o/r\"]", "\"github.com/o/r\""),
            good.replace("\"dangerous\":true", "\"dangerous\":\"yes\""),
            good.replace("\"digest\":\"abc\"", "\"digest\":null"),
        ];
        for text in broken {
            assert!(from_json(text.as_bytes()).is_err(), "{text}");
        }
    }
}
