//! traur's JSON (schema 2) as findings. Anything unexpected is an error, never
//! a clean report.

use serde_json::Value;

use crate::verdict::{Finding, Report, Severity};

const SCHEMA_VERSION: u64 = 2;
/// The install script runs a command that an earlier one did not.
const NEW_ROOT_CODE: &str = "T-UPDATE-NEW-ROOT-CODE";

/// One traur scan: what it flags, and every line it matched at any tier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scanned {
    pub report: Report,
    pub seen: Vec<Seen>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub id: String,
    pub line: String,
}

pub fn parse(bytes: &[u8]) -> Result<Scanned, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|error| format!("bad JSON: {error}"))?;
    if value["schema_version"].as_u64() != Some(SCHEMA_VERSION) {
        return Err(format!(
            "schema_version {}, expected {SCHEMA_VERSION}",
            value["schema_version"]
        ));
    }
    if value["status"] != "complete" {
        return Err(format!(
            "status {}, expected complete; {}",
            value["status"], value["reason"]
        ));
    }
    let report = findings(&value)?;
    let seen = seen(&value);
    Ok(Scanned { report, seen })
}

fn seen(value: &Value) -> Vec<Seen> {
    let signals = value["signals"].as_array().into_iter().flatten();
    signals
        .filter_map(|signal| {
            Some(Seen {
                id: signal["id"].as_str()?.into(),
                line: signal["matched_line"].as_str()?.into(),
            })
        })
        .collect()
}

/// The tiers at which traur itself blocks, asks and continues.
fn severity(tier: &str) -> Result<Option<Severity>, String> {
    match tier {
        "Trusted" | "Ok" => Ok(None),
        "Sketchy" | "Suspicious" | "Dangerous" | "Unknown" => Ok(Some(Severity::Suspicious)),
        "Malicious" => Ok(Some(Severity::Dangerous)),
        other => Err(format!("tier {other:?} is not one of schema 2")),
    }
}

fn findings(value: &Value) -> Result<Report, String> {
    let tier = text(value, "tier")?;
    let signals = value["signals"]
        .as_array()
        .ok_or_else(|| format!("signals {}, expected a list", value["signals"]))?;
    let Some(severity) = severity(tier)? else {
        return Ok(Report {
            findings: new_root_code(signals)?,
            ..Report::default()
        });
    };
    Ok(Report {
        findings: flagged(tier, severity, signals)?,
        ..Report::default()
    })
}

/// What an accepted package starts to run as root is asked about even when traur
/// finds the command itself harmless. It says "since previous commit" instead
/// when the package is not installed.
fn new_root_code(signals: &[Value]) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for signal in signals {
        let updated = text(signal, "description")?.starts_with("since installed ");
        if updated && text(signal, "id")? == NEW_ROOT_CODE {
            findings.push(finding(signal, Severity::Suspicious)?);
        }
    }
    Ok(findings)
}

fn flagged(tier: &str, severity: Severity, signals: &[Value]) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for signal in signals {
        // Facts and provenance add nothing to the tier, and some change from
        // one day to the next ("3 days old"), which would undo a yes.
        if !["Fact", "Provenance"].contains(&text(signal, "role")?) {
            findings.push(finding(signal, severity)?);
        }
    }
    if findings.is_empty() {
        findings.push(summary(tier, severity));
    }
    Ok(findings)
}

fn finding(signal: &Value, severity: Severity) -> Result<Finding, String> {
    Ok(Finding {
        id: text(signal, "id")?.into(),
        severity,
        message: format!("traur: {}", text(signal, "description")?),
        detail: signal["matched_line"].as_str().map(str::to_string),
        rememberable: true,
        exact_only: false,
    })
}

fn summary(tier: &str, severity: Severity) -> Finding {
    Finding {
        id: "traur-tier".into(),
        severity,
        message: format!("traur rates the recipe {tier}"),
        detail: None,
        rememberable: true,
        exact_only: false,
    }
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, String> {
    value[field]
        .as_str()
        .ok_or_else(|| format!("{field} {}, expected text", value[field]))
}

#[cfg(test)]
#[path = "traur_report_tests.rs"]
mod tests;
