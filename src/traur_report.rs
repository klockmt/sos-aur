//! traur's JSON (schema 2) as findings. Anything unexpected is an error, never
//! a clean report.

use serde_json::Value;

use crate::verdict::{Finding, Report, Severity};

const SCHEMA_VERSION: u64 = 2;

pub fn parse(bytes: &[u8]) -> Result<Report, String> {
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
    findings(&value)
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
        return Ok(Report::default());
    };
    let mut findings = Vec::new();
    for signal in signals {
        // Facts describe the package's shape and add nothing to the tier.
        if text(signal, "role")? != "Fact" {
            findings.push(finding(signal, severity)?);
        }
    }
    if findings.is_empty() {
        findings.push(summary(tier, severity));
    }
    Ok(Report {
        findings,
        ..Report::default()
    })
}

fn finding(signal: &Value, severity: Severity) -> Result<Finding, String> {
    Ok(Finding {
        id: text(signal, "id")?.into(),
        severity,
        message: format!("traur: {}", text(signal, "description")?),
        detail: signal["matched_line"].as_str().map(str::to_string),
        rememberable: true,
    })
}

fn summary(tier: &str, severity: Severity) -> Finding {
    Finding {
        id: "traur-tier".into(),
        severity,
        message: format!("traur rates the recipe {tier}"),
        detail: None,
        rememberable: true,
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
