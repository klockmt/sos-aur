//! The AUR RPC `info` call through the system curl, which pacman already needs.
//! Nothing but the package names is sent.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use serde_json::Value;

use crate::aur_urls::{Transport, transport};
use crate::runner::{Call, Runner};

/// Above curl's own limit, which reports better.
const TIMEOUT: Duration = Duration::from_secs(30);

const CURL: [&str; 13] = [
    // First, or curl reads the user's .curlrc before it gets here.
    "-q",
    "--silent",
    "--show-error",
    "--fail",
    "--globoff",
    "--max-time",
    "20",
    "--connect-timeout",
    "10",
    "--max-filesize",
    "1048576",
    "--user-agent",
    "sos-aur",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurPackage {
    pub name: String,
    pub base: String,
    /// `None` for an orphan.
    pub maintainer: Option<String>,
    /// Seconds since the epoch.
    pub last_modified: u64,
    /// When the package entered the AUR, in seconds since the epoch.
    pub first_submitted: u64,
}

pub struct AurRpc {
    runner: Rc<dyn Runner>,
    url: String,
    /// Answers already received, so a base is asked about once.
    seen: RefCell<Vec<AurPackage>>,
}

impl AurRpc {
    pub fn new(runner: Rc<dyn Runner>, url: String) -> Self {
        Self {
            runner,
            url,
            seen: RefCell::default(),
        }
    }

    /// The packages the AUR knows among `names`.
    pub fn info(&self, names: &[&str]) -> Result<Vec<AurPackage>, String> {
        let output = self.runner.run(&self.call(names)?)?;
        if output.status != 0 {
            let why = String::from_utf8_lossy(&output.stderr);
            return Err(format!("{}: {}", self.url, why.trim()));
        }
        let found = parse(&output.stdout).map_err(|why| format!("{}: {why}", self.url))?;
        self.seen.borrow_mut().extend(found.clone());
        Ok(found)
    }

    /// The packages of one base; `names` are those it may consist of.
    pub fn base(&self, base: &str, names: &[&str]) -> Result<Vec<AurPackage>, String> {
        let of_base = |found: &[AurPackage]| -> Vec<AurPackage> {
            let matching = found.iter().filter(|package| package.base == base);
            matching.cloned().collect()
        };
        let known = of_base(&self.seen.borrow());
        if !known.is_empty() {
            return Ok(known);
        }
        Ok(of_base(&self.info(names)?))
    }

    fn call(&self, names: &[&str]) -> Result<Call, String> {
        let protocol = match transport(&self.url)? {
            Transport::Https => ["--proto", "=https", "--noproxy", ""],
            Transport::Loopback => ["--proto", "=http", "--noproxy", "*"],
        };
        let mut args: Vec<String> = CURL
            .iter()
            .chain(&protocol)
            .map(|a| a.to_string())
            .collect();
        args.push("--get".into());
        let fields = ["v=5".to_string(), "type=info".to_string()].into_iter();
        for field in fields.chain(names.iter().map(|name| format!("arg[]={name}"))) {
            args.extend(["--data-urlencode".into(), field]);
        }
        args.extend(["--url".into(), self.url.clone()]);
        Ok(Call::new("curl", args, TIMEOUT))
    }
}

fn parse(bytes: &[u8]) -> Result<Vec<AurPackage>, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|error| format!("bad JSON: {error}"))?;
    if value["type"] == "error" {
        return Err(format!("the RPC answered {}", value["error"]));
    }
    value["results"]
        .as_array()
        .ok_or_else(|| format!("results {}, expected a list", value["results"]))?
        .iter()
        .map(package)
        .collect()
}

fn package(value: &Value) -> Result<AurPackage, String> {
    let wrong = |field: &str| format!("{field} {}, unexpected", value[field]);
    let text = |field: &str| value[field].as_str().map(str::to_string);
    let seconds = |field: &str| value[field].as_u64().ok_or_else(|| wrong(field));
    let maintainer = match &value["Maintainer"] {
        Value::Null => None,
        _ => Some(text("Maintainer").ok_or_else(|| wrong("Maintainer"))?),
    };
    Ok(AurPackage {
        name: text("Name").ok_or_else(|| wrong("Name"))?,
        base: text("PackageBase").ok_or_else(|| wrong("PackageBase"))?,
        maintainer,
        last_modified: seconds("LastModified")?,
        first_submitted: seconds("FirstSubmitted")?,
    })
}

#[cfg(test)]
#[path = "aur_rpc_tests.rs"]
mod tests;
