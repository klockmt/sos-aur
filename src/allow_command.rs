//! `sos-aur allow <package>`: lets through exactly what the last block showed,
//! for the recipe it was shown for.

use crate::approval;
use crate::aur_rpc::AurRpc;
use crate::judge::describe;
use crate::package_name;
use crate::record::Approval;
use crate::sanitize::printable;
use crate::store::Records;
use crate::verdict::Report;

/// Returns the lines to show the user.
pub fn allow(name: &str, records: &dyn Records, rpc: &AurRpc) -> Result<Vec<String>, String> {
    if !package_name::is_valid(name) {
        return Err(format!("{name:?} is not a package name"));
    }
    let base = blocked_base(name, records, rpc)?;
    let shown = printable(&base);
    let Some(block) = approval::allow(records, &base)? else {
        return Err(format!(
            "nothing is blocked for {shown}; `sos-aur check {shown}` shows and records what is"
        ));
    };
    Ok(allowed_lines(&shown, block))
}

fn allowed_lines(name: &str, block: Approval) -> Vec<String> {
    let digest: String = block.digest.chars().take(12).collect();
    let report = Report {
        findings: block.findings,
        ..Report::default()
    };
    vec![
        describe(name, "allowed despite this", &report),
        format!(
            "These findings pass for recipe {} only; a changed recipe blocks again.",
            printable(&digest)
        ),
        format!("traur's own pacman hook may still stop it: `traur allow {name}` answers that."),
    ]
}

/// `name` itself when it has a block, else its package base.
fn blocked_base(name: &str, records: &dyn Records, rpc: &AurRpc) -> Result<String, String> {
    if records.load(name)?.blocked.is_some() {
        return Ok(name.into());
    }
    let found = rpc.info(&[name]).map_err(|why| {
        format!("nothing is blocked for {name}, and its package base is unknown: {why}")
    })?;
    let base = found.into_iter().find(|package| package.name == name);
    Ok(base.map_or_else(|| name.into(), |package| package.base))
}

#[cfg(test)]
#[path = "allow_command_tests.rs"]
mod tests;
