//! What a gate decision leaves in the store.

use crate::store::Records;

/// Once a package is admitted for good, its maintainer is the one to compare
/// the next version with.
pub fn admitted(records: &dyn Records, base: &str, maintainer: String) -> Result<(), String> {
    let mut record = records.load(base).unwrap_or_default();
    record.maintainer = Some(maintainer);
    record.blocked = None;
    records.save(base, &record)
}

#[cfg(test)]
#[path = "approval_tests.rs"]
mod tests;
