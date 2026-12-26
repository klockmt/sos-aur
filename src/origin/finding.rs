//! The findings and notes of the download origin check. A finding's message and
//! detail hold no version number, so a yes survives an update from the same
//! place.

use crate::verdict::{Finding, Notice, Severity};

pub fn suspicious(id: &str, message: String, detail: Option<String>) -> Finding {
    Finding {
        id: id.into(),
        severity: Severity::Suspicious,
        message,
        detail,
        rememberable: true,
        exact_only: false,
    }
}

pub fn note(message: String) -> Notice {
    Notice {
        id: "origin",
        message,
    }
}
