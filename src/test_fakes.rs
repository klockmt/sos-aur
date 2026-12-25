//! Stand-ins for the terminal and makepkg in unit tests.

use std::ffi::OsString;
use std::io;

use crate::makepkg::Makepkg;
use crate::terminal::Terminal;
use crate::verdict::{Finding, Notice, Report, Severity};

#[derive(Default)]
pub struct FakeTerminal {
    pub answer: Option<bool>,
    pub told: Vec<String>,
    pub asked: Vec<String>,
}

impl Terminal for FakeTerminal {
    fn tell(&mut self, text: &str) {
        self.told.push(text.into());
    }

    fn ask(&mut self, question: &str) -> Option<bool> {
        self.asked.push(question.into());
        self.answer
    }
}

/// Records each call as one string; every call exits with `status`.
#[derive(Default)]
pub struct FakeMakepkg {
    pub status: i32,
    pub listing: Vec<u8>,
    pub calls: Vec<String>,
}

impl FakeMakepkg {
    fn record(&mut self, args: &[OsString]) {
        let words: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
        self.calls.push(words.join(" "));
    }
}

impl Makepkg for FakeMakepkg {
    fn run(&mut self, args: &[OsString]) -> io::Result<i32> {
        self.record(args);
        Ok(self.status)
    }

    fn capture(&mut self, args: &[OsString]) -> io::Result<(i32, Vec<u8>)> {
        self.record(args);
        Ok((self.status, self.listing.clone()))
    }
}

pub fn report(severity: Severity, message: &str) -> Report {
    let finding = Finding {
        id: "fixture".into(),
        severity,
        message: message.into(),
        detail: Some(format!("detail of {message}")),
        rememberable: true,
    };
    Report {
        findings: vec![finding],
        notices: vec![Notice {
            id: "fixture-notice",
            message: "noted".into(),
        }],
    }
}
