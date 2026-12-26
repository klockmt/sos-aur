//! Stand-ins for the terminal and makepkg in unit tests.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;

use crate::after::channel::Baseline;
use crate::digest::Digests;
use crate::makepkg::Makepkg;
use crate::record::Record;
use crate::runner::{Call, Output, Runner};
use crate::store::Records;
use crate::terminal::Terminal;
use crate::verdict::{Finding, Notice, Report, Severity};

/// Counts how often it was told an install may follow.
#[derive(Default)]
pub struct FakeBaseline {
    pub asked: Cell<usize>,
    pub broken: bool,
}

impl Baseline for FakeBaseline {
    fn before_install(&self) -> io::Result<()> {
        self.asked.set(self.asked.get() + 1);
        match self.broken {
            true => Err(io::Error::other("no shim")),
            false => Ok(()),
        }
    }
}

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
    pub package_dir: PathBuf,
    pub local_proxy: Option<&'static str>,
    /// The listed archive that belongs to another package.
    pub foreign: Option<PathBuf>,
    /// The archives it was asked to publish, call after call.
    pub published: Vec<PathBuf>,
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

    fn package_dir(&mut self) -> io::Result<PathBuf> {
        Ok(self.package_dir.clone())
    }

    fn local_proxy(&self) -> Option<&'static str> {
        self.local_proxy
    }

    fn claim(&mut self, listed: &[PathBuf]) -> io::Result<()> {
        let foreign = self.foreign.as_ref().filter(|path| listed.contains(path));
        match foreign {
            Some(path) => Err(io::Error::other(format!("{} is not ours", path.display()))),
            None => Ok(()),
        }
    }

    fn publish(&mut self, listed: &[PathBuf]) -> io::Result<()> {
        self.published.extend_from_slice(listed);
        Ok(())
    }
}

/// Answers the calls in turn with the given replies, and keeps the calls.
#[derive(Default)]
pub struct FakeRunner {
    replies: RefCell<VecDeque<Result<Output, String>>>,
    calls: RefCell<Vec<Call>>,
}

impl FakeRunner {
    pub fn replying(replies: impl IntoIterator<Item = Result<Output, String>>) -> Self {
        Self {
            replies: RefCell::new(replies.into_iter().collect()),
            ..Self::default()
        }
    }

    /// A reply of a program that succeeded.
    pub fn says(stdout: &str) -> Result<Output, String> {
        Ok(Output {
            status: 0,
            stdout: stdout.into(),
            stderr: Vec::new(),
        })
    }

    /// One reply.
    pub fn answering(status: i32, stdout: &str) -> Self {
        Self::replying([Ok(Output {
            status,
            stdout: stdout.into(),
            stderr: Vec::new(),
        })])
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.borrow().clone()
    }
}

impl Runner for FakeRunner {
    fn run(&self, call: &Call) -> Result<Output, String> {
        self.calls.borrow_mut().push(call.clone());
        self.replies
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| Err(format!("unexpected call of {}", call.program)))
    }
}

/// Records in memory. A broken one fails to load until something is saved.
/// Digests that are `both` for the exact recipe and for an answer.
pub fn digests(both: &str) -> &'static Digests {
    Box::leak(Box::new(Digests {
        exact: both.into(),
        answer: both.into(),
        files: Vec::new(),
    }))
}

#[derive(Default)]
pub struct FakeRecords {
    records: RefCell<BTreeMap<String, Record>>,
    broken: Option<String>,
}

impl FakeRecords {
    pub fn broken(why: &str) -> Self {
        Self {
            broken: Some(why.into()),
            ..Self::default()
        }
    }

    pub fn stored(&self, base: &str) -> Option<Record> {
        self.records.borrow().get(base).cloned()
    }
}

impl Records for FakeRecords {
    fn load(&self, base: &str) -> Result<Record, String> {
        match (self.stored(base), &self.broken) {
            (Some(record), _) => Ok(record),
            (None, Some(why)) => Err(why.clone()),
            (None, None) => Ok(Record::default()),
        }
    }

    fn save(&self, base: &str, record: &Record) -> Result<(), String> {
        self.records
            .borrow_mut()
            .insert(base.into(), record.clone());
        Ok(())
    }
}

/// One RPC `info` answer.
pub fn rpc_reply(name: &str, base: &str, maintainer: Option<&str>, modified: u64) -> String {
    let maintainer = maintainer.map_or("null".into(), |m| format!("\"{m}\""));
    format!(
        r#"{{"type":"multiinfo","results":[{{"Name":"{name}","PackageBase":"{base}","Maintainer":{maintainer},"LastModified":{modified},"FirstSubmitted":1}}]}}"#
    )
}

pub fn report(severity: Severity, message: &str) -> Report {
    let finding = Finding {
        id: "fixture".into(),
        severity,
        message: message.into(),
        detail: Some(format!("detail of {message}")),
        rememberable: true,
        exact_only: false,
    };
    Report {
        findings: vec![finding],
        notices: vec![Notice {
            id: "fixture-notice",
            message: "noted".into(),
        }],
        ..Report::default()
    }
}
