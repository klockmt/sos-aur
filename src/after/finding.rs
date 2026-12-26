//! One thing that changed and is worth telling.

use std::path::PathBuf;

use super::accounts::AccountChange;
use super::diff::Change;
use super::places::Subject;

/// What pacman's records say of a changed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// In no package.
    Nobody,
    /// Of a package installed during the run, and not what it shipped.
    Altered(String),
    /// Of a package that was not installed during the run.
    Untouched(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    Entry {
        subject: Subject,
        change: Change,
        owner: Owner,
    },
    /// An `authorized_keys` file, with the fingerprints it gained.
    Keys { path: PathBuf, added: Vec<String> },
    Account {
        change: AccountChange,
        /// The AUR package whose `sysusers.d` declares it.
        declared_by: Option<String>,
    },
    /// A directory this user cannot list, with the installed packages that ship
    /// something into it.
    Closed {
        subject: Subject,
        path: PathBuf,
        ships: Vec<String>,
    },
    /// `shadow` or `gshadow` changed without any user or group doing so.
    PasswordFile(PathBuf),
    /// What sos-aur remembers about a package base.
    Stored { base: String, path: PathBuf },
}

impl Finding {
    /// The order of the report.
    pub fn subject(&self) -> Subject {
        match self {
            Self::Entry { subject, .. } | Self::Closed { subject, .. } => *subject,
            Self::Keys { .. } => Subject::SshKeys,
            Self::Account { .. } | Self::PasswordFile(_) => Subject::Accounts,
            Self::Stored { .. } => Subject::Ours,
        }
    }
}
