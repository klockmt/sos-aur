//! Users and group members, compared as entries. Password fields are looked at
//! only to say whether they are still elsewhere (`x`), never kept.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    /// The password is in `/etc/shadow`, or locked.
    pub password_elsewhere: bool,
}

impl User {
    pub fn can_log_in(&self) -> bool {
        !(self.shell.ends_with("/nologin") || self.shell.ends_with("/false"))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accounts {
    pub users: BTreeSet<User>,
    /// Group and member.
    pub members: BTreeSet<(String, String)>,
    pub gids: BTreeMap<String, u32>,
    /// Lines that could not be understood: file and the line's hash.
    pub strange: BTreeSet<(&'static str, [u8; 32])>,
}

/// What differs between two readings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountChange {
    NewUser(User),
    ChangedUser(User),
    RemovedUser(String),
    NewMember { group: String, user: String },
    StrangeLine(&'static str),
}

impl Accounts {
    pub fn read(passwd: &[u8], group: &[u8]) -> Self {
        let mut accounts = Self::default();
        accounts.lines("/etc/passwd", passwd, Self::user);
        accounts.lines("/etc/group", group, Self::group);
        accounts
    }

    fn lines(&mut self, file: &'static str, text: &[u8], read: fn(&mut Self, &str) -> Option<()>) {
        for line in text.split(|byte| *byte == b'\n') {
            if line.is_empty() || line.starts_with(b"#") {
                continue;
            }
            let understood = std::str::from_utf8(line)
                .ok()
                .and_then(|line| read(self, line));
            if understood.is_none() {
                self.strange.insert((file, Sha256::digest(line).into()));
            }
        }
    }

    fn user(&mut self, line: &str) -> Option<()> {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, password, uid, gid, _, home, shell] = fields[..] else {
            return None;
        };
        self.users.insert(User {
            name: name.into(),
            uid: uid.parse().ok()?,
            gid: gid.parse().ok()?,
            home: home.into(),
            shell: shell.into(),
            password_elsewhere: ["x", "*", "!", "!*"].contains(&password),
        });
        Some(())
    }

    fn group(&mut self, line: &str) -> Option<()> {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, _, gid, members] = fields[..] else {
            return None;
        };
        self.gids.insert(name.into(), gid.parse().ok()?);
        for user in members.split(',').filter(|user| !user.is_empty()) {
            self.members.insert((name.into(), user.into()));
        }
        Some(())
    }

    /// What `after` has that this reading does not, and the users it lacks.
    pub fn changes(&self, after: &Self) -> Vec<AccountChange> {
        let members = after.members.difference(&self.members);
        let members = members.map(|(group, user)| AccountChange::NewMember {
            group: group.clone(),
            user: user.clone(),
        });
        let strange = after.strange.difference(&self.strange);
        let strange = strange.map(|(file, _)| AccountChange::StrangeLine(file));
        let users = self.user_changes(after).into_iter();
        users.chain(members).chain(strange).collect()
    }

    fn user_changes(&self, after: &Self) -> Vec<AccountChange> {
        let named = |users: &BTreeSet<User>, name: &str| users.iter().any(|user| user.name == name);
        let users =
            after
                .users
                .difference(&self.users)
                .map(|user| match named(&self.users, &user.name) {
                    true => AccountChange::ChangedUser(user.clone()),
                    false => AccountChange::NewUser(user.clone()),
                });
        let removed = self
            .users
            .iter()
            .filter(|user| !named(&after.users, &user.name))
            .map(|user| AccountChange::RemovedUser(user.name.clone()));
        users.chain(removed).collect()
    }
}

#[cfg(test)]
#[path = "accounts_tests.rs"]
mod tests;
