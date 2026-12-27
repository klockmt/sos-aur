//! What changed on the system while AUR packages were installed: the last net,
//! for what install scripts, hooks and shipped files did as root. It only
//! reports.

pub mod accounts;
pub mod advice;
pub mod attribute;
pub mod channel;
pub mod compare;
pub mod diff;
#[cfg(test)]
pub(crate) mod fake_system;
pub mod finding;
mod fish;
pub mod item;
pub mod keys;
pub(crate) mod mtree;
pub mod pacman;
pub mod places;
pub mod report;
pub mod setup;
pub mod snapshot;
pub(crate) mod traur_hook;
pub mod walk;
pub mod watch;
