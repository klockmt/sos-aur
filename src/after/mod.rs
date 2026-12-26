//! What changed on the system while AUR packages were installed: the last net,
//! for what install scripts, hooks and shipped files did as root. It only
//! reports.

pub mod accounts;
#[cfg(test)]
mod fake_system;
pub mod item;
pub mod keys;
pub mod pacman;
pub mod places;
pub mod walk;
