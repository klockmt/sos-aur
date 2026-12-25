//! Checks AUR packages that paru builds and installs.

pub mod builtin;
pub mod checks;
pub mod enable;
pub mod gate;
pub mod judge;
pub mod listing;
pub mod makepkg;
pub mod package_name;
pub mod paru_args;
pub mod paru_conf;
pub mod private_dir;
pub mod real_paru;
pub mod record;
pub mod runner;
pub mod sanitize;
pub mod session;
pub mod shim;
pub mod srcinfo;
pub mod store;
pub mod summary;
pub mod supervise;
pub mod terminal;
#[cfg(feature = "test-checks")]
mod test_checks;
pub mod verdict;

#[cfg(test)]
mod test_fakes;
