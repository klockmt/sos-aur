//! Checks AUR packages that paru builds and installs.

pub mod checks;
pub mod gate;
pub mod judge;
pub mod makepkg;
pub mod paru_args;
pub mod paru_conf;
pub mod private_dir;
pub mod sanitize;
pub mod session;
pub mod srcinfo;
pub mod summary;
pub mod terminal;
pub mod verdict;

#[cfg(test)]
mod test_fakes;
