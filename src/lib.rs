//! Checks AUR packages that paru builds and installs.

pub mod after;
pub mod allow_command;
pub mod approval;
pub mod archive;
pub mod aur_info;
pub mod aur_rpc;
pub mod aur_urls;
pub mod built;
pub mod builtin;
pub mod check_command;
pub mod checks;
pub mod digest;
pub mod enable;
pub mod extra_scan;
pub mod gate;
pub mod git;
pub mod isolation;
pub mod judge;
pub mod listing;
pub mod makepkg;
pub mod matched_line;
pub mod origin;
pub mod package_name;
pub mod paru_args;
pub mod paru_conf;
pub mod pkgbuild;
pub mod private_dir;
pub mod real_paru;
pub mod recipe_files;
pub mod record;
pub mod runner;
pub mod sanitize;
pub mod scan;
pub mod session;
pub mod shell_file;
pub mod shim;
pub mod srcinfo;
pub mod store;
pub mod summary;
pub mod supervise;
pub mod synthetic;
pub mod terminal;
#[cfg(feature = "test-checks")]
mod test_checks;
pub mod traur;
pub mod traur_report;
pub mod unread_files;
pub mod verdict;
pub mod version_blank;
pub mod vetted;

#[cfg(test)]
mod test_fakes;
