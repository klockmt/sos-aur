//! `sos-aur scan`: every installed foreign package, and the system entries no
//! package owns. Reads only; nothing is removed or changed.

pub mod altered;
pub mod disk;
#[cfg(test)]
mod fixture;
pub mod foreign;
pub mod listed;
pub mod local;
pub mod members;
pub mod old_download;
pub mod programs;
pub mod recipe;
pub mod survey;
pub mod system;
