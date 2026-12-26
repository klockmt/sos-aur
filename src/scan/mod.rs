//! `sos-aur scan`: every installed foreign package, and the system entries no
//! package owns. Reads only; nothing is removed or changed.

pub mod disk;
pub mod foreign;
pub mod survey;
