use std::fs;

use super::*;
use crate::private_dir::PrivateDir;
use crate::scan::fixture::file;

fn all(_: &str) -> bool {
    true
}

#[test]
fn the_install_script_and_the_files_become_members() {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    let mut unit = file("etc/x.conf");
    unit.path = dir.path().join("x.conf");
    fs::write(&unit.path, "hi").expect("write");
    let mut gone = file("etc/gone");
    gone.disk.kind = OnDisk::Missing;
    let read = contents(&[unit, gone], Some(b"post_install() { :; }"), &all);
    let paths: Vec<&str> = read.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, [".INSTALL", "etc/x.conf"]);
    assert_eq!(read.entries[1].text.as_deref(), Some(&b"hi"[..]));
    assert_eq!(read.entries[1].hash, "aa");
    assert_eq!(read.failure, None);
}

#[test]
fn only_what_is_asked_for_is_read() {
    let read = contents(&[], Some(b"x"), &|_| false);
    assert_eq!(read.entries[0].text, None);
}
