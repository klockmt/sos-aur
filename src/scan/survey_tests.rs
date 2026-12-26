use super::*;
use crate::after::fake_system::{FakeGzip, FakeSystem};

#[test]
fn a_file_the_manifest_leaves_out_is_surveyed_without_a_checksum() {
    let system = FakeSystem::new();
    system.write("usr/bin/a", "a");
    system.write("usr/bin/b", "b");
    system.install("pkg-1-1", &["usr/bin/a", "usr/bin/b"]);
    let manifest = system.path("var/lib/pacman/local/pkg-1-1/mtree");
    let text = std::fs::read_to_string(&manifest).expect("manifest");
    let only: Vec<&str> = text
        .lines()
        .filter(|line| !line.contains("usr/bin/b"))
        .collect();
    std::fs::write(&manifest, only.join("\n")).expect("write");
    let package = Installed {
        name: "pkg".into(),
        version: "1-1".into(),
        ..Installed::default()
    };
    let files = survey(&system.pacman(), &FakeGzip, &package).expect("survey");
    let sums: Vec<bool> = files.iter().map(|f| f.shipped.sha256.is_empty()).collect();
    assert_eq!(sums, [false, true], "{files:?}");
}
