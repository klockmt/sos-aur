use super::*;
use crate::private_dir::PrivateDir;

fn file(path: &str, text: &str) -> TextFile {
    TextFile {
        path: path.into(),
        text: text.into(),
    }
}

#[test]
fn shapes_follow_content_not_only_the_name() {
    let names = |path: &str, text: &str| {
        let shapes = shapes(&file(path, text));
        shapes
            .iter()
            .map(|shape| shape.extension())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(".x.dat", "echo"), ["sh", "py"]);
    assert_eq!(
        names("a.txt", "post_upgrade() { :; }"),
        ["sh", "py", "install"]
    );
    assert_eq!(names("a.install", ""), ["sh", "py", "install"]);
    assert_eq!(names("a", "[Action]\n Exec = /x"), ["sh", "py", "hook"]);
    assert_eq!(names("a.hook", ""), ["sh", "py", "hook"]);
}

#[test]
fn the_pkgbuild_lists_and_runs_every_copy_under_generated_names() {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    let batch = [file("../a;b", "one"), file("x.install", "two")];
    let names = write(dir.path(), &batch).expect("write");
    let pkgbuild = fs::read_to_string(dir.path().join("PKGBUILD")).expect("read");
    assert_eq!(
        pkgbuild,
        "pkgname=recipe-files\npkgver=1\npkgrel=1\narch=(any)\n\
         source=(\n  rf0000.sh\n  rf0000.py\n  rf0001.sh\n  rf0001.py\n)\n\
         install=rf0001.install\nbuild() {\n  bash rf0000.sh\n  python3 rf0000.py\n\
         \x20 bash rf0001.sh\n  python3 rf0001.py\n  true\n}\n"
    );
    assert_eq!(names.len(), 5);
    for (name, path) in names {
        let copy = fs::read_to_string(dir.path().join(&name)).expect("copy");
        let original = batch.iter().find(|file| file.path == path).expect("path");
        assert_eq!(copy, original.text);
    }
}

#[test]
fn batches_stay_within_the_source_count_and_size() {
    let small: Vec<TextFile> = (0..40).map(|n| file(&n.to_string(), "x")).collect();
    let lengths: Vec<usize> = batches(&small).iter().map(|b| b.len()).collect();
    assert_eq!(lengths, [16, 16, 8]);
    let large = "x".repeat(MAX_SIZE as usize);
    let large: Vec<TextFile> = (0..3).map(|n| file(&n.to_string(), &large)).collect();
    let lengths: Vec<usize> = batches(&large).iter().map(|b| b.len()).collect();
    assert_eq!(lengths, [2, 1]);
    assert!(batches(&[]).is_empty());
}
