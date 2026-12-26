use super::*;
use crate::private_dir::PrivateDir;

fn file(path: &str, text: &str) -> TextFile {
    TextFile {
        path: path.into(),
        text: text.into(),
        shell: false,
        exact_only: false,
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
    let copies = write(dir.path(), &file("../a;b.install", "one")).expect("write");
    let pkgbuild = fs::read_to_string(dir.path().join("PKGBUILD")).expect("read");
    assert_eq!(
        pkgbuild,
        "pkgname=recipe-files\npkgver=1\npkgrel=1\narch=(any)\n\
         source=(\n  rf0000.sh\n  rf0000.py\n)\n\
         install=rf0000.install\nbuild() {\n  bash rf0000.sh\n  python3 rf0000.py\n  true\n}\n"
    );
    assert_eq!(copies, ["rf0000.sh", "rf0000.py", "rf0000.install"]);
    for name in copies {
        let copy = fs::read_to_string(dir.path().join(name)).expect("copy");
        assert_eq!(copy, "one");
    }
}
