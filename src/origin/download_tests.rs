use super::*;

fn source(entry: &str) -> Source {
    Source {
        entry: entry.into(),
        sums: vec![("sha256", "ab".into()), ("md5", "SKIP".into())],
    }
}

fn declared(entries: &[&str]) -> Declared {
    Declared {
        builds: true,
        sources: entries.iter().map(|entry| source(entry)).collect(),
        ..Declared::default()
    }
}

#[test]
fn reads_names_kinds_and_pinned_sums() {
    let found = downloads(
        &declared(&[
            "tool.deb::https://h.example/x?dl=1",
            "https://h.example/LICENSE",
            "https://h.example/a.tar.gz.asc",
            "LICENSE::https://h.example/payload",
            "local.desktop",
        ])
        .sources,
    );
    let seen: Vec<_> = found.iter().map(|d| (d.file.as_str(), d.kind)).collect();
    assert_eq!(
        seen,
        [
            ("tool.deb", Kind::Program),
            ("LICENSE", Kind::Data),
            ("a.tar.gz.asc", Kind::Signature),
            ("LICENSE", Kind::Program),
        ]
    );
    assert_eq!(found[0].sums, [("sha256", "ab".into())]);
}

#[test]
fn prebuilt_is_told_from_names() {
    for entry in [
        "https://h/a.deb",
        "https://h/App.AppImage",
        "https://h/tool-1.0-x86_64.tar.gz",
        "https://h/tool_1.0_amd64.tar.zst",
        "https://h/tool-linux.tar.gz",
        "https://h/tool-x64.zip",
        "tool.rpm::https://h/download?id=1",
        "https://h/lib.jar",
    ] {
        assert!(is_prebuilt("tool", &declared(&[entry])), "{entry}");
    }
    for entry in [
        "https://h/tool-1.0.tar.gz",
        "https://h/linux-6.1.tar.xz",
        "https://h/x640-1.tar.gz",
        "git+https://h/x86_64-tools.git",
        "https://h/fix-x86_64.patch",
        "local-x86_64.bin",
    ] {
        assert!(!is_prebuilt("tool", &declared(&[entry])), "{entry}");
    }
}

#[test]
fn the_name_or_a_missing_build_step_makes_a_recipe_prebuilt() {
    let plain = declared(&["https://h/tool-1.0.tar.gz"]);
    assert!(is_prebuilt("tool-bin", &plain));
    let split = Declared {
        names: vec!["tool".into(), "tool-cli-bin".into()],
        ..plain.clone()
    };
    assert!(is_prebuilt("tool", &split));
    let unbuilt = Declared {
        builds: false,
        ..plain.clone()
    };
    assert!(is_prebuilt("tool", &unbuilt));
    let any = Declared {
        any_arch: true,
        ..unbuilt
    };
    assert!(!is_prebuilt("tool", &any));
}

#[test]
fn data_is_the_program_only_when_there_is_nothing_else() {
    let kinds = |entries: &[&str]| -> Vec<Kind> {
        let found = judged(&declared(entries).sources);
        found.iter().map(|d| d.kind).collect()
    };
    let alone = kinds(&["https://h/x.png", "https://h/x.png.sig"]);
    assert_eq!(alone, [Kind::Program, Kind::Signature]);
    let beside = kinds(&["https://h/x.png", "https://h/tool"]);
    assert_eq!(beside, [Kind::Data, Kind::Program]);
    let mut unbuilt = declared(&["https://h/x.png"]);
    unbuilt.builds = false;
    assert!(is_prebuilt("tool", &unbuilt));
}
