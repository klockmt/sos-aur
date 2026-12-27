use super::*;

fn plan() -> Plan {
    Plan {
        clone: "/home/u/clone/pkg".into(),
        git: GitEntry::Directory,
        blank_git: "/run/blank-git".into(),
        etc: vec!["java-openjdk".into()],
        read_only: vec![Bind::new("/s/passwd", "/etc/passwd")],
        writable: vec![Bind::new("/s/home", HOME)],
        environment: vec![("HOME".into(), HOME.into())],
        network: true,
        uid: 1000,
        gid: 1001,
    }
}

fn words(plan: &Plan) -> String {
    let args = arguments(plan);
    let words: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
    words.join(" ")
}

#[test]
fn starts_empty_and_isolates_everything() {
    let line = words(&plan());
    for wanted in [
        "--unshare-all --unshare-user --disable-userns --uid 1000 --gid 1001 --share-net",
        "--new-session --die-with-parent --as-pid-1 --cap-drop ALL",
        "--ro-bind-try /usr /usr",
        "--ro-bind-try /etc/java-openjdk /etc/java-openjdk",
        "--clearenv --setenv HOME /build/home",
        "--remount-ro /",
    ] {
        assert!(line.contains(wanted), "{wanted}: {line}");
    }
}

/// Without them these compilers do not find their own library.
#[test]
fn shows_where_compilers_find_their_library() {
    let line = words(&plan());
    for name in ["R", "dmd.conf", "findlib.conf", "ldc2.conf", "nim"] {
        let wanted = format!("--ro-bind-try /etc/{name} /etc/{name}");
        assert!(line.contains(&wanted), "{wanted}: {line}");
    }
}

/// xsltproc and the like find DocBook and its stylesheets there.
#[test]
fn shows_the_xml_and_sgml_catalogs() {
    let line = words(&plan());
    for wanted in ["/etc/xml /etc/xml", "/etc/sgml /etc/sgml"] {
        assert!(line.contains(&format!("--ro-bind-try {wanted}")), "{line}");
    }
}

#[test]
fn binds_neither_the_root_nor_a_home() {
    let line = words(&plan());
    for forbidden in [
        " / / ",
        " /home /home",
        " /home/u /home/u",
        " /etc /etc ",
        " /var /var ",
        "/run/user",
    ] {
        assert!(!line.contains(forbidden), "{forbidden}: {line}");
    }
    let targets = line.split(' ').filter(|word| *word == "/home/u").count();
    assert_eq!(targets, 0);
}

#[test]
fn git_is_covered_after_the_clone() {
    let mut plan = plan();
    let line = words(&plan);
    let clone = line.find("--bind /home/u/clone/pkg").expect("clone");
    let hidden = line
        .find("--ro-bind /run/blank-git /home/u/clone/pkg/.git")
        .expect("hidden");
    assert!(clone < hidden);
    plan.git = GitEntry::File;
    assert!(words(&plan).contains("--ro-bind /dev/null /home/u/clone/pkg/.git"));
}

#[test]
fn a_call_without_network_keeps_its_own_namespace() {
    let mut plan = plan();
    plan.network = false;
    assert!(!words(&plan).contains("--share-net"));
}
