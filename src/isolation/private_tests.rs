use super::*;
use crate::private_dir::PrivateDir;
use crate::test_fakes::FakeRunner;

struct Fixture {
    root: PrivateDir,
}

impl Fixture {
    fn new() -> Self {
        let root = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(&path, text).expect("write");
        path
    }

    fn run<T>(&self, vars: &[(&str, &str)], action: impl FnOnce(&User<'_>) -> T) -> T {
        let variable = |name: &str| {
            let found = vars.iter().find(|(n, _)| *n == name);
            found.map(|(_, value)| OsString::from(value))
        };
        let home = self.path("home");
        action(&User {
            uid: 1000,
            gid: 1001,
            home: &home,
            variable: &variable,
        })
    }
}

fn targets(private: &Private) -> Vec<PathBuf> {
    private.read_only.iter().map(|b| b.target.clone()).collect()
}

#[test]
fn the_accounts_hold_only_the_builder() {
    let fixture = Fixture::new();
    let dir = fixture.path("pkg");
    let private = fixture
        .run(&[], |user| prepare(&dir, user))
        .expect("prepare");
    assert_eq!(private.writable, [Bind::new(dir.join("home"), HOME)]);
    let passwd = fs::read_to_string(dir.join("passwd")).expect("passwd");
    assert!(passwd.contains("builder:x:1000:1001::/build/home:"));
    assert!(targets(&private).contains(&"/etc/passwd".into()));
    assert!(targets(&private).contains(&"/etc/hosts".into()));
}

/// pacman stops on an include that is not there, and when it cannot look up the
/// user its configuration names.
#[test]
fn pacman_gets_one_file_with_its_database_and_no_download_user() {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    let mut private = Private::default();
    let says = "[options]\nDBPath = /srv/db/\nDownloadUser = alpm\nColor\n[core]\nUsage = All\n";
    let runner = FakeRunner::answering(0, says);
    pacman(dir.path(), &runner, &mut private).expect("asked");
    let conf = fs::read_to_string(dir.path().join("pacman.conf")).expect("conf");
    assert_eq!(
        conf,
        "[options]\nDBPath = /srv/db/\nColor\n[core]\nUsage = All\n"
    );
    let expected = ["/etc/pacman.conf", "/srv/db/"].map(PathBuf::from);
    assert_eq!(targets(&private), expected);
    for runner in [
        FakeRunner::answering(1, ""),
        FakeRunner::answering(0, "[options]\n"),
    ] {
        assert!(pacman(dir.path(), &runner, &mut private).is_err());
    }
}

#[test]
fn the_git_directory_shown_is_a_repository_without_commits() {
    let fixture = Fixture::new();
    let dir = fixture.path("pkg");
    let private = fixture
        .run(&[], |user| prepare(&dir, user))
        .expect("prepare");
    let git = private.blank_git;
    assert!(git.starts_with(&dir) && !git.starts_with(dir.join("home")));
    let head = fs::read_to_string(git.join("HEAD")).expect("HEAD");
    assert_eq!(head, "ref: refs/heads/sos-aur-blank\n");
    assert!(git.join("objects").is_dir() && git.join("refs").is_dir());
}

#[test]
fn rustup_gets_its_own_home_with_the_toolchains_and_no_overrides() {
    let fixture = Fixture::new();
    fixture.file("home/.rustup/toolchains/stable/bin/cargo", "");
    let settings = "default_toolchain = \"stable\"\n[overrides]\n\"/w\" = \"x\"\n";
    fixture.file("home/.rustup/settings.toml", settings);
    fixture.file("home/.rustup/downloads/x", "");
    let dir = fixture.path("pkg");
    let private = fixture
        .run(&[], |user| prepare(&dir, user))
        .expect("prepare");
    let root = fixture.path("home/.rustup");
    // rustup creates directories in its home, so that cannot be read-only.
    let own = Bind::new(dir.join("rustup"), "/build/rustup");
    assert!(private.writable.contains(&own));
    let toolchains = Bind::new(root.join("toolchains"), "/build/rustup/toolchains");
    assert!(private.read_only.contains(&toolchains));
    assert!(targets(&private).contains(&"/build/rustup/settings.toml".into()));
    let variable = ("RUSTUP_HOME".into(), "/build/rustup".into());
    assert!(private.environment.contains(&variable));
    assert!(!targets(&private).contains(&root));
    let copy = fs::read_to_string(dir.join("rustup-settings.toml")).expect("copy");
    assert_eq!(copy, "default_toolchain = \"stable\"\n");
    assert_eq!(private.fixed, [root]);
}

#[test]
fn the_users_makepkg_conf_moves_to_the_private_config() {
    let fixture = Fixture::new();
    let conf = fixture.file("home/.makepkg.conf", "");
    let mut private = Private::default();
    fixture.run(&[], |user| makepkg_config(None, user, &mut private));
    let target = Path::new(CONFIG).join("pacman/makepkg.conf");
    assert_eq!(private.read_only, [Bind::new(conf, target)]);
}

#[test]
fn a_custom_config_stays_where_it_is() {
    let fixture = Fixture::new();
    let custom = fixture.file("conf/my.conf", "");
    fixture.file("home/.makepkg.conf", "");
    let mut private = Private::default();
    fixture.run(&[], |user| {
        makepkg_config(Some(&custom), user, &mut private);
    });
    assert_eq!(private.read_only, [Bind::same(&custom)]);
}

#[test]
fn ccache_gets_a_part_of_its_own() {
    let fixture = Fixture::new();
    let mut private = Private::default();
    fixture
        .run(&[], |user| ccache("good", user, &mut private))
        .expect("ccache");
    let part = fixture.path("home/.cache/ccache/sos-aur/good");
    assert!(part.is_dir());
    assert_eq!(private.writable, [Bind::new(part, CCACHE)]);
}

#[test]
fn exports_only_the_named_public_keys() {
    let fixture = Fixture::new();
    let runner = FakeRunner::answering(0, "KEYS");
    let mut private = Private::default();
    let named = ["--export-secret-keys".to_string(), "0".repeat(40)];
    keys(fixture.root.path(), &named, &runner, &mut private).expect("keys");
    let calls = runner.calls();
    assert_eq!(
        calls[0].args.last().expect("key"),
        "0000000000000000000000000000000000000000"
    );
    assert!(
        !calls[0]
            .args
            .iter()
            .any(|arg| arg == "--export-secret-keys")
    );
    assert_eq!(private.read_only[0].target, Path::new(KEYS).join(KEY_FILE));
}

#[test]
fn without_a_named_key_gpg_is_not_run() {
    let fixture = Fixture::new();
    let runner = FakeRunner::default();
    let mut private = Private::default();
    let named = ["not-a-key".to_string()];
    keys(fixture.root.path(), &named, &runner, &mut private).expect("keys");
    assert!(runner.calls().is_empty());
}
