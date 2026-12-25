use std::collections::HashMap;

use super::*;
use crate::private_dir::PrivateDir;

/// A home, an /etc and the environment, all inside one temporary directory.
struct FakeSystem {
    dir: PrivateDir,
    variables: HashMap<&'static str, String>,
}

impl FakeSystem {
    fn new() -> Self {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let home = dir.path().display().to_string();
        Self {
            dir,
            variables: HashMap::from([("HOME", home)]),
        }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(&path, text).expect("write");
        path
    }

    fn set(&mut self, name: &'static str, value: impl AsRef<Path>) {
        self.variables
            .insert(name, value.as_ref().display().to_string());
    }

    fn load(&self) -> Result<ParuConf, String> {
        let system = self.dir.path().join("etc.conf");
        let variable = |name: &str| self.variables.get(name).cloned();
        load(&Sources {
            system: &system,
            variable: &variable,
        })
    }
}

const CHROOT: &str = "[options]\nChroot\n";

#[test]
fn reads_the_aur_urls_of_the_options_section() {
    let mut system = FakeSystem::new();
    let text = "[options]\nAurUrl = https://a\nAurRpcUrl=https://r\n[bin]\nAurUrl = x\n";
    let path = system.write("aur.conf", text);
    system.set("PARU_CONF", path);
    let aur = system.load().expect("load").aur;
    assert_eq!(aur.git.as_deref(), Some("https://a"));
    assert_eq!(aur.rpc.as_deref(), Some("https://r"));
}

#[test]
fn no_files_means_no_settings() {
    assert_eq!(FakeSystem::new().load(), Ok(ParuConf::default()));
}

#[test]
fn reads_system_then_user_and_the_user_wins() {
    let system = FakeSystem::new();
    system.write("etc.conf", "[options]\nChroot\n[bin]\nMakepkg = a\n");
    system.write(
        ".config/paru/paru.conf",
        "[options]\nNoChroot\n# c\n[bin]\n Makepkg=b \n",
    );
    let conf = system.load().expect("load");
    assert_eq!(conf.makepkg.as_deref(), Some("b"));
    assert!(!conf.chroot);
}

#[test]
fn xdg_config_home_replaces_dot_config_only_when_absolute() {
    let mut system = FakeSystem::new();
    system.write("xdg/paru/paru.conf", CHROOT);
    system.set("XDG_CONFIG_HOME", "xdg");
    assert!(!system.load().expect("relative").chroot);
    system.set("XDG_CONFIG_HOME", system.dir.path().join("xdg"));
    assert!(system.load().expect("absolute").chroot);
}

#[test]
fn paru_conf_replaces_every_other_file_and_must_exist() {
    let mut system = FakeSystem::new();
    system.write("etc.conf", CHROOT);
    let other = system.write("other.conf", "[options]\n");
    system.set("PARU_CONF", other);
    assert!(!system.load().expect("override").chroot);
    system.set("PARU_CONF", "/nonexistent/paru.conf");
    assert!(system.load().is_err());
}

#[test]
fn follows_includes_with_variables_and_carries_the_section() {
    let system = FakeSystem::new();
    system.write("extra", "Chroot = /x\n[bin]\n");
    system.write(
        ".config/paru/paru.conf",
        "[options]\nInclude = ${HOME}/extra\nMakepkg = $HOME/m\n",
    );
    let conf = system.load().expect("load");
    assert!(conf.chroot);
    assert!(conf.makepkg.expect("makepkg").ends_with("/m"));
}

#[test]
fn including_the_system_file_does_not_replay_it() {
    let system = FakeSystem::new();
    system.write("etc.conf", CHROOT);
    system.write(
        ".config/paru/paru.conf",
        "[options]\nNoChroot\nInclude = $HOME/etc.conf\n",
    );
    assert!(!system.load().expect("load").chroot);
}

#[test]
fn what_cannot_be_followed_is_an_error() {
    for include in ["$UNSET/x", "/nonexistent", "a\\$b", "${HOME"] {
        let system = FakeSystem::new();
        system.write(
            ".config/paru/paru.conf",
            &format!("[options]\nInclude = {include}\n"),
        );
        assert!(system.load().is_err(), "{include}");
    }
}

#[test]
fn an_include_loop_ends() {
    let system = FakeSystem::new();
    system.write("loop", "Include = $HOME/loop\n");
    system.write(".config/paru/paru.conf", "Include = $HOME/loop\n");
    assert!(system.load().expect_err("loop").contains("nested"));
}
