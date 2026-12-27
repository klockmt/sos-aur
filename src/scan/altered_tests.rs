use sha2::{Digest, Sha256};

use super::*;
use crate::after::fake_system::FakeSystem;
use crate::scan::fixture::{file, holding};

#[test]
fn the_same_content_and_rights_are_silent() {
    assert!(differences(&file("usr/bin/x")).is_empty());
}

#[test]
fn a_changed_program_is_told_and_a_changed_setting_only_noted() {
    let changed = holding(file("usr/bin/x"), Some("bb"));
    let found = differences(&changed);
    assert!(
        matches!(found[..], [Difference::Found("altered-content", _)]),
        "{found:?}"
    );
    let mut setting = holding(file("etc/x.conf"), Some("bb"));
    setting.backup = true;
    assert!(matches!(differences(&setting)[..], [Difference::Noted(_)]));
}

#[test]
fn python_caches_may_change() {
    let cache = holding(file("usr/lib/p/__pycache__/a.cpython-3.pyc"), Some("bb"));
    let noted = Difference::Noted("Python caches that differ from the package's");
    assert_eq!(differences(&cache), [noted]);
    let mut gone = file("usr/lib/p/__pycache__/a.cpython-3.pyc");
    gone.disk.kind = OnDisk::Missing;
    assert_eq!(differences(&gone), [noted]);
    let sealed = holding(file("usr/lib/p/__pycache__/a.cpython-3.pyc"), None);
    assert_eq!(differences(&sealed), [Difference::Unread]);
    let odd = holding(file("usr/lib/p/a.pyc"), Some("bb"));
    assert_eq!(differences(&odd).len(), 1);
}

#[test]
fn an_unreadable_file_is_not_called_unchanged() {
    assert_eq!(differences(&holding(file("x"), None)), [Difference::Unread]);
    let mut gone = file("x");
    gone.disk.kind = OnDisk::Unreadable;
    assert_eq!(differences(&gone), [Difference::Unread]);
    let mut unhashed = file("x");
    unhashed.shipped.sha256.clear();
    assert_eq!(differences(&unhashed), [Difference::Unrecorded]);
}

#[test]
fn a_new_setuid_bit_and_a_new_link_target_are_told() {
    let mut setuid = file("usr/bin/x");
    setuid.disk.mode = 0o4755;
    let found = differences(&setuid);
    assert!(
        matches!(found[..], [Difference::Found("altered-rights", _)]),
        "{found:?}"
    );
    let mut link = file("usr/lib/l");
    link.shipped.kind = "link".into();
    link.shipped.link = "a".into();
    link.disk.kind = OnDisk::Link("a".into());
    assert!(differences(&link).is_empty());
    link.disk.kind = OnDisk::Link("/tmp/a".into());
    assert!(matches!(
        differences(&link)[..],
        [Difference::Found("altered-link", _)]
    ));
    link.disk.kind = OnDisk::Directory;
    assert!(matches!(
        differences(&link)[..],
        [Difference::Found("altered-kind", _)]
    ));
}

#[test]
fn a_program_that_changes_hands_is_told_and_other_modes_noted() {
    let mut owned = file("usr/bin/x");
    (owned.shipped.mode, owned.disk.mode, owned.disk.uid) = (0o755, 0o755, 1000);
    let found = differences(&owned);
    assert!(
        matches!(found[..], [Difference::Found("altered-owner", _)]),
        "{found:?}"
    );
    let mut closed = file("etc/x");
    closed.disk.mode = 0o600;
    assert!(matches!(differences(&closed)[..], [Difference::Noted(_)]));
}

#[test]
fn what_is_gone_is_noted() {
    let mut gone = file("x");
    gone.disk.kind = OnDisk::Missing;
    assert!(matches!(differences(&gone)[..], [Difference::Noted(_)]));
}

/// On CachyOS traur lets its own hook use the network, right after the install.
#[test]
fn the_line_traur_sets_in_its_own_hook_is_no_change() {
    let hash = |text: &str| crate::archive::hex(&Sha256::digest(text));
    let text = "[Action]\nExec = /usr/bin/traur-hook\n# NetworkAccess = allowed\n";
    let set = text.replace("# Net", "Net");
    let more = format!("{set}Exec = /tmp/x\n");
    let system = FakeSystem::new();
    for (name, now, changes) in [("traur", &set, 0), ("traur", &more, 1), ("other", &set, 1)] {
        let relative = format!("usr/share/libalpm/hooks/{name}.hook");
        system.write(&relative, now);
        let mut hook = holding(file(&relative), Some(&hash(now)));
        hook.path = system.path(&relative);
        hook.shipped.sha256 = hash(text);
        assert_eq!(differences(&hook).len(), changes, "{name}: {now}");
    }
}
