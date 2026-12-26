use super::*;

fn place(url: &str) -> Place {
    url::parse(url).expect("a URL").place()
}

fn places(urls: &[&str]) -> BTreeSet<Place> {
    urls.iter().map(|url| place(url)).collect()
}

const REAL: &str = "https://github.com/real/tool";
const FAKE: &str = "https://github.com/fake/tool";

fn from(urls: &[&str]) -> Identity {
    Identity {
        programs: places(urls),
        ..Identity::default()
    }
}

fn ids(identity: &Identity) -> Vec<String> {
    identity.doubts().into_iter().map(|f| f.id).collect()
}

fn arch(url: &str) -> Option<ArchPackage> {
    Some(ArchPackage {
        name: "tool".into(),
        url: url.into(),
    })
}

#[test]
fn a_recipe_agreeing_with_itself_is_not_called_confirmed() {
    let mut identity = from(&[REAL]);
    identity.home = Some(place(REAL));
    assert!(identity.doubts().is_empty());
    let basis = identity.basis();
    assert!(basis.contains("nothing independent"), "{basis}");
    identity.home = Some(place("https://tool.example"));
    assert!(identity.basis().contains("url= names tool.example instead"));
    assert!(identity.doubts().is_empty());
}

#[test]
fn a_first_install_is_doubted_for_each_of_these() {
    let mut account = from(&[FAKE]);
    account.home = Some(place(REAL));
    assert_eq!(ids(&account), ["origin-outside-home"]);
    for elsewhere in [
        "https://files.evil.example/x",
        "https://codeberg.org/real/tool",
    ] {
        account.programs = places(&[elsewhere]);
        assert_eq!(ids(&account), ["origin-outside-home"], "{elsewhere}");
    }
    let mut taken = from(&[FAKE]);
    taken.added = places(&[FAKE]);
    assert_eq!(ids(&taken), ["origin-added"]);
    let mut beside = from(&[REAL, "https://evil.example/x"]);
    beside.added = places(&["https://evil.example/x"]);
    assert_eq!(ids(&beside), ["origin-added"]);
    let mut new = from(&[FAKE]);
    new.recent = true;
    assert_eq!(ids(&new), ["origin-recent"]);
    let mut other = from(&[FAKE]);
    other.arch = arch(REAL);
    assert_eq!(ids(&other), ["origin-arch"]);
}

#[test]
fn arch_naming_the_place_outweighs_a_young_or_changed_recipe() {
    let mut identity = from(&[REAL]);
    identity.arch = arch(REAL);
    identity.recent = true;
    identity.added = places(&[REAL]);
    assert!(identity.doubts().is_empty());
    assert!(identity.basis().contains("Arch's own package tool"));
    // A website as Arch's home says nothing about a repository.
    identity.arch = arch("https://tool.example");
    assert_eq!(ids(&identity), ["origin-added"]);
}

#[test]
fn an_installed_version_is_what_a_later_one_is_compared_with() {
    let mut identity = from(&[REAL]);
    identity.keys = ["AB".to_string()].into();
    identity.accepted = identity.origins().into_iter().collect();
    identity.recent = true;
    identity.added = places(&[REAL]);
    assert!(identity.doubts().is_empty());
    assert!(identity.basis().contains("installed before"));
    identity.programs = places(&[FAKE]);
    let moved = identity.doubts().remove(0);
    let detail = moved.detail.expect("detail");
    assert_eq!(
        detail,
        "before: github.com/real/tool, key:AB; now: github.com/fake/tool, key:AB"
    );
    identity.programs = places(&[REAL]);
    for keys in [
        vec![],
        vec!["CD".to_string()],
        vec!["AB".into(), "CD".into()],
    ] {
        identity.keys = keys.into_iter().collect();
        assert_eq!(ids(&identity), ["origin-changed"]);
    }
}

#[test]
fn a_home_arch_names_elsewhere_is_said() {
    let mut identity = from(&["https://downloads.example/x"]);
    identity.home = Some(place("https://downloads.example"));
    identity.arch = arch("https://tool.example");
    assert!(identity.doubts().is_empty());
    let basis = identity.basis();
    assert!(
        basis.ends_with("; Arch's own package tool names tool.example instead"),
        "{basis}"
    );
    identity.arch = arch("https://downloads.example");
    assert!(!identity.basis().contains("instead"));
}
