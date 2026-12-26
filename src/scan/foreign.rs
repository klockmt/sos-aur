//! The foreign packages pacman has, and what its database says of each.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::package_name;
use crate::runner::{Call, Runner};

const TIMEOUT: Duration = Duration::from_secs(60);

/// One foreign package.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Installed {
    pub name: String,
    pub version: String,
    /// The recipe it was built from, by `%BASE%`.
    pub base: String,
    pub url: Option<String>,
    pub packager: String,
    /// Seconds since the epoch. Whoever builds a package writes this one.
    pub built: Option<u64>,
    /// Seconds since the epoch, as pacman saw it.
    pub installed: Option<u64>,
    /// Whether pacman verified a signature when installing it.
    pub signed: bool,
}

impl Installed {
    /// The name of its directory in pacman's database.
    pub fn entry(&self) -> String {
        format!("{}-{}", self.name, self.version)
    }
}

/// Name and version of every foreign package, as `pacman -Qm` lists them.
pub fn names(runner: &dyn Runner) -> Result<Vec<(String, String)>, String> {
    let mut call = Call::new("pacman", ["-Qm"], TIMEOUT);
    call.env = vec![("LC_ALL".into(), Some("C".into()))];
    let output = runner.run(&call)?;
    let text = String::from_utf8_lossy(&output.stdout);
    // It leaves with 1 and nothing when there are none.
    if output.status != 0 && !(output.status == 1 && text.trim().is_empty()) {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("pacman -Qm: {}", why.trim()));
    }
    text.lines().map(named).collect()
}

fn named(line: &str) -> Result<(String, String), String> {
    let found = line
        .split_once(' ')
        .filter(|(name, version)| package_name::is_valid(name) && is_version(version));
    let (name, version) =
        found.ok_or_else(|| format!("pacman -Qm line {line:?}, expected \"name version\""))?;
    Ok((name.into(), version.into()))
}

/// A version becomes part of a path.
fn is_version(version: &str) -> bool {
    let plain = |c: char| c.is_ascii_graphic() && c != '/';
    !version.is_empty() && version.chars().all(plain)
}

/// What the database at `database` says of `name` at `version`.
pub fn read(database: &Path, name: &str, version: &str) -> Result<Installed, String> {
    let entry = format!("{name}-{version}");
    let path = database.join("local").join(entry).join("desc");
    let text =
        fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let fields = fields(&String::from_utf8_lossy(&text));
    let one = |key: &str| fields.get(key).and_then(|values| values.first().cloned());
    let base = one("BASE").filter(|base| package_name::is_valid(base));
    Ok(Installed {
        name: name.into(),
        version: version.into(),
        base: base.unwrap_or_else(|| name.into()),
        url: one("URL"),
        packager: one("PACKAGER").unwrap_or_default(),
        built: one("BUILDDATE").and_then(|date| date.parse().ok()),
        installed: one("INSTALLDATE").and_then(|date| date.parse().ok()),
        signed: fields
            .get("VALIDATION")
            .is_some_and(|ways| ways.iter().any(|way| way == "pgp")),
    })
}

/// The `%KEY%` blocks of a database file.
fn fields(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut fields: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut key = None;
    for line in text.lines() {
        let title = line
            .strip_prefix('%')
            .and_then(|rest| rest.strip_suffix('%'));
        match (title, &key) {
            (Some(title), _) => key = Some(title.to_string()),
            _ if line.is_empty() => key = None,
            (None, Some(key)) => fields.entry(key.clone()).or_default().push(line.into()),
            (None, None) => (),
        }
    }
    fields
}

/// What a package calls configuration, by the path inside the root.
pub fn backups(database: &Path, package: &Installed) -> Result<BTreeSet<Vec<u8>>, String> {
    let path = database.join("local").join(package.entry()).join("files");
    let text =
        fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let lines = text.split(|byte| *byte == b'\n');
    let block = lines.skip_while(|line| *line != b"%BACKUP%").skip(1);
    let paths = block
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split(|byte| *byte == b'\t').next().map(<[u8]>::to_vec));
    Ok(paths.collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;
    use crate::runner::Output;
    use crate::test_fakes::FakeRunner;

    fn output(status: i32, stdout: &str) -> FakeRunner {
        FakeRunner::replying([Ok(Output {
            status,
            stdout: stdout.into(),
            stderr: Vec::new(),
        })])
    }

    #[test]
    fn lists_foreign_packages_and_refuses_odd_lines() {
        let found = names(&output(0, "a 1-1\nb-git r3.x-1\n")).expect("list");
        assert_eq!(found[1], ("b-git".into(), "r3.x-1".into()));
        assert_eq!(names(&output(1, "")), Ok(Vec::new()));
        assert!(names(&output(2, "")).is_err());
        assert!(names(&output(0, "--x 1\n")).is_err());
        assert!(names(&output(0, "a ../1\n")).is_err());
    }

    #[test]
    fn reads_the_description_and_the_configuration_files() {
        let database = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let dir = database.path().join("local/a-1-1");
        fs::create_dir_all(&dir).expect("dir");
        let desc = "%NAME%\na\n\n%BASE%\nbase\n\n%BUILDDATE%\n10\n\n%INSTALLDATE%\n20\n\n\
                    %VALIDATION%\nnone\n\n%URL%\nhttps://h\n\n%PACKAGER%\nUnknown Packager\n";
        fs::write(dir.join("desc"), desc).expect("write");
        let files = "%FILES%\netc/\netc/a.conf\n\n%BACKUP%\netc/a.conf\td41d\n";
        fs::write(dir.join("files"), files).expect("write");
        let found = read(database.path(), "a", "1-1").expect("desc");
        assert_eq!(
            (found.base.as_str(), found.built, found.installed),
            ("base", Some(10), Some(20))
        );
        assert!(!found.signed);
        let kept = backups(database.path(), &found).expect("files");
        assert_eq!(kept, [b"etc/a.conf".to_vec()].into());
        assert!(read(database.path(), "a", "2-1").is_err());
    }
}
