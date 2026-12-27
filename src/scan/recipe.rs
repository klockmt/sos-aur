//! The recipe the AUR has now, fetched and checked as `check` does, without
//! makepkg and without remembering anything.

use std::collections::{BTreeMap, BTreeSet};
use std::env::consts::ARCH;
use std::path::Path;

use crate::aur_rpc::AurRpc;
use crate::builtin::Outside;
use crate::check_command::fetch_recipe;
use crate::checks::{Checks, Recipe};
use crate::digest::{Digests, recipe_digests};
use crate::origin::download;
use crate::origin::github::Releases;
use crate::package_name;
use crate::pkgbuild;
use crate::srcinfo;
use crate::verdict::Report;

use super::foreign::Installed;
use super::old_download::{self, Said};

/// Names asked in one request.
const ASKED: usize = 100;

/// What the recipe of one base showed.
#[derive(Debug, Clone, Default)]
pub struct Examined {
    pub report: Report,
    /// For what was accepted before; `None` covers nothing.
    pub digests: Option<Digests>,
    /// The version `.SRCINFO` shows, unless building decides it.
    pub version: Option<String>,
    /// About the download of the installed version, when the recipe moved on.
    pub old: Vec<Said>,
}

/// The base of each package the AUR has, by package name. A package counts as
/// there under its own name or under the base it was built from.
pub fn look_up(rpc: &AurRpc, packages: &[Installed]) -> Result<BTreeMap<String, String>, String> {
    let names: BTreeSet<&str> = packages
        .iter()
        .flat_map(|p| [p.name.as_str(), p.base.as_str()])
        .collect();
    let names: Vec<&str> = names.into_iter().collect();
    let mut found = Vec::new();
    for chunk in names.chunks(ASKED) {
        found.extend(rpc.info(chunk)?);
    }
    let bases = packages.iter().filter_map(|package| {
        let own = found.iter().find(|one| one.name == package.name);
        let shared = || found.iter().find(|one| one.base == package.base);
        let base = &own.or_else(shared)?.base;
        package_name::is_valid(base).then(|| (package.name.clone(), base.clone()))
    });
    Ok(bases.collect())
}

pub struct Recipes<'a> {
    pub outside: &'a Outside,
    pub checks: &'a Checks,
    pub git_url: &'a str,
    pub releases: Releases,
}

impl Recipes<'_> {
    pub fn examine(&self, base: &str, installed: &str) -> Result<Examined, String> {
        let (_dir, clone_dir) = fetch_recipe(base, self.git_url, self.outside)?;
        let runner = self.outside.runner.as_ref();
        let digests = recipe_digests(&clone_dir, runner).ok();
        let report = self.checks.recipe_report(&Recipe {
            clone_dir: &clone_dir,
            package_base: base,
        });
        let (version, old) = self.earlier(&clone_dir, base, installed);
        Ok(Examined {
            report,
            digests,
            version,
            old,
        })
    }

    /// The version the recipe declares, and what the download of the installed
    /// one says when the recipe moved on.
    fn earlier(&self, dir: &Path, base: &str, installed: &str) -> (Option<String>, Vec<Said>) {
        let version = match declared_version(dir) {
            Ok(version) => version,
            Err(why) => {
                let why =
                    format!("the installed version was not compared with the recipe's: {why}");
                return (None, vec![Said::Unchecked(why)]);
            }
        };
        if version.as_deref().is_none_or(|now| now == installed) {
            return (version, Vec::new());
        }
        let runner = self.outside.runner.as_ref();
        let old = old_download::check(runner, &self.releases, dir, base, installed);
        (version, old)
    }
}

/// The version the recipe in `dir` declares, when it declares a fixed one.
fn declared_version(dir: &Path) -> Result<Option<String>, String> {
    let srcinfo = srcinfo::read(dir)?;
    Ok(srcinfo.and_then(|text| fixed_version(&text)))
}

/// The version to compare the installed one with. A recipe that builds from a
/// repository gets its version while building, so what it shows says nothing.
fn fixed_version(srcinfo: &str) -> Option<String> {
    let declared = pkgbuild::from_srcinfo(srcinfo, ARCH);
    let moving = download::judged(&declared.sources)
        .iter()
        .any(|one| one.url.vcs);
    version_of(srcinfo).filter(|_| !moving)
}

/// `[epoch:]pkgver-pkgrel`, as pacman writes it.
pub(super) fn version_of(srcinfo: &str) -> Option<String> {
    let value = |key: &str| {
        let mut found = srcinfo::values(srcinfo).filter(|(name, _)| *name == key);
        found.next().map(|(_, value)| value.to_string())
    };
    let version = format!("{}-{}", value("pkgver")?, value("pkgrel")?);
    Some(match value("epoch") {
        Some(epoch) if epoch != "0" => format!("{epoch}:{version}"),
        _ => version,
    })
}

#[cfg(test)]
#[path = "recipe_tests.rs"]
mod tests;
