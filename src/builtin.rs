//! The checks the release binary runs.

use std::env;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::aur_info::AurInfo;
use crate::aur_rpc::AurRpc;
use crate::built::BuiltArchives;
use crate::checks::Checks;
use crate::runner::{Runner, SystemRunner};
use crate::srcinfo::SrcinfoName;
use crate::store::{self, FileRecords, Records};
use crate::traur::Traur;

/// What the checks reach the outside through.
pub struct Outside {
    pub runner: Rc<dyn Runner>,
    pub rpc: Rc<AurRpc>,
    pub records: Rc<dyn Records>,
}

impl Outside {
    /// The real programs and store, with the RPC at `rpc_url`.
    ///
    /// ```no_run
    /// let outside = sos_aur::builtin::Outside::from_env("https://aur.archlinux.org/rpc".into())?;
    /// let checks = sos_aur::builtin::checks(&outside);
    /// # Ok::<(), String>(())
    /// ```
    pub fn from_env(rpc_url: String) -> Result<Self, String> {
        let state = store::state_dir(env::var_os("XDG_STATE_HOME"), env::var_os("HOME"))?;
        let runner: Rc<dyn Runner> = Rc::new(SystemRunner::from_env());
        Ok(Self {
            rpc: Rc::new(AurRpc::new(runner.clone(), rpc_url)),
            records: Rc::new(FileRecords::new(state)),
            runner,
        })
    }
}

pub fn checks(outside: &Outside) -> Checks {
    // A clock before 1970 only makes every package look recently updated.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let aur = AurInfo {
        rpc: outside.rpc.clone(),
        records: outside.records.clone(),
        now,
    };
    let traur = Traur::new(outside.runner.clone());
    #[allow(unused_mut, clippy::let_and_return)]
    let mut checks = Checks {
        recipe: vec![Box::new(SrcinfoName), Box::new(traur), Box::new(aur)],
        archive: vec![Box::new(BuiltArchives::new(outside.runner.clone()))],
    };
    #[cfg(feature = "test-checks")]
    crate::test_checks::add(&mut checks);
    checks
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;
    use crate::test_fakes::{FakeRecords, FakeRunner};

    #[test]
    fn checks_the_name_the_recipe_and_the_aur() {
        let runner = Rc::new(FakeRunner::default());
        let checks = checks(&Outside {
            runner: runner.clone(),
            rpc: Rc::new(AurRpc::new(runner, "https://aur/rpc".into())),
            records: Rc::new(FakeRecords::default()),
        });
        let names: Vec<_> = checks.recipe.iter().map(|check| check.name()).collect();
        assert_eq!(names[..3], ["package name", "traur", "AUR information"]);
        assert_eq!(checks.archive[0].name(), "built archive");
    }
}
