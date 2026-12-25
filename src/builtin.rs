//! The checks the release binary runs.

use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::aur_info::AurInfo;
use crate::aur_rpc::AurRpc;
use crate::checks::Checks;
use crate::runner::Runner;
use crate::srcinfo::SrcinfoName;
use crate::store::Records;
use crate::traur::Traur;

/// What the checks reach the outside through.
pub struct Outside {
    pub runner: Rc<dyn Runner>,
    pub rpc: Rc<AurRpc>,
    pub records: Rc<dyn Records>,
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
        archive: Vec::new(),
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
    }
}
