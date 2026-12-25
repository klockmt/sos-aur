//! The checks the release binary runs.

use std::rc::Rc;

use crate::checks::Checks;
use crate::runner::Runner;
use crate::srcinfo::SrcinfoName;
use crate::traur::Traur;

pub fn checks(runner: Rc<dyn Runner>) -> Checks {
    #[allow(unused_mut, clippy::let_and_return)]
    let mut checks = Checks {
        recipe: vec![Box::new(SrcinfoName), Box::new(Traur::new(runner))],
        archive: Vec::new(),
    };
    #[cfg(feature = "test-checks")]
    crate::test_checks::add(&mut checks);
    checks
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use crate::test_fakes::FakeRunner;

    #[test]
    fn checks_the_package_name_and_asks_traur() {
        let checks = super::checks(Rc::new(FakeRunner::default()));
        let names: Vec<_> = checks.recipe.iter().map(|check| check.name()).collect();
        assert_eq!(names[..2], ["package name", "traur"]);
    }
}
