//! The checks the release binary runs.

use crate::checks::Checks;
use crate::srcinfo::SrcinfoName;

pub fn checks() -> Checks {
    #[allow(unused_mut, clippy::let_and_return)]
    let mut checks = Checks {
        recipe: vec![Box::new(SrcinfoName)],
        archive: Vec::new(),
    };
    #[cfg(feature = "test-checks")]
    crate::test_checks::add(&mut checks);
    checks
}

#[cfg(test)]
mod tests {
    #[test]
    fn checks_the_package_name() {
        let checks = super::checks();
        assert_eq!(checks.recipe[0].name(), "package name");
    }
}
