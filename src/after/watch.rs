//! The shim's part: keep the snapshot from before an install, and compare after
//! paru is done. Nothing here changes how paru ends.

use std::path::Path;

use super::advice::Surroundings;
use super::attribute::{Comparison, Run};
use super::channel::{Keeper, Kept, Names};
use super::compare::findings;
use super::report::Report;
use super::snapshot::{Snapshot, Sources};
use crate::runner::Runner;
use crate::sanitize::printable;

/// What the run can compare with, or why it cannot.
pub struct Watch {
    keeper: Result<(Keeper, Sources), String>,
}

/// What the gate recorded about the run.
#[derive(Debug, Clone, Default)]
pub struct Recorded {
    /// The gate reached the point where paru may install.
    pub install_point: bool,
    pub run: Run,
}

impl Watch {
    pub fn start(session: &Path, sources: Sources, names: Names) -> Self {
        let keeper = Keeper::listen(session, sources.clone(), names)
            .map(|keeper| (keeper, sources))
            .map_err(|error| format!("no socket for the snapshot: {error}"));
        Self { keeper }
    }

    pub fn unable(why: &str) -> Self {
        Self {
            keeper: Err(why.into()),
        }
    }

    /// What to show; `None` when nothing from the AUR can have been installed.
    pub fn finish(self, mut recorded: Recorded, runner: &dyn Runner) -> Option<String> {
        match self.compared(&mut recorded.run, runner) {
            Ok(text) => text,
            Err(why) => recorded.install_point.then(|| {
                let why = printable(&why);
                format!("\nsos-aur: after the install, no comparison was made: {why}.")
            }),
        }
    }

    /// `Ok(None)` when pacman did nothing since the snapshot.
    fn compared(self, run: &mut Run, runner: &dyn Runner) -> Result<Option<String>, String> {
        let (keeper, sources) = self.keeper?;
        run.aur.extend(keeper.names());
        let before = match keeper.take() {
            Kept::Taken(before) => before,
            Kept::Failed(why) => return Err(why),
            Kept::Never => return Err("the snapshot before the install was never taken".into()),
        };
        if sources.pacman.marker() == before.marker {
            return Ok(None);
        }
        let after = sources.take()?;
        Ok(Some(compare(&sources, runner, &before, &after, run)))
    }
}

fn surroundings(sources: &Sources) -> Surroundings {
    Surroundings {
        system: sources.layout.system.clone(),
        home: sources.layout.home.clone(),
        config: sources.layout.config.clone(),
    }
}

fn compare(
    sources: &Sources,
    runner: &dyn Runner,
    before: &Snapshot,
    after: &Snapshot,
    run: &Run,
) -> String {
    let comparison = Comparison::new(sources, runner, before, after, run);
    let findings = findings(&comparison);
    Report {
        surroundings: surroundings(sources),
        findings: &findings,
        snapshots: &sources.pacman.snapshots(before.marker.log_length()),
        busy: sources.pacman.busy(),
        after,
    }
    .text()
}

#[cfg(test)]
#[path = "watch_tests.rs"]
mod tests;
