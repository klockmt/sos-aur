//! After a signal nothing more is started: the check for one package runs
//! several programs, and Ctrl-C ends only the one that was running.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::runner::{Call, Consume, Output, Runner};

pub struct UntilStopped<R> {
    pub inner: R,
    pub stop: Arc<AtomicBool>,
}

impl<R> UntilStopped<R> {
    fn go_on(&self) -> Result<(), String> {
        match self.stop.load(Ordering::Relaxed) {
            true => Err("interrupted".into()),
            false => Ok(()),
        }
    }
}

impl<R: Runner> Runner for UntilStopped<R> {
    fn run(&self, call: &Call) -> Result<Output, String> {
        self.go_on()?;
        self.inner.run(call)
    }

    fn stream(&self, call: &Call, consume: &mut Consume<'_>) -> Result<Output, String> {
        self.go_on()?;
        self.inner.stream(call, consume)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::test_fakes::FakeRunner;

    #[test]
    fn nothing_is_started_once_a_signal_came() {
        let runner = UntilStopped {
            inner: FakeRunner::answering(0, ""),
            stop: Arc::default(),
        };
        let call = Call::new("traur", ["x"], Duration::from_secs(1));
        assert!(runner.run(&call).is_ok());
        runner.stop.store(true, Ordering::Relaxed);
        assert_eq!(runner.run(&call).expect_err("stopped"), "interrupted");
        assert_eq!(runner.inner.calls().len(), 1);
    }
}
