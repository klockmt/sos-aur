//! Waits for a child without dying first: signals meant to stop us are passed
//! on, and the child decides. Call once, and ask nothing afterwards: the
//! handlers stay installed.

use std::fs;
use std::io;
use std::process::{Command, ExitStatus};
use std::thread;

use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
use signal_hook::iterator::Signals;

const FORWARDED: [i32; 4] = [SIGHUP, SIGINT, SIGQUIT, SIGTERM];

pub fn run(command: &mut Command) -> io::Result<ExitStatus> {
    let mut signals = Signals::new(heeded()?)?;
    let handle = signals.handle();
    let mut child = command.spawn()?;
    let target = child.id();
    let forwarder = thread::spawn(move || {
        for signal in signals.forever() {
            forward(signal, target);
        }
    });
    let status = child.wait();
    handle.close();
    if forwarder.join().is_err() {
        eprintln!("sos-aur: signal forwarding stopped early");
    }
    status
}

/// Catching an ignored signal would also un-ignore it in the child (nohup).
pub(crate) fn heeded() -> io::Result<Vec<i32>> {
    let ignored = ignored_mask(&fs::read_to_string("/proc/self/status")?)?;
    Ok(FORWARDED
        .into_iter()
        .filter(|signal| ignored & (1 << (signal - 1)) == 0)
        .collect())
}

fn forward(signal: i32, target: u32) {
    let sent = Command::new("kill")
        .args([format!("-{signal}"), target.to_string()])
        .status();
    if let Err(error) = sent {
        eprintln!("sos-aur: cannot forward signal {signal} to {target}: {error}");
    }
}

fn ignored_mask(status: &str) -> io::Result<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .ok_or_else(|| io::Error::other("no SigIgn mask in /proc/self/status"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_ignored_signal_mask() {
        let status = "Name:\tx\nSigIgn:\t0000000000001001\n";
        assert_eq!(ignored_mask(status).expect("mask"), 0x1001);
        assert!(ignored_mask("Name: x\n").is_err());
    }

    #[test]
    fn a_signal_sent_to_us_reaches_the_child() {
        // The child signals its parent, this process, and waits to be told.
        let script = "trap 'exit 7' TERM; sleep 0.2; kill -TERM $PPID; \
                      for i in 1 2 3 4 5 6 7 8 9 10; do sleep 0.2; done; exit 1";
        let status = run(Command::new("sh").args(["-c", script])).expect("run");
        assert_eq!(status.code(), Some(7));
    }
}
