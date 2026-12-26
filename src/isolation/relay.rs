//! Runs the sandbox without giving it any of our file descriptors. Through the
//! terminal's own one, recipe code could read what the user types, such as a
//! sudo password. It gets a pseudo-terminal that nobody types into, so colors
//! and progress survive, or a pipe, and we copy the output on.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::{self, JoinHandle};

use rustix::fs::OFlags;
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{
    OptionalActions, OutputModes, isatty, tcgetattr, tcgetwinsize, tcsetattr, tcsetwinsize,
};

/// Runs with our output and no input.
pub fn run(command: Command) -> io::Result<ExitStatus> {
    let (mut child, relays) = start(command, false)?;
    let status = child.wait()?;
    finish(relays);
    Ok(status)
}

/// Like `run`, but keeps stdout.
pub fn capture(command: Command) -> io::Result<(ExitStatus, Vec<u8>)> {
    let (mut child, relays) = start(command, true)?;
    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout)?;
    }
    let status = child.wait()?;
    finish(relays);
    Ok((status, stdout))
}

fn finish(relays: Vec<JoinHandle<()>>) {
    for relay in relays {
        if relay.join().is_err() {
            eprintln!("sos-aur: build output stopped early");
        }
    }
}

/// What the sandbox writes into, and where we read it.
struct Channel {
    read: File,
    write: File,
}

fn start(mut command: Command, keep: bool) -> io::Result<(Child, Vec<JoinHandle<()>>)> {
    let ours = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    let errors = File::from(io::stderr().as_fd().try_clone_to_owned()?);
    command.stdin(Stdio::null());
    let error = channel(&errors)?;
    command.stderr(error.write.try_clone()?);
    // One channel for both when both go to one place: in order, and never two
    // writers overwriting each other in a redirected file.
    let shared = !keep && same_file(&ours, &errors)?;
    let output = if keep || shared {
        None
    } else {
        Some(channel(&ours)?)
    };
    match &output {
        Some(output) => command.stdout(output.write.try_clone()?),
        None if shared => command.stdout(error.write.try_clone()?),
        None => command.stdout(Stdio::piped()),
    };
    let child = command.spawn()?;
    // The command still holds write ends, which would keep the relays waiting.
    drop(command);
    let mut relays = vec![copy(error.read, errors)];
    relays.extend(output.map(|output| copy(output.read, ours)));
    Ok((child, relays))
}

/// A pseudo-terminal where we write to a terminal ourselves, else a pipe.
fn channel(ours: &File) -> io::Result<Channel> {
    if isatty(ours) {
        return terminal(ours);
    }
    let (read, write) = io::pipe()?;
    Ok(Channel {
        read: OwnedFd::from(read).into(),
        write: OwnedFd::from(write).into(),
    })
}

fn same_file(one: &File, other: &File) -> io::Result<bool> {
    let (one, other) = (one.metadata()?, other.metadata()?);
    Ok((one.dev(), one.ino()) == (other.dev(), other.ino()))
}

fn terminal(like: &File) -> io::Result<Channel> {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlags::NOCTTY.bits() as i32)
        .open(OsStr::from_bytes(name.as_bytes()))?;
    let mut modes = tcgetattr(&slave)?;
    // Our own terminal turns newlines into what it needs.
    modes.output_modes.remove(OutputModes::OPOST);
    tcsetattr(&slave, OptionalActions::Now, &modes)?;
    // shortcut: a resize during a build is not passed on; forward SIGWINCH if
    // progress bars turn out to suffer.
    if let Ok(size) = tcgetwinsize(like) {
        tcsetwinsize(&master, size)?;
    }
    Ok(Channel {
        read: master.into(),
        write: slave,
    })
}

/// Plain reads and writes: `io::copy` may splice, which does not keep apart
/// two writers of one file.
fn copy(mut from: File, mut to: File) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        let mut gone = false;
        // A master ends with an error once nothing holds its other side.
        while let Ok(count @ 1..) = from.read(&mut chunk) {
            // When ours is gone, keep draining, or the build could stay blocked
            // on a full buffer. There is nothing left to report to.
            gone = gone || to.write_all(&chunk[..count]).is_err();
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn keeps_stdout_and_gives_no_input() {
        let script = "cat; echo out; test -t 0 || echo no-input";
        let (status, stdout) = capture(shell(script)).expect("capture");
        assert!(status.success());
        assert_eq!(stdout, b"out\nno-input\n");
    }

    #[test]
    fn hands_over_none_of_our_descriptors() {
        let script = "for fd in 1 2; do readlink /proc/$$/fd/$fd; done";
        let ours: Vec<_> = (1..=2)
            .map(|fd| std::fs::read_link(format!("/proc/self/fd/{fd}")).ok())
            .collect();
        let (_, stdout) = capture(shell(script)).expect("capture");
        for theirs in String::from_utf8_lossy(&stdout).lines() {
            let theirs = std::path::PathBuf::from(theirs);
            assert!(!ours.contains(&Some(theirs.clone())), "{theirs:?}");
        }
    }

    #[test]
    fn returns_the_exit_status() {
        let status = run(shell("exit 3")).expect("run");
        assert_eq!(status.code(), Some(3));
    }

    #[test]
    fn two_names_for_one_file_are_one_place() {
        let null = File::open("/dev/null").expect("null");
        let again = File::open("/dev/null").expect("null");
        let other = File::open("/dev/zero").expect("zero");
        assert!(same_file(&null, &again).expect("same"));
        assert!(!same_file(&null, &other).expect("other"));
    }

    #[test]
    fn a_pseudo_terminal_passes_bytes_unchanged() {
        let like = File::open("/dev/null").expect("null");
        let mut pty = terminal(&like).expect("pty");
        assert!(isatty(&pty.write));
        pty.write.write_all(b"a\nb").expect("write");
        let mut read = [0u8; 8];
        let count = pty.read.read(&mut read).expect("read");
        assert_eq!(&read[..count], b"a\nb");
    }
}
