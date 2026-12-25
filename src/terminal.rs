//! Talks to the user on /dev/tty: makepkg's stdout is parsed by paru, and its
//! stderr is hidden on captured calls.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use rustix::termios::{QueueSelector, tcflush};

pub trait Terminal {
    /// Shows text that asks nothing.
    fn tell(&mut self, text: &str);

    /// Asks a yes/no question, default no. `None` without a terminal.
    fn ask(&mut self, question: &str) -> Option<bool>;
}

pub struct Tty {
    path: PathBuf,
}

impl Default for Tty {
    fn default() -> Self {
        Self::at(PathBuf::from("/dev/tty"))
    }
}

impl Tty {
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    fn open(&self) -> Option<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .ok()
    }
}

impl Terminal for Tty {
    fn tell(&mut self, text: &str) {
        match self.open() {
            // Nothing is left to report to if the terminal stops taking text.
            Some(mut tty) => drop(writeln!(tty, "{text}")),
            None => eprintln!("{text}"),
        }
    }

    fn ask(&mut self, question: &str) -> Option<bool> {
        let tty = self.open()?;
        // Keys pressed before the question was on screen must not answer it.
        // Without that guarantee, do not ask.
        tcflush(&tty, QueueSelector::IFlush).ok()?;
        converse(BufReader::new(&tty), &tty, question)
    }
}

/// End of input counts as no; a failed write or read as no terminal.
fn converse(mut input: impl BufRead, mut output: impl Write, question: &str) -> Option<bool> {
    write!(output, "{question} [y/N] ").ok()?;
    let mut answer = String::new();
    input.read_line(&mut answer).ok()?;
    Some(is_yes(&answer))
}

fn is_yes(answer: &str) -> bool {
    let answer = answer.trim();
    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_explicit_yes_accepts() {
        for yes in ["y", "Y\n", " yes \n", "YES"] {
            assert!(is_yes(yes), "{yes:?}");
        }
        for no in ["", "\n", "n", "yess", "ye", "sim"] {
            assert!(!is_yes(no), "{no:?}");
        }
    }

    #[test]
    fn a_missing_terminal_answers_nothing() {
        let mut tty = Tty::at(PathBuf::from("/nonexistent/tty"));
        assert_eq!(tty.ask("proceed?"), None);
    }

    #[test]
    fn prints_the_question_and_reads_one_line() {
        let mut output = Vec::new();
        let answer = converse("y\nn\n".as_bytes(), &mut output, "proceed?");
        assert_eq!(answer, Some(true));
        assert_eq!(output, b"proceed? [y/N] ");
    }

    #[test]
    fn end_of_input_is_no() {
        assert_eq!(converse("".as_bytes(), Vec::new(), "q"), Some(false));
    }

    #[test]
    fn what_cannot_be_flushed_is_not_asked() {
        let mut tty = Tty::at(PathBuf::from("/dev/null"));
        assert_eq!(tty.ask("proceed?"), None);
    }

    #[test]
    fn tells_on_the_given_path() {
        let path = std::env::temp_dir().join(format!("sos-aur-tty-{}", std::process::id()));
        std::fs::write(&path, "").expect("create fake terminal");
        Tty::at(path.clone()).tell("done");
        let written = std::fs::read_to_string(&path).expect("read fake terminal");
        std::fs::remove_file(&path).expect("remove fake terminal");
        assert_eq!(written, "done\n");
    }
}
