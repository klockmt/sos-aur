//! The two things an install script does that traur rates as nothing: enabling
//! services and setting file capabilities. Only enough of the shell is read to
//! tell a command from text that is printed.

/// A command of the script that matters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    Enables(String),
    /// The command and the file it names.
    Capability(String, String),
}

const SHELLS: [&str; 3] = ["sh", "bash", "dash"];
/// Words that may stand before the program.
const LEADING: [&str; 17] = [
    "if", "then", "else", "elif", "while", "until", "do", "!", "{", "time", "exec", "command",
    "builtin", "env", "sudo", "nohup", "setsid",
];

pub fn acts(script: &str) -> Vec<Act> {
    let mut acts = Vec::new();
    examine(script, 0, &mut acts);
    acts.dedup();
    acts
}

/// Every word of the script that is an absolute path, without the first slash.
/// In a hook, `Exec = /x` gives `x`.
pub fn paths(script: &str) -> Vec<String> {
    let commands = Lexer::new(script).commands();
    let words = commands.iter().flat_map(|command| &command.words);
    words
        .filter_map(|word| word.strip_prefix('/'))
        .filter(|word| !word.is_empty())
        .map(String::from)
        .collect()
}

/// The files handed to a shell or an interpreter, which are scripts whatever
/// they are called. Every path after one counts, so that `sudo bash` does too.
pub fn interpreted(script: &str) -> Vec<String> {
    const READERS: [&str; 9] = [
        ".", "source", "sh", "bash", "zsh", "dash", "python", "python3", "perl",
    ];
    let reads = |word: &&String| {
        let name = word.rsplit('/').next().unwrap_or_default();
        READERS.contains(&name) || word.as_str() == "."
    };
    let commands = Lexer::new(script).commands();
    let arguments = commands.iter().flat_map(|command| {
        let words = command.words.iter().skip_while(|word| !reads(word));
        words.skip(1)
    });
    let paths = arguments.filter_map(|word| word.strip_prefix('/'));
    paths.map(String::from).collect()
}

/// Deep enough for `sh -c` inside `eval`, and no deeper.
fn examine(script: &str, depth: u8, acts: &mut Vec<Act>) {
    if depth > 3 {
        return;
    }
    for command in Lexer::new(script).commands() {
        let words: Vec<&str> = command.words.iter().map(String::as_str).collect();
        let program_at = words.iter().position(|word| !is_leading(word));
        let Some(words) = program_at.map(|at| &words[at..]) else {
            continue;
        };
        let program = words[0].rsplit('/').next().unwrap_or_default();
        if SHELLS.contains(&program) {
            inner(words, &command.input, depth, acts);
        }
        if program == "eval" {
            examine(&words[1..].join(" "), depth + 1, acts);
        }
        acts.extend(act(program, words));
    }
}

fn inner(words: &[&str], input: &str, depth: u8, acts: &mut Vec<Act>) {
    if let Some(at) = words.iter().position(|word| *word == "-c")
        && let Some(script) = words.get(at + 1)
    {
        examine(script, depth + 1, acts);
    }
    examine(input, depth + 1, acts);
}

fn is_leading(word: &str) -> bool {
    let assignment = word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    assignment || LEADING.contains(&word)
}

fn act(program: &str, words: &[&str]) -> Option<Act> {
    let line = || words.join(" ");
    let arguments = &words[1..];
    match program {
        "systemctl" => enabling_verb(arguments).then(|| Act::Enables(line())),
        "ln" | "cp" | "mv" | "install" => arguments
            .iter()
            .any(|word| word.contains(".wants/") || word.contains(".requires/"))
            .then(|| Act::Enables(line())),
        "setcap" if !arguments.iter().any(|word| matches!(*word, "-r" | "-v")) => {
            let file = arguments.last()?;
            Some(Act::Capability(line(), (*file).into()))
        }
        _ => None,
    }
}

fn enabling_verb(arguments: &[&str]) -> bool {
    const VERBS: [&str; 7] = [
        "enable",
        "reenable",
        "add-wants",
        "add-requires",
        "preset",
        "preset-all",
        "link",
    ];
    let verb = arguments.iter().find(|word| !word.starts_with('-'));
    verb.is_some_and(|verb| VERBS.contains(verb))
}

/// One simple command and the here-document it reads, if any.
#[derive(Default)]
struct Command {
    words: Vec<String>,
    input: String,
}

struct Lexer<'a> {
    rest: std::str::Chars<'a>,
    commands: Vec<Command>,
    command: Command,
    word: Option<String>,
    /// Here-documents announced on this line: command index and end word.
    pending: Vec<(usize, String)>,
    expects_end: bool,
    /// The next word names a redirection's file.
    redirected: bool,
}

impl<'a> Lexer<'a> {
    fn new(script: &'a str) -> Self {
        Self {
            rest: script.chars(),
            commands: Vec::new(),
            command: Command::default(),
            word: None,
            pending: Vec::new(),
            expects_end: false,
            redirected: false,
        }
    }

    fn commands(mut self) -> Vec<Command> {
        while let Some(character) = self.rest.next() {
            self.take(character);
        }
        self.end_command();
        self.commands
    }

    fn take(&mut self, character: char) {
        match character {
            '\'' => self.quoted('\''),
            '"' => self.quoted('"'),
            '\\' => self.escaped(),
            '#' if self.word.is_none() => self.comment(),
            '\n' => self.newline(),
            ';' | '&' | '|' | '(' | ')' => self.end_command(),
            '<' => self.input(),
            '>' => self.output(),
            ' ' | '\t' => self.end_word(),
            other => self.word.get_or_insert_default().push(other),
        }
    }

    fn quoted(&mut self, quote: char) {
        let word = self.word.get_or_insert_default();
        while let Some(character) = self.rest.next() {
            match character {
                c if c == quote => break,
                '\\' if quote == '"' => word.extend(self.rest.next()),
                c => word.push(c),
            }
        }
    }

    fn escaped(&mut self) {
        match self.rest.next() {
            Some('\n') | None => (),
            Some(character) => self.word.get_or_insert_default().push(character),
        }
    }

    fn comment(&mut self) {
        if self.rest.by_ref().any(|character| character == '\n') {
            self.newline();
        }
    }

    /// `<<WORD` announces a here-document; `<<<` and `<` are redirections.
    fn input(&mut self) {
        self.end_word();
        if self.eat('<') && !self.eat('<') {
            self.expects_end = true;
        } else {
            self.redirected = true;
        }
    }

    /// `2>file` and `>&2`: neither the number nor the file is an argument.
    fn output(&mut self) {
        let number = self
            .word
            .as_ref()
            .is_some_and(|w| w.chars().all(|c| c.is_ascii_digit()));
        if number {
            self.word = None;
        }
        self.end_word();
        // `>>`, `>&` and `>|` are one operator.
        let _ = self.eat('>') || self.eat('&') || self.eat('|');
        self.redirected = true;
    }

    fn eat(&mut self, wanted: char) -> bool {
        let found = self.rest.clone().next() == Some(wanted);
        if found {
            self.rest.next();
        }
        found
    }

    fn end_word(&mut self) {
        let Some(word) = self.word.take() else {
            return;
        };
        if self.expects_end {
            self.expects_end = false;
            let end = word.trim_start_matches('-').to_string();
            return self.pending.push((self.commands.len(), end));
        }
        if std::mem::take(&mut self.redirected) {
            return;
        }
        // `<<- END` leaves the dash as a word of its own.
        self.command.words.push(word);
    }

    fn end_command(&mut self) {
        self.end_word();
        if !self.command.words.is_empty() {
            self.commands.push(std::mem::take(&mut self.command));
        }
    }

    fn newline(&mut self) {
        self.end_command();
        for (index, end) in std::mem::take(&mut self.pending) {
            let body = self.body(&end);
            if let Some(command) = self.commands.get_mut(index) {
                command.input = body;
            }
        }
    }

    fn body(&mut self, end: &str) -> String {
        let mut body = String::new();
        loop {
            let line: String = self.rest.by_ref().take_while(|c| *c != '\n').collect();
            if line.trim_start_matches('\t') == end
                || (line.is_empty() && self.rest.as_str().is_empty())
            {
                return body;
            }
            body.push_str(&line);
            body.push('\n');
        }
    }
}

#[cfg(test)]
#[path = "commands_tests.rs"]
mod tests;
