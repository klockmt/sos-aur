//! A directory that makes traur read any text: a PKGBUILD that lists copies
//! under generated names, within traur's limits. Names, hidden files and
//! extensions of the recipe then make no difference.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::unread_files::MAX_SIZE;

/// traur's limits on local sources.
const MAX_SOURCES: usize = 32;
const MAX_TOTAL: usize = 4 * MAX_SIZE as usize;

const HOOK_FUNCTIONS: [&str; 6] = [
    "pre_install",
    "post_install",
    "pre_upgrade",
    "post_upgrade",
    "pre_remove",
    "post_remove",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextFile {
    pub path: PathBuf,
    pub text: String,
}

/// How a copy is named, which is what picks traur's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// Shell rules.
    Sh,
    /// The rules for scripts of other languages the build runs.
    Py,
    /// The `Exec` lines of a pacman hook.
    Hook,
    /// Install-time rules; declared with `install=`, not listed as a source.
    Install,
}

impl Shape {
    fn extension(self) -> &'static str {
        match self {
            Shape::Sh => "sh",
            Shape::Py => "py",
            Shape::Hook => "hook",
            Shape::Install => "install",
        }
    }
}

/// Which shapes to submit, judged by what the file holds and never by a guess
/// at how the recipe uses it.
fn shapes(file: &TextFile) -> Vec<Shape> {
    let mut shapes = vec![Shape::Sh, Shape::Py];
    let lines = || file.text.lines().map(str::trim_start);
    let extension = |name: &str| file.path.extension().is_some_and(|ext| ext == name);
    if extension("hook") || lines().any(|line| line.starts_with("Exec")) {
        shapes.push(Shape::Hook);
    }
    if extension("install") || HOOK_FUNCTIONS.iter().any(|f| file.text.contains(f)) {
        shapes.push(Shape::Install);
    }
    shapes
}

fn sources(file: &TextFile) -> usize {
    shapes(file)
        .iter()
        .filter(|shape| **shape != Shape::Install)
        .count()
}

/// Splits into groups traur reads completely, in order.
pub fn batches(files: &[TextFile]) -> Vec<&[TextFile]> {
    let mut batches = Vec::new();
    let (mut start, mut count, mut total) = (0, 0, 0);
    for (index, file) in files.iter().enumerate() {
        let (more, bytes) = (sources(file), sources(file) * file.text.len());
        if count + more > MAX_SOURCES || total + bytes > MAX_TOTAL {
            batches.push(&files[start..index]);
            (start, count, total) = (index, 0, 0);
        }
        count += more;
        total += bytes;
    }
    if start < files.len() {
        batches.push(&files[start..]);
    }
    batches
}

/// Writes one batch into `dir` and returns each generated name with the file
/// it stands for.
pub fn write(dir: &Path, batch: &[TextFile]) -> io::Result<Vec<(String, PathBuf)>> {
    let mut names = Vec::new();
    let mut copies = Vec::new();
    for (index, file) in batch.iter().enumerate() {
        for shape in shapes(file) {
            let name = format!("rf{index:04}.{}", shape.extension());
            fs::write(dir.join(&name), &file.text)?;
            names.push((name.clone(), file.path.clone()));
            copies.push((shape, name));
        }
    }
    fs::write(dir.join("PKGBUILD"), pkgbuild(&copies))?;
    Ok(names)
}

fn pkgbuild(copies: &[(Shape, String)]) -> String {
    let (mut listed, mut installs, mut runs) = (String::new(), String::new(), String::new());
    for (shape, name) in copies {
        match shape {
            Shape::Install => installs.push_str(&format!("install={name}\n")),
            _ => listed.push_str(&format!("  {name}\n")),
        }
        runs.push_str(&run_line(*shape, name));
    }
    format!(
        "pkgname=recipe-files\npkgver=1\npkgrel=1\narch=(any)\n\
         source=(\n{listed})\n{installs}build() {{\n{runs}  true\n}}\n"
    )
}

/// traur keeps some rules for files the build runs, and we cannot know which
/// those are, so all of them count as run.
fn run_line(shape: Shape, name: &str) -> String {
    match shape {
        Shape::Sh => format!("  bash {name}\n"),
        Shape::Py => format!("  python3 {name}\n"),
        Shape::Hook | Shape::Install => String::new(),
    }
}

#[cfg(test)]
#[path = "synthetic_tests.rs"]
mod tests;
