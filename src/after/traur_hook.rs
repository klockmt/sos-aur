//! traur edits its own pacman hook right after its install: where pacman can
//! keep hooks off the network, as on CachyOS, `configure-pacman-hook.sh` takes
//! the comment mark off one line. That one edit is no news; any other is.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::archive::hex;

const HOOK: &str = "usr/share/libalpm/hooks/traur.hook";
const SHIPPED: &str = "# NetworkAccess = allowed\n";
const SET: &str = "NetworkAccess = allowed\n";
/// Far more than the hook has.
const LIMIT: u64 = 1 << 16;

/// Whether the file at `path`, seen with the SHA-256 `seen`, is traur's hook
/// with nothing but that line changed from what hashes to `shipped`.
pub fn only_set(path: &Path, seen: &str, shipped: &str) -> bool {
    path.ends_with(HOOK) && undone(path, seen).is_some_and(|hash| hash == shipped)
}

/// The hash without the edit. The file must still be the one that was seen.
fn undone(path: &Path, seen: &str) -> Option<String> {
    let mut text = String::new();
    let file = File::open(path).ok()?;
    file.take(LIMIT).read_to_string(&mut text).ok()?;
    let lines = text.split_inclusive('\n');
    let old: String = lines
        .map(|line| if line == SET { SHIPPED } else { line })
        .collect();
    (hex(&Sha256::digest(&text)) == seen).then(|| hex(&Sha256::digest(old)))
}
