//! The keys of an `authorized_keys` file, by fingerprint. A comment is chosen by
//! whoever wrote the line, so it is not shown.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keys {
    /// As `ssh-keygen -l` prints them.
    pub fingerprints: BTreeSet<String>,
    /// Lines that are not a key this reads.
    pub strange: usize,
}

pub fn read(text: &[u8]) -> Keys {
    let mut keys = Keys::default();
    for line in String::from_utf8_lossy(text).lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match fingerprint(line) {
            Some(found) => keys.fingerprints.insert(found),
            None => {
                keys.strange += 1;
                false
            }
        };
    }
    keys
}

fn fingerprint(line: &str) -> Option<String> {
    let line = match is_type(line) {
        true => line,
        false => after_options(line)?,
    };
    let mut words = line.split_ascii_whitespace();
    words.next().filter(|word| is_type(word))?;
    let blob = decode(words.next()?)?;
    let digest = Sha256::digest(&blob);
    Some(format!("SHA256:{}", encode(&digest)))
}

fn is_type(word: &str) -> bool {
    ["ssh-", "ecdsa-", "sk-"]
        .iter()
        .any(|start| word.starts_with(start))
}

/// The options field ends at the first space outside quotes.
fn after_options(line: &str) -> Option<&str> {
    let mut quoted = false;
    let mut escaped = false;
    for (at, character) in line.char_indices() {
        match character {
            '"' if !escaped => quoted = !quoted,
            ' ' | '\t' if !quoted => return Some(line[at..].trim_start()),
            _ => {}
        }
        escaped = character == '\\' && !escaped;
    }
    None
}

fn decode(text: &str) -> Option<Vec<u8>> {
    let (mut bytes, mut held, mut bits) = (Vec::new(), 0u32, 0);
    for character in text.trim_end_matches('=').bytes() {
        let value = ALPHABET.iter().position(|known| *known == character)?;
        held = (held << 6 | u32::try_from(value).ok()?) & 0x3fff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((held >> bits) as u8);
        }
    }
    (!bytes.is_empty()).then_some(bytes)
}

/// Base64 without padding.
fn encode(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut held = [0; 4];
        held[1..=chunk.len()].copy_from_slice(chunk);
        let held = u32::from_be_bytes(held);
        for place in 0..=chunk.len() {
            let index = held >> (18 - 6 * place) & 0x3f;
            text.push(char::from(ALPHABET[index as usize]));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    // A throwaway key made for this test; `ssh-keygen -lf` prints this.
    const BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn print_of(line: &str) -> Vec<String> {
        read(line.as_bytes()).fingerprints.into_iter().collect()
    }

    #[test]
    fn base64_goes_there_and_back() {
        assert_eq!(decode("aGVsbG8=").as_deref(), Some(&b"hello"[..]));
        assert_eq!(encode(b"hello"), "aGVsbG8");
        assert_eq!(encode(b"hell"), "aGVsbA");
        assert_eq!(encode(b"hel"), "aGVs");
        assert_eq!(decode("not base64!"), None);
    }

    #[test]
    fn a_key_is_the_same_with_and_without_options_and_comment() {
        let bare = print_of(&format!("ssh-ed25519 {BLOB}"));
        assert_eq!(bare.len(), 1);
        assert!(
            bare[0].starts_with("SHA256:") && bare[0].len() == 50,
            "{bare:?}"
        );
        for line in [
            format!("ssh-ed25519 {BLOB} someone@somewhere"),
            format!("no-pty,command=\"a b \\\" ssh-rsa AAAA\" ssh-ed25519 {BLOB}"),
            format!("  restrict ssh-ed25519 {BLOB} c"),
        ] {
            assert_eq!(print_of(&line), bare, "{line}");
        }
    }

    #[test]
    fn the_fingerprint_is_the_one_ssh_keygen_shows() {
        let shown = "SHA256:kmYcvdi2GkPeWxB6XLjrZB8JHsy2Hm8luHMFp9GMvqk";
        assert_eq!(print_of(&format!("ssh-ed25519 {BLOB} t")), [shown]);
    }

    #[test]
    fn what_is_not_a_key_is_counted() {
        let keys = read(b"# comment\n\nssh-ed25519\nhello world\n");
        assert_eq!((keys.fingerprints.len(), keys.strange), (0, 2));
    }
}
