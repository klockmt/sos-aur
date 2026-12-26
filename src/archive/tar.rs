//! Walks a decompressed tar as libarchive would, refusing whatever makepkg
//! does not write. Nothing is extracted: each member is handed to the caller
//! with its content as a stream.

use std::io::{self, Read};

use super::header::{BLOCK, Header};
use super::pax::{self, Pax};
use super::{Failure, Kind};

/// A pax header holds names and attributes, never much.
const MAX_PAX: u64 = 1 << 20;

/// Generous: real packages reach a few GiB and a few hundred thousand files.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub bytes: u64,
    pub members: usize,
    /// Names, link targets and attributes held in memory.
    pub text: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 64 << 30,
            members: 1 << 20,
            text: 256 << 20,
        }
    }
}

/// One member, before its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub name: Vec<u8>,
    pub kind: Kind,
    pub link: Vec<u8>,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub xattrs: Vec<(String, Vec<u8>)>,
    pub size: u64,
}

pub type Visit<'a> = dyn FnMut(Member, &mut dyn Read) -> io::Result<()> + 'a;

struct Walk<'a> {
    input: &'a mut dyn Read,
    left: u64,
    members: usize,
    text: usize,
}

/// `Err` names what stopped the walk; the members before it were visited.
pub fn walk(input: &mut dyn Read, limits: Limits, visit: &mut Visit<'_>) -> Result<(), Failure> {
    let mut walk = Walk {
        input,
        left: limits.bytes,
        members: limits.members,
        text: limits.text,
    };
    while let Some((member, content)) = walk.next()? {
        walk.visit(member, content, visit)?;
    }
    walk.rest_is_empty()
}

impl Walk<'_> {
    /// The next member and the length of its content, `None` at the end marker.
    fn next(&mut self) -> Result<Option<(Member, u64)>, Failure> {
        let mut block = self.block()?;
        if block == [0; BLOCK] {
            return Ok(None);
        }
        let mut header = Header::parse(&block).map_err(Failure::Malformed)?;
        let mut pax = Pax::default();
        if header.typeflag() == b'x' {
            pax = self.pax(header.size().map_err(Failure::Malformed)?)?;
            block = self.block()?;
            header = Header::parse(&block).map_err(Failure::Malformed)?;
        }
        let member = member(&header, pax).map_err(Failure::Malformed)?;
        self.count(&member)?;
        let size = member.size;
        Ok(Some((member, size)))
    }

    fn visit(&mut self, member: Member, size: u64, visit: &mut Visit<'_>) -> Result<(), Failure> {
        self.spend(size)?;
        let mut content = (&mut *self.input).take(size);
        visit(member, &mut content).map_err(failed)?;
        io::copy(&mut content, &mut io::sink()).map_err(failed)?;
        if content.limit() > 0 {
            return Err(truncated());
        }
        self.padding(size)
    }

    fn block(&mut self) -> Result<[u8; BLOCK], Failure> {
        let mut block = [0; BLOCK];
        self.spend(BLOCK as u64)?;
        self.input.read_exact(&mut block).map_err(failed)?;
        Ok(block)
    }

    fn padding(&mut self, size: u64) -> Result<(), Failure> {
        let padding = (BLOCK - (size % BLOCK as u64) as usize) % BLOCK;
        self.spend(padding as u64)?;
        let mut skipped = [0; BLOCK];
        self.input
            .read_exact(&mut skipped[..padding])
            .map_err(failed)
    }

    fn pax(&mut self, size: u64) -> Result<Pax, Failure> {
        if size > MAX_PAX {
            return Err(Failure::Unchecked(format!(
                "a pax header of {size} bytes, over the limit of {MAX_PAX}"
            )));
        }
        self.spend(size)?;
        let mut bytes = vec![0; size as usize];
        self.input.read_exact(&mut bytes).map_err(failed)?;
        self.padding(size)?;
        pax::parse(&bytes).map_err(Failure::Malformed)
    }

    fn spend(&mut self, bytes: u64) -> Result<(), Failure> {
        self.left = self
            .left
            .checked_sub(bytes)
            .ok_or_else(|| Failure::Unchecked("over the limit on unpacked size".into()))?;
        Ok(())
    }

    fn count(&mut self, member: &Member) -> Result<(), Failure> {
        let xattrs = member.xattrs.iter().map(|(n, v)| n.len() + v.len());
        let text = member.name.len() + member.link.len() + xattrs.sum::<usize>();
        let members = self.members.checked_sub(1);
        let (Some(members), Some(text)) = (members, self.text.checked_sub(text)) else {
            return Err(Failure::Unchecked("over the limit on file count".into()));
        };
        (self.members, self.text) = (members, text);
        Ok(())
    }

    /// libarchive stops at the end marker, so anything after it would never be
    /// seen by it, nor be written by makepkg.
    fn rest_is_empty(&mut self) -> Result<(), Failure> {
        let mut buffer = [0; 16 * BLOCK];
        loop {
            let read = self.input.read(&mut buffer).map_err(failed)?;
            if read == 0 {
                return Ok(());
            }
            self.spend(read as u64)?;
            if buffer[..read].iter().any(|byte| *byte != 0) {
                return Err(Failure::Malformed(
                    "there is data after the end of the archive".into(),
                ));
            }
        }
    }
}

fn member(header: &Header<'_>, pax: Pax) -> Result<Member, String> {
    let name = pax.path.unwrap_or_else(|| header.name());
    let link = pax.linkpath.unwrap_or_else(|| header.link().to_vec());
    let kind = kind(header.typeflag(), &name)?;
    let size = match pax.size {
        Some(size) => size,
        None => header.size()?,
    };
    if kind != Kind::File && size != 0 {
        let name = String::from_utf8_lossy(&name);
        return Err(format!(
            "{name:?} has {size} bytes of data but is not a file"
        ));
    }
    if name.contains(&0) || link.contains(&0) || name.is_empty() {
        return Err("a member has an empty name or a NUL in it".into());
    }
    Ok(Member {
        name,
        kind,
        link,
        mode: header.mode()?,
        uid: match pax.uid {
            Some(uid) => uid,
            None => header.uid()?,
        },
        gid: match pax.gid {
            Some(gid) => gid,
            None => header.gid()?,
        },
        xattrs: pax.xattrs,
        size,
    })
}

/// pacman would create a device node or a FIFO as readily as a file.
fn kind(typeflag: u8, name: &[u8]) -> Result<Kind, String> {
    let kind = match typeflag {
        // libarchive takes a "file" named with a slash for a directory.
        b'0' if !name.ends_with(b"/") => Kind::File,
        b'1' => Kind::Hardlink,
        b'2' => Kind::Symlink,
        b'5' => Kind::Directory,
        other => {
            let name = String::from_utf8_lossy(name);
            return Err(format!(
                "{name:?} has type {:?}, which makepkg does not write",
                char::from(other)
            ));
        }
    };
    Ok(kind)
}

fn truncated() -> Failure {
    Failure::Malformed("the archive ends in the middle".into())
}

fn failed(error: io::Error) -> Failure {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => truncated(),
        _ => Failure::Unchecked(format!("cannot read the archive: {error}")),
    }
}

#[cfg(test)]
#[path = "tar_tests.rs"]
mod tests;
