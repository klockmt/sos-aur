//! One 512-byte header of a tar in the form makepkg writes: ustar, with a pax
//! header in front where ustar cannot say something. Every other form is
//! refused, so that there is nothing libarchive could read differently.

pub const BLOCK: usize = 512;

const MAGIC: &[u8] = b"ustar\x0000";

pub struct Header<'a> {
    block: &'a [u8; BLOCK],
}

impl<'a> Header<'a> {
    pub fn parse(block: &'a [u8; BLOCK]) -> Result<Self, String> {
        let header = Self { block };
        if &block[257..265] != MAGIC {
            return Err("a header is not ustar, the only form makepkg writes".into());
        }
        let stored = header.octal(148..156, "checksum")?;
        let sum: u64 = block
            .iter()
            .enumerate()
            .map(|(at, byte)| {
                u64::from(if (148..156).contains(&at) {
                    b' '
                } else {
                    *byte
                })
            })
            .sum();
        if stored != sum {
            return Err(format!("a header has checksum {stored}, expected {sum}"));
        }
        Ok(header)
    }

    pub fn typeflag(&self) -> u8 {
        self.block[156]
    }

    /// The name, with the ustar prefix.
    pub fn name(&self) -> Vec<u8> {
        let (prefix, name) = (self.text(345..500), self.text(0..100));
        if prefix.is_empty() {
            return name.to_vec();
        }
        [prefix, b"/", name].concat()
    }

    pub fn link(&self) -> &'a [u8] {
        self.text(157..257)
    }

    pub fn mode(&self) -> Result<u32, String> {
        let mode = self.octal(100..108, "mode")?;
        u32::try_from(mode & 0o7777).map_err(|error| error.to_string())
    }

    pub fn uid(&self) -> Result<u64, String> {
        self.number(108..116, "uid")
    }

    pub fn gid(&self) -> Result<u64, String> {
        self.number(116..124, "gid")
    }

    pub fn size(&self) -> Result<u64, String> {
        self.octal(124..136, "size")
    }

    fn text(&self, field: std::ops::Range<usize>) -> &'a [u8] {
        let bytes = &self.block[field];
        bytes.split(|byte| *byte == 0).next().unwrap_or_default()
    }

    /// Octal, or the binary form tar uses for large ids.
    fn number(&self, field: std::ops::Range<usize>, what: &str) -> Result<u64, String> {
        let bytes = &self.block[field.clone()];
        if bytes.first() != Some(&0x80) {
            return self.octal(field, what);
        }
        let value = bytes[1..].iter().try_fold(0u64, |value, byte| {
            value.checked_mul(256).map(|value| value + u64::from(*byte))
        });
        value.ok_or_else(|| format!("the {what} field is too large a number"))
    }

    /// Spaces, octal digits, then only spaces and NULs.
    fn octal(&self, field: std::ops::Range<usize>, what: &str) -> Result<u64, String> {
        let bytes = &self.block[field];
        let start = bytes.iter().take_while(|byte| **byte == b' ').count();
        let digits = bytes[start..]
            .iter()
            .take_while(|byte| (b'0'..=b'7').contains(byte))
            .count();
        let (number, rest) = bytes[start..].split_at(digits);
        if rest.iter().any(|byte| !matches!(byte, b' ' | 0)) {
            return Err(format!("the {what} field is {bytes:?}, expected octal"));
        }
        Ok(number
            .iter()
            .fold(0, |value, byte| value * 8 + u64::from(byte - b'0')))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::fixture::Member;

    fn block(member: &Member) -> [u8; BLOCK] {
        member.header()
    }

    #[test]
    fn reads_the_fields_of_a_makepkg_header() {
        let mut member = Member::file("usr/bin/tool", b"abc");
        (member.mode, member.uid, member.gid) = (0o4755, 33, 1 << 30);
        let block = block(&member);
        let header = Header::parse(&block).expect("header");
        assert_eq!(header.typeflag(), b'0');
        assert_eq!(header.name(), b"usr/bin/tool");
        assert_eq!(header.mode(), Ok(0o4755));
        assert_eq!((header.uid(), header.gid()), (Ok(33), Ok(1 << 30)));
        assert_eq!(header.size(), Ok(3));
    }

    #[test]
    fn joins_the_ustar_prefix() {
        let mut block = block(&Member::file("name", b""));
        block[345..350].copy_from_slice(b"a/dir");
        fix_checksum(&mut block);
        let header = Header::parse(&block).expect("header");
        assert_eq!(header.name(), b"a/dir/name");
    }

    fn fix_checksum(block: &mut [u8; BLOCK]) {
        block[148..156].fill(b' ');
        let sum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    }

    #[test]
    fn refuses_other_forms_and_damage() {
        let good = block(&Member::file("x", b""));
        let mut gnu = good;
        gnu[257..265].copy_from_slice(b"ustar  \0");
        fix_checksum(&mut gnu);
        assert!(Header::parse(&gnu).is_err());
        let mut damaged = good;
        damaged[0] = b'y';
        assert!(Header::parse(&damaged).is_err());
        let mut word = good;
        word[124..136].copy_from_slice(b"12x\0\0\0\0\0\0\0\0\0");
        fix_checksum(&mut word);
        assert!(Header::parse(&word).expect("header").size().is_err());
    }
}
