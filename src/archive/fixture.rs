//! Builds tar streams for the unit tests, well formed or not.

use super::header::BLOCK;

#[derive(Debug, Clone)]
pub struct Member {
    pub name: Vec<u8>,
    pub typeflag: u8,
    pub link: Vec<u8>,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub data: Vec<u8>,
    /// Extra pax records; long names are added by `bytes`.
    pub pax: Vec<(String, Vec<u8>)>,
}

impl Member {
    pub fn new(name: &str, typeflag: u8) -> Self {
        Self {
            name: name.into(),
            typeflag,
            link: Vec::new(),
            mode: if typeflag == b'5' { 0o755 } else { 0o644 },
            uid: 0,
            gid: 0,
            data: Vec::new(),
            pax: Vec::new(),
        }
    }

    pub fn file(name: &str, data: &[u8]) -> Self {
        let mut member = Self::new(name, b'0');
        member.data = data.to_vec();
        member
    }

    pub fn dir(name: &str) -> Self {
        Self::new(name, b'5')
    }

    pub fn symlink(name: &str, target: &str) -> Self {
        let mut member = Self::new(name, b'2');
        member.link = target.into();
        member
    }

    pub fn hardlink(name: &str, target: &str) -> Self {
        let mut member = Self::new(name, b'1');
        member.link = target.into();
        member
    }

    pub fn header(&self) -> [u8; BLOCK] {
        let mut block = [0; BLOCK];
        let put = |block: &mut [u8], at: usize, bytes: &[u8]| {
            block[at..at + bytes.len()].copy_from_slice(bytes);
        };
        put(&mut block, 0, clipped(&self.name));
        put(&mut block, 100, format!("{:06o} \0", self.mode).as_bytes());
        put(&mut block, 108, &number(self.uid));
        put(&mut block, 116, &number(self.gid));
        put(
            &mut block,
            124,
            format!("{:011o} ", self.data.len()).as_bytes(),
        );
        block[156] = self.typeflag;
        put(&mut block, 157, clipped(&self.link));
        put(&mut block, 257, b"ustar\x0000");
        block[148..156].fill(b' ');
        let sum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
        put(&mut block, 148, format!("{sum:06o}\0 ").as_bytes());
        block
    }

    fn records(&self) -> Vec<u8> {
        let mut records = Vec::new();
        for (key, value) in [("path", &self.name), ("linkpath", &self.link)] {
            if value.len() > 100 {
                records.extend(pax_record(key, value));
            }
        }
        for (key, value) in &self.pax {
            records.extend(pax_record(key, value));
        }
        records
    }

    /// The pax header if needed, the header and the padded data.
    pub fn bytes(&self) -> Vec<u8> {
        let records = self.records();
        let mut bytes = Vec::new();
        if !records.is_empty() {
            let pax = Member {
                data: records,
                ..Member::new("PaxHeader", b'x')
            };
            bytes.extend(pax.header());
            bytes.extend(padded(&pax.data));
        }
        bytes.extend(self.header());
        bytes.extend(padded(&self.data));
        bytes
    }
}

/// What fits in a ustar name field.
fn clipped(name: &[u8]) -> &[u8] {
    &name[..name.len().min(100)]
}

fn number(value: u64) -> Vec<u8> {
    if value < 1 << 21 {
        return format!("{value:06o} \0").into_bytes();
    }
    let mut binary = value.to_be_bytes().to_vec();
    binary[0] = 0x80;
    binary
}

fn padded(data: &[u8]) -> Vec<u8> {
    let mut data = data.to_vec();
    data.resize(data.len().div_ceil(BLOCK) * BLOCK, 0);
    data
}

pub fn pax_record(key: &str, value: &[u8]) -> Vec<u8> {
    let rest = key.len() + value.len() + 3;
    let mut length = rest + 1;
    while length != rest + length.to_string().len() {
        length = rest + length.to_string().len();
    }
    let mut record = format!("{length} {key}=").into_bytes();
    record.extend(value);
    record.push(b'\n');
    record
}

/// A whole archive with its end marker.
pub fn tar(members: &[Member]) -> Vec<u8> {
    let mut bytes: Vec<u8> = members.iter().flat_map(Member::bytes).collect();
    bytes.extend([0; BLOCK * 2]);
    bytes
}
