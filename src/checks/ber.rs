//! BER, the "tag, length, value" encoding inside LDAP and Windows logins.
//!
//! The reader never recurses: callers step into exactly the levels they expect, so nesting depth is
//! fixed by our code, and no length can reach past the bytes that are really there.

/// Tags that several protocols need.
pub const INTEGER: u8 = 0x02;
pub const OCTETS: u8 = 0x04;
pub const SEQUENCE: u8 = 0x30;

/// Encode one value, using the shortest form of its length.
pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else {
        let len = (value.len() as u32).to_be_bytes();
        let zeros = len.iter().take_while(|&&b| b == 0).count();
        out.push(0x84 - zeros as u8);
        out.extend_from_slice(&len[zeros..]);
    }
    out.extend_from_slice(value);
    out
}

/// Tag, start of the value and length of the value found at the start of `data`.
pub fn header(data: &[u8]) -> Option<(u8, usize, usize)> {
    let (tag, first) = (*data.first()?, *data.get(1)?);
    if first < 0x80 {
        return Some((tag, 2, first as usize));
    }
    let count = (first & 0x7f) as usize;
    if !(1..=4).contains(&count) {
        return None;
    }
    let len = data.get(2..2 + count)?.iter().fold(0usize, |len, &b| len << 8 | b as usize);
    Some((tag, 2 + count, len))
}

/// Walks over the values that sit next to each other in `0`.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    /// The next value, but only if it has this tag.
    pub fn get(&mut self, tag: u8) -> Option<&'a [u8]> {
        let mut ahead = *self;
        let (found, value) = ahead.next()?;
        (found == tag).then(|| {
            *self = ahead;
            value
        })
    }
}

impl<'a> Iterator for Reader<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (tag, start, len) = header(self.0)?;
        let value = self.0.get(start..start.checked_add(len)?)?;
        self.0 = &self.0[start + len..];
        Some((tag, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_of_every_size_survive_a_round_trip() {
        for len in [0, 1, 127, 128, 255, 256, 70_000] {
            let value = vec![7; len];
            let data = [tlv(SEQUENCE, &value), tlv(OCTETS, b"x")].concat();
            let mut reader = Reader(&data);
            assert_eq!(reader.get(OCTETS), None, "wrong tag leaves the reader where it was");
            assert_eq!(reader.get(SEQUENCE), Some(&value[..]));
            assert_eq!(reader.next(), Some((OCTETS, &b"x"[..])));
            assert_eq!(reader.next(), None);
        }
    }

    #[test]
    fn broken_input_ends_the_walk() {
        for bad in [
            &b""[..],
            b"\x30",
            b"\x30\x05ab",
            b"\x30\x80",
            b"\x30\x85\0\0\0\0\0",
            b"\x30\x84\xff\xff\xff\xff",
            b"\x30\x82\x01",
        ] {
            assert_eq!(Reader(bad).next(), None, "{bad:02x?}");
        }
        // Active Directory always writes lengths this way.
        assert_eq!(Reader(b"\x04\x84\0\0\0\x02hi").next(), Some((OCTETS, &b"hi"[..])));
    }
}
