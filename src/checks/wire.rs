//! Helpers for binary protocols: build messages, and read numbers and text out of answers that may
//! be short, broken or hostile. Reading past the end gives `None`, never a panic.

use crate::net::printable;

/// Build a message piece by piece: `vec![].u16(9).put(b"name")`. Numbers are little-endian.
pub trait Put: Sized {
    fn put(self, data: &[u8]) -> Self;

    fn u8(self, n: u8) -> Self {
        self.put(&[n])
    }

    fn u16(self, n: u16) -> Self {
        self.put(&n.to_le_bytes())
    }

    fn u32(self, n: u32) -> Self {
        self.put(&n.to_le_bytes())
    }

    fn u64(self, n: u64) -> Self {
        self.put(&n.to_le_bytes())
    }

    fn zeros(self, count: usize) -> Self {
        self.put(&vec![0; count])
    }
}

impl Put for Vec<u8> {
    fn put(mut self, data: &[u8]) -> Self {
        self.extend_from_slice(data);
        self
    }
}

/// `len` bytes starting at `at`, if they are all there.
pub fn part(data: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    data.get(at..at.checked_add(len)?)
}

pub fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(part(data, at, 2)?.try_into().ok()?))
}

pub fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(part(data, at, 4)?.try_into().ok()?))
}

pub fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(part(data, at, 8)?.try_into().ok()?))
}

/// Text the way Windows sends it.
pub fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// UTF-16 text up to the first NUL, exactly as sent. Not safe to show: see [`text16`].
pub fn from_utf16(data: &[u8]) -> String {
    let units = data.as_chunks().0.iter().map(|&c| u16::from_le_bytes(c)).take_while(|&u| u != 0);
    char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
}

/// UTF-16 text up to the first NUL, safe to show and short.
pub fn text16(data: &[u8]) -> String {
    printable(from_utf16(data).as_bytes(), 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_never_goes_past_the_end() {
        let data = vec![].u16(0x0102).u32(7).u64(9);
        assert_eq!((u16_at(&data, 0), u32_at(&data, 2), u64_at(&data, 6)), (Some(0x0102), Some(7), Some(9)));
        assert_eq!(
            (u16_at(&data, 13), u32_at(&data, usize::MAX), part(&data, 1, usize::MAX)),
            (None, None, None)
        );
    }

    #[test]
    fn text_is_decoded_and_made_safe() {
        assert_eq!(from_utf16(&utf16("a  b\0c")), "a  b");
        assert_eq!(text16(&utf16("\u{1b}[31mDC01\n")), "[31mDC01");
        assert_eq!(text16(&[0x00, 0xd8, 0x41]), "", "half a character is dropped");
    }
}
