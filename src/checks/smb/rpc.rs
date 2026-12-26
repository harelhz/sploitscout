//! Remote procedure calls over a named pipe, and the simplest of them: "which shares do you have?"
//! (srvsvc, NetrShareEnum level 1).

use super::{Share, Smb};
use crate::checks::wire::{Put, from_utf16, part, u16_at, u32_at, utf16};

/// Our largest message part, the usual size on named pipes.
const LARGEST: u16 = 4280;

/// Kinds of messages, found in their third byte.
const CALL: u8 = 0;
pub const ANSWER: u8 = 2;
pub const BIND: u8 = 11;
pub const BIND_ACCEPTED: u8 = 12;

/// A service of Windows: the name of its pipe, its number and version.
pub struct Service {
    pipe: &'static str,
    id: [u8; 16],
    version: u32,
}

/// Knows the shares.
pub const SERVER: Service = Service {
    pipe: "srvsvc",
    id: [0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88],
    version: 3,
};
/// The database of accounts.
pub const ACCOUNTS: Service = Service {
    pipe: "samr",
    id: [0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xac],
    version: 1,
};
/// Turns the numbers of accounts into names.
pub const AUTHORITY: Service = Service {
    pipe: "lsarpc",
    id: [0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab],
    version: 0,
};

/// Start a conversation with a service. IPC$ must be the share that is open.
pub async fn open(smb: &mut impl Smb, service: &Service) -> Option<()> {
    smb.open_pipe(service.pipe).await?;
    is(BIND_ACCEPTED, &smb.call_pipe(&bind(service)).await?).then_some(())
}

/// Call a function of the service, and wait for the whole answer.
pub async fn call(smb: &mut impl Smb, function: u16, arguments: &[u8]) -> Option<Vec<u8>> {
    const LONGEST: usize = 1024 * 1024;
    let request = vec![].u32(arguments.len() as u32).u16(0).u16(function).put(arguments);
    let mut received = smb.call_pipe(&message(CALL, &request)).await?;
    loop {
        if let Some(answer) = join(&received) {
            return Some(answer);
        }
        if !is(ANSWER, &received) || received.len() > LONGEST {
            return None;
        }
        received.extend(smb.read_pipe().await?);
    }
}

fn is(kind: u8, message: &[u8]) -> bool {
    message.get(2) == Some(&kind)
}

fn bind(service: &Service) -> Vec<u8> {
    const NDR: [u8; 16] =
        [0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60];
    let interface = vec![].u32(1).u16(0).u16(1).put(&service.id).u32(service.version).put(&NDR).u32(2);
    message(BIND, &vec![].u16(LARGEST).u16(LARGEST).u32(0).put(&interface))
}

/// Ask for the list of shares. `host` is only an echo of the name we connected to.
pub async fn list_shares(smb: &mut impl Smb, host: &str) -> Option<Vec<Share>> {
    const SHARE_ENUM: u16 = 15;
    open(smb, &SERVER).await?;
    let name = utf16(&format!("\\\\{host}\0"));
    let chars = name.len() as u32 / 2;
    // Non-zero numbers like 0x20000 stand for "a pointer to what follows".
    let arguments = vec![]
        .u32(0x20000)
        .u32(chars)
        .u32(0)
        .u32(chars)
        .put(&name)
        .zeros(name.len() % 4)
        .put(&vec![].u32(1).u32(1).u32(0x20004).u32(0).u32(0)) // level 1, starting from an empty list
        .u32(u32::MAX) // as many as there are
        .u32(0x20008)
        .u32(0); // from the first one
    read_shares(&call(smb, SHARE_ENUM, &arguments).await?)
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    vec![].put(&[5, 0, kind, 3, 0x10, 0, 0, 0]).u16(16 + body.len() as u16).u16(0).u32(1).put(body)
}

/// Long answers come in parts. Put them together, `None` while some are still missing.
fn join(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut answer = Vec::new();
    loop {
        let (part, rest) = data.split_at_checked(u16_at(data, 8)? as usize)?;
        answer.extend_from_slice(part.get(24..)?);
        let last = part.get(3)? & 2 != 0;
        if last {
            return Some(answer);
        }
        data = rest;
    }
}

/// Read the list. `None` if the server refused to give one.
fn read_shares(answer: &[u8]) -> Option<Vec<Share>> {
    const ENTRIES: usize = 24;
    let count = u32_at(answer, 12)? as usize;
    if u32_at(answer, 16)? == 0 || count > 1000 {
        return None;
    }
    // All fixed-size entries come first, then every name and remark in the same order.
    let mut at = ENTRIES + 12 * count;
    let mut text = || {
        let bytes = u32_at(answer, at + 8)? as usize * 2;
        let text = from_utf16(part(answer, at + 12, bytes)?);
        at += 12 + bytes.next_multiple_of(4);
        Some(text)
    };
    let mut shares = Vec::new();
    for entry in answer.get(ENTRIES..)?.as_chunks::<12>().0.iter().take(count) {
        let (Some(name), Some(remark)) = (text(), text()) else { break };
        shares.push(Share { name, remark, kind: entry[4], access: None });
    }
    Some(shares)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_lists_are_survived() {
        let mut answer = vec![].u32(1).u32(1).u32(0x20000).u32(2).u32(0x20004).u32(2);
        answer = answer.put(&[1; 12]).put(&[1; 12]);
        for text in ["IPC$\0", "\0", "tmp\0", "oh noes!\0"] {
            let raw = utf16(text);
            let chars = raw.len() as u32 / 2;
            answer = answer.u32(chars).u32(0).u32(chars).put(&raw).zeros(raw.len() % 4);
        }
        let shares = read_shares(&answer).unwrap();
        assert_eq!((shares[1].name.as_str(), shares[1].remark.as_str()), ("tmp", "oh noes!"));
        for cut in 0..answer.len() {
            read_shares(&answer[..cut]);
            join(&answer[..cut]);
        }
        for at in 0..answer.len() {
            let mut bad = answer.clone();
            bad[at] = 0xff;
            read_shares(&bad);
        }
    }

    #[test]
    fn a_refusal_is_not_a_list() {
        let denied = vec![].u32(1).u32(1).u32(0x20000).u32(0).u32(0).u32(0).u32(0).u32(5);
        assert!(read_shares(&denied).is_none());
    }

    #[test]
    fn long_answers_are_joined() {
        let part = |last: u8, text: &[u8]| {
            let mut part = message(ANSWER, &[&[0; 8], text].concat());
            part[3] = last * 2;
            part
        };
        let whole = [part(0, b"one "), part(0, b"two "), part(1, b"three"), vec![0; 9]].concat();
        assert_eq!(join(&whole).unwrap(), b"one two three");
        for cut in 0..whole.len() - 9 {
            assert_eq!(join(&whole[..cut]), None);
        }
        assert_eq!(join(&[0; 64]), None, "a part without length must not loop forever");
    }
}
