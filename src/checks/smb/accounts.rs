//! Who has an account here? The account database (SAMR) knows, and what the administrator wrote about
//! each account. The security authority (LSA) turns numbers into names, often even for guests.
//! Nothing is guessed but numbers: no password is ever tried.

use super::{Smb, rpc};
use crate::checks::wire::{Put, from_utf16, part, u16_at, u32_at, utf16};
use tokio::time::{Instant, timeout_at};

/// All rights that the server is willing to give.
const ANY_RIGHTS: u32 = 0x0200_0000;
/// Which accounts we want to know about if there is no list: people have numbers from 1000 on.
const LAST_NUMBER: u32 = 4000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    /// What the administrator wrote about it.
    pub about: String,
    pub disabled: bool,
}

impl Account {
    /// "Password set to Welcome123!" is worth a look, "Password never expires" is not.
    pub fn may_tell_password(&self) -> bool {
        const HINTS: [&str; 5] = ["pass", "pwd", "pw:", "pw=", "cred"];
        let about = self.about.to_lowercase();
        HINTS.iter().any(|hint| about.contains(hint))
            && about.chars().any(|c| c.is_ascii_digit() || "!@#$:=".contains(c))
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub enum Source {
    Database,
    /// We asked "who is number 1000?" and so on.
    #[default]
    Numbers,
    /// The same, for the users of the Linux system below.
    Linux,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Accounts {
    pub list: Vec<Account>,
    /// So many wrong passwords lock an account, 0 if none ever does.
    pub lockout: Option<u16>,
    /// Where the names came from.
    pub source: Source,
}

/// Find out who has an account, with what is known when the time is up. IPC$ must be the share that is open.
pub async fn list(smb: &mut impl Smb, end: Instant) -> Option<Accounts> {
    let mut found = Accounts::default();
    timeout_at(end, read_database(smb, &mut found)).await.ok();
    // The database of Samba only has its own accounts. The numbers also give those of the Linux system.
    let (everyone, mut linux, mut more) = (found.list.is_empty(), Vec::new(), Vec::new());
    timeout_at(end, name_numbers(smb, everyone, &mut linux, &mut more)).await.ok();
    if !linux.is_empty() {
        found.source = Source::Linux;
    }
    found.list.extend(linux.into_iter().chain(more).map(|name| Account { name, ..Default::default() }));
    found.list.retain(|account| !account.name.is_empty());
    // Computers have accounts too, with a dollar sign at the end.
    found.list.retain(|account| !account.name.ends_with('$'));
    let mut seen = std::collections::HashSet::new();
    found.list.retain(|account| seen.insert(account.name.to_lowercase()));
    (!found.list.is_empty()).then_some(found)
}

async fn read_database(smb: &mut impl Smb, found: &mut Accounts) -> Option<()> {
    // Functions of the service, by number.
    const LOOK_UP_DOMAIN: u16 = 5;
    const LIST_DOMAINS: u16 = 6;
    const OPEN_DOMAIN: u16 = 7;
    const ABOUT_DOMAIN: u16 = 8;
    const DISPLAY: u16 = 40;
    const CONNECT: u16 = 57;
    const MOST_PAGES: usize = 5;

    rpc::open(smb, &rpc::ACCOUNTS).await?;
    let server = handle(&rpc::call(smb, CONNECT, &vec![].u32(0).u32(ANY_RIGHTS)).await?)?;
    let answer = rpc::call(smb, LIST_DOMAINS, &server.clone().u32(0).u32(u32::MAX)).await?;
    let domain = read_domain(&answer)?;
    let answer = rpc::call(smb, LOOK_UP_DOMAIN, &server.clone().put(&domain)).await?;
    let sid = Answer { data: &answer, at: 4 }.sid()?;
    let answer = rpc::call(smb, OPEN_DOMAIN, &server.u32(ANY_RIGHTS).put(&sid)).await?;
    let domain = handle(&answer)?;

    for _ in 0..MOST_PAGES {
        const PEOPLE: u32 = 1;
        let from = found.list.len() as u32;
        let page = domain.clone().u32(PEOPLE).u32(from).u32(1000).u32(0xffff);
        let answer = rpc::call(smb, DISPLAY, &page).await?;
        let (list, more) = read_accounts(&answer)?;
        let empty = list.is_empty();
        if !empty {
            found.source = Source::Database;
        }
        found.list.extend(list);
        if empty || !more {
            break;
        }
    }
    const LOCKOUT: u16 = 12;
    let answer = rpc::call(smb, ABOUT_DOMAIN, &domain.u16(LOCKOUT)).await.unwrap_or_default();
    let known = u32_at(&answer, 0) != Some(0) && u32_at(&answer, answer.len().saturating_sub(4)) == Some(0);
    found.lockout = u16_at(&answer, 24).filter(|_| known && answer.len() >= 30);
    Some(())
}

/// Ask for the names that belong to the usual numbers: first those of a Linux system, then the others.
async fn name_numbers(
    smb: &mut impl Smb,
    everyone: bool,
    linux: &mut Vec<String>,
    names: &mut Vec<String>,
) -> Option<()> {
    const ABOUT: u16 = 7;
    const NAMES: u16 = 15;
    const OPEN: u16 = 44;
    const ACCOUNT_DOMAIN: u16 = 5;
    /// So many fit into one message.
    const AT_ONCE: usize = 100;
    /// Stop after so many messages in a row without a name.
    const PATIENCE: usize = 5;

    rpc::open(smb, &rpc::AUTHORITY).await?;
    let nothing_special = vec![].u32(24).zeros(20);
    let answer = rpc::call(smb, OPEN, &vec![].u32(0).put(&nothing_special).u32(ANY_RIGHTS)).await?;
    let policy = handle(&answer)?;
    // Accounts of a Linux system: S-1-22-1-1000 and so on.
    let system = vec![1, 1, 0, 0, 0, 0, 0, 22].u32(1);
    let wanted: Vec<u32> = (1000..1000 + AT_ONCE as u32 / 2).collect();
    let answer = rpc::call(smb, NAMES, &question(&policy, &system, &wanted)).await?;
    linux.extend(read_names(&answer).unwrap_or_default());
    if everyone {
        let answer = rpc::call(smb, ABOUT, &policy.clone().u16(ACCOUNT_DOMAIN)).await?;
        let mut read = Answer { data: &answer, at: 8 };
        let has_name = read.string()?;
        read.u32()?;
        if has_name {
            read.text()?;
        }
        let domain = read.sid()?.split_off(4);
        let wanted: Vec<u32> = [500, 501].into_iter().chain(1000..LAST_NUMBER).collect();
        let mut nothing = 0;
        for numbers in wanted.chunks(AT_ONCE) {
            let answer = rpc::call(smb, NAMES, &question(&policy, &domain, numbers)).await?;
            let found = read_names(&answer)?;
            nothing = if found.is_empty() { nothing + 1 } else { 0 };
            names.extend(found);
            if nothing == PATIENCE {
                break;
            }
        }
    }
    Some(())
}

/// "Who are these?" An account is its domain with one more number at the end.
fn question(policy: &[u8], domain: &[u8], numbers: &[u32]) -> Vec<u8> {
    const LOOK_EVERYWHERE: u32 = 1;
    let count = numbers.len() as u32;
    let mut ask = policy.to_vec().u32(count).u32(0x20000).u32(count);
    for n in 0..count {
        ask = ask.u32(0x20004 + 4 * n);
    }
    let parts = domain.get(1).copied().unwrap_or(0) + 1;
    for number in numbers {
        ask = ask.u32(parts.into()).u8(1).u8(parts).put(domain.get(2..).unwrap_or_default()).u32(*number);
    }
    ask.u32(0).u32(0).u32(LOOK_EVERYWHERE).u32(0)
}

/// A handle stands for something that is open. It comes with a zero if that worked.
fn handle(answer: &[u8]) -> Option<Vec<u8>> {
    (u32_at(answer, 20)? == 0).then(|| answer[..20].to_vec())
}

/// Every server has a domain called "Builtin", and the real one. Gives its name, ready to be sent back.
fn read_domain(answer: &[u8]) -> Option<Vec<u8>> {
    let mut read = Answer { data: answer, at: 8 };
    let count = read.u32()?.min(20);
    read.u32()?;
    read.u32()?;
    let mut named = Vec::new();
    for _ in 0..count {
        read.u32()?;
        named.push(read.string()?);
    }
    let mut names = named.into_iter().filter(|named| *named).map_while(|_| read.text());
    let name = utf16(&names.find(|name| !name.eq_ignore_ascii_case("builtin"))?);
    let (bytes, chars) = (name.len() as u16, name.len() as u32 / 2);
    Some(
        vec![]
            .u16(bytes)
            .u16(bytes)
            .u32(0x20000)
            .u32(chars)
            .u32(0)
            .u32(chars)
            .put(&name)
            .zeros(name.len() % 4),
    )
}

/// One page of the list, and whether there is another.
fn read_accounts(answer: &[u8]) -> Option<(Vec<Account>, bool)> {
    const DISABLED: u32 = 1;
    const MORE: u32 = 0x105;
    let mut read = Answer { data: answer, at: 12 };
    let count = read.u32()?;
    let mut heads = Vec::new();
    if read.u32()? != 0 {
        read.u32()?;
        for _ in 0..count {
            read.u32()?;
            read.u32()?;
            let flags = read.u32()?;
            heads.push((flags, [read.string()?, read.string()?, read.string()?]));
        }
    }
    let mut list = Vec::new();
    for (flags, named) in heads {
        let mut texts = [const { String::new() }; 3];
        for (text, _) in texts.iter_mut().zip(named).filter(|(_, named)| *named) {
            *text = read.text()?;
        }
        let [name, about, _] = texts;
        list.push(Account { name, about, disabled: flags & DISABLED != 0 });
    }
    match read.u32()? {
        0 => Some((list, false)),
        MORE => Some((list, true)),
        _ => None,
    }
}

/// The names of people in an answer. Groups and unknown numbers are left out.
fn read_names(answer: &[u8]) -> Option<Vec<String>> {
    const PERSON: u32 = 1;
    let mut read = Answer { data: answer, at: 0 };
    if read.u32()? != 0 {
        // First the domains that the names belong to.
        let count = read.u32()?;
        let listed = read.u32()? != 0;
        read.u32()?;
        let mut heads = Vec::new();
        if listed {
            read.u32()?;
            for _ in 0..count {
                heads.push((read.string()?, read.u32()? != 0));
            }
        }
        for (named, numbered) in heads {
            if named {
                read.text()?;
            }
            if numbered {
                read.sid()?;
            }
        }
    }
    let count = read.u32()?;
    let mut heads = Vec::new();
    if read.u32()? != 0 {
        read.u32()?;
        for _ in 0..count {
            let kind = read.u32()? & 0xffff;
            heads.push((kind, read.string()?));
            read.u32()?;
        }
    }
    let mut names = Vec::new();
    for (kind, _) in heads.into_iter().filter(|(_, named)| *named) {
        let name = read.text()?;
        if kind == PERSON {
            names.push(name);
        }
    }
    Some(names)
}

/// Reads an answer from front to back. Everything starts at a multiple of four.
struct Answer<'a> {
    data: &'a [u8],
    at: usize,
}

impl Answer<'_> {
    fn u32(&mut self) -> Option<u32> {
        let n = u32_at(self.data, self.at)?;
        self.at += 4;
        Some(n)
    }

    /// The first half of a text: its length, and whether the text itself follows later.
    fn string(&mut self) -> Option<bool> {
        self.u32()?;
        Some(self.u32()? != 0)
    }

    fn text(&mut self) -> Option<String> {
        self.u32()?;
        self.u32()?;
        let bytes = self.u32()? as usize * 2;
        let text = from_utf16(part(self.data, self.at, bytes)?);
        self.at += bytes.next_multiple_of(4);
        Some(text)
    }

    /// The number of a domain, with the count of its parts in front.
    fn sid(&mut self) -> Option<Vec<u8>> {
        let parts = u32_at(self.data, self.at)? as usize;
        let sid = part(self.data, self.at, 12 + 4 * parts.min(15))?;
        self.at += sid.len();
        Some(sid.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::ntlm::{Challenge, Who};
    use crate::net::Target;
    use std::time::Duration;

    // Answers made by impacket, an independent implementation of these protocols.
    const DOMAINS: &str = "\
        000000007aca0000020000006a98000002000000000000000e000e005c08000000000000100010008101000007000000\
        00000000070000004200750069006c00740069006e00abab0800000000000000080000005200450053004f004c005500\
        540045000200000000000000\
    ";
    const PAGE: &str = "\
        88130000b80b00000100bdbd03000000642500000300000001000000f4010000100200001a001a00ac1d000000000000\
        a8cd0000000000004a65000002000000f5010000150200000a000a009f58000000000000e4ba000000000000deb40000\
        0300000057040000100200000a000a00423f00003600360013a600000e000e00ef5a00000d000000000000000d000000\
        410064006d0069006e006900730074007200610074006f007200abab0000000000000000000000000000000000000000\
        0000000005000000000000000500000047007500650073007400abab0000000000000000000000000000000000000000\
        000000000500000000000000050000006d00610072006b006f00abab1b000000000000001b0000005000610073007300\
        77006f00720064002000730065007400200074006f002000570065006c0063006f006d0065003100320033002100abab\
        0700000000000000070000004d00610072006b006f0020004e00bfbf00000000\
    ";
    const NAMES: &str = "\
        7e94000001000000d3400000200000000100000010001000047a000065b8000008000000000000000800000052004500\
        53004f004c005500540045000400000001040000000000051500000069e006534e159ab3ac0861d60500000093400000\
        050000000100abab1a001a00878c0000000000000200abab18001800430d0000000000000400abab1200120094810000\
        000000000100abab0a000a00eaa00000000000000800abab10001000c7740000ffffffff0d000000000000000d000000\
        410064006d0069006e006900730074007200610074006f007200abab0c000000000000000c00000044006f006d006100\
        69006e0020005500730065007200730009000000000000000900000044006e007300410064006d0069006e007300abab\
        0500000000000000050000006d00610072006b006f00abab080000000000000008000000300030003000300031003200\
        300030000400000007010000\
    ";

    fn bytes(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn accounts_and_names_are_read() {
        let domain = read_domain(&bytes(DOMAINS)).unwrap();
        assert_eq!(from_utf16(&domain[20..]), "RESOLUTE");
        let (list, more) = read_accounts(&bytes(PAGE)).unwrap();
        let seen: Vec<_> =
            list.iter().map(|a| (a.name.as_str(), a.disabled, a.may_tell_password())).collect();
        assert_eq!(seen, [("Administrator", false, false), ("Guest", true, false), ("marko", false, true)]);
        assert_eq!((list[2].about.as_str(), more), ("Password set to Welcome123!", false));
        assert_eq!(
            read_names(&bytes(NAMES)).unwrap(),
            ["Administrator", "marko"],
            "no groups, no unknown ones"
        );
    }

    /// Gives these answers one after the other, and then none any more.
    struct Slow(std::vec::IntoIter<Vec<u8>>);

    impl Smb for Slow {
        async fn connect(_: &Target, _: Who) -> Option<Self> {
            None
        }
        async fn login(&mut self, _: Who) -> (Option<Challenge>, bool) {
            (None, false)
        }
        async fn open_share(&mut self, _: &str) -> Option<u32> {
            None
        }
        async fn open_top(&mut self) -> bool {
            false
        }
        async fn open_pipe(&mut self, _: &str) -> Option<()> {
            Some(())
        }
        async fn call_pipe(&mut self, data: &[u8]) -> Option<Vec<u8>> {
            if data[2] == rpc::BIND {
                return Some(vec![5, 0, rpc::BIND_ACCEPTED]);
            }
            let Some(answer) = self.0.next() else { return std::future::pending().await };
            let head = vec![5, 0, rpc::ANSWER, 3, 0x10, 0, 0, 0].u16(24 + answer.len() as u16);
            Some(head.zeros(14).put(&answer))
        }
        async fn read_pipe(&mut self) -> Option<Vec<u8>> {
            None
        }
    }

    #[tokio::test]
    async fn a_slow_server_does_not_cost_what_is_known() {
        let names = async |answers: Vec<Vec<u8>>| {
            let end = Instant::now() + Duration::from_millis(50);
            let found = list(&mut Slow(answers.into_iter()), end).await?;
            Some((found.list.into_iter().map(|a| a.name).collect::<Vec<_>>().join(" "), found.source))
        };
        let (opened, sid) = (vec![0; 24], vec![0; 64]);
        let database = vec![opened.clone(), bytes(DOMAINS), sid, opened.clone(), bytes(PAGE)];
        assert_eq!(names(database).await, Some(("Administrator Guest marko".into(), Source::Database)));
        // The database is closed. The numbers of Linux users mean nothing here, but the first others do.
        let domain = vec![0; 8].u32(0).u32(0).u32(1).zeros(64);
        let numbers = vec![vec![1; 24], opened, vec![], domain, bytes(NAMES)];
        assert_eq!(names(numbers).await, Some(("Administrator marko".into(), Source::Numbers)));
        assert_eq!(names(vec![]).await, None);
    }

    #[test]
    fn descriptions_that_only_mention_passwords_are_no_hint() {
        let tells = |about: &str| Account { about: about.into(), ..Default::default() }.may_tell_password();
        assert!(tells("pwd: Summer2024") && tells("initial PASSWORD is P@ss"));
        assert!(!tells("Password never expires") && !tells("Class of 2024") && !tells(""));
    }

    /// Short, cut or changed answers give less, never a panic.
    #[test]
    fn damaged_answers_are_survived() {
        for whole in [DOMAINS, PAGE, NAMES].map(bytes) {
            for at in 0..whole.len() {
                for value in [0, 1, 0x7f, 0xff] {
                    let mut changed = whole.clone();
                    changed[at] = value;
                    for data in [&changed[..], &whole[..at]] {
                        let _ = (read_domain(data), read_accounts(data), read_names(data), handle(data));
                    }
                }
            }
        }
    }
}
