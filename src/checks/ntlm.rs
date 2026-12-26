//! NTLM, the login handshake inside SMB, RDP and most other Windows services.
//!
//! The server answers our greeting with a "challenge" that introduces it: computer name, domain and
//! exact Windows build. No login is needed for that. We can then finish the login as nobody
//! (anonymous) or as Guest with an empty password. No other login is ever tried.

use super::ber::{OCTETS, SEQUENCE, tlv};
use super::wire::{Put, part, text16, u16_at, u32_at, u64_at, utf16};
use crate::model::{Port, Software};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use std::time::{SystemTime, UNIX_EPOCH};

const SIGNATURE: &[u8] = b"NTLMSSP\0";

// Flags from MS-NLMP 2.2.2.5.
const ANONYMOUS: u32 = 0x800;
const DOMAIN_MEMBER: u32 = 0x1_0000;
const HAS_VERSION: u32 = 0x200_0000;
/// Unicode, "tell me your names", signing, NTLMv2, version number, 128-bit keys.
const WANTED: u32 = 0x2208_8215;
/// Encryption with a key of its own, 56 bits if need be, for services that insist on it.
pub const SEALED: u32 = 0xc000_0020;

/// We introduce ourselves as Windows 10.
const VERSION: [u8; 8] = [10, 0, 0x61, 0x4a, 0, 0, 0, 15];
/// The NT hash of an empty password, the only one we ever use.
const EMPTY_PASSWORD: [u8; 16] =
    [0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31, 0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0, 0x89, 0xc0];

/// The only two logins this tool ever tries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    /// No name and no password.
    Nobody,
    /// The built-in Guest account with an empty password.
    Guest,
}

/// The greeting that makes a server introduce itself. `more` is 0 or [`SEALED`].
pub fn negotiate(more: u32) -> Vec<u8> {
    vec![].put(SIGNATURE).u32(1).u32(WANTED | more).zeros(16).put(&VERSION)
}

/// What a server says about itself before any login.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Challenge {
    /// Short (NetBIOS) names: "DC01" and "CICADA".
    pub computer: String,
    pub domain: String,
    /// Full DNS names: "dc01.cicada.htb" and "cicada.htb".
    pub dns_computer: String,
    pub dns_domain: String,
    /// Major, minor and build: (10, 0, 17763).
    pub version: Option<(u8, u8, u16)>,
    /// Member of a domain. If not, `domain` is just the computer's own name.
    pub joined: bool,
    flags: u32,
    nonce: Vec<u8>,
    time: Option<u64>,
    /// The names in their raw form, sent back when logging in.
    info: Vec<u8>,
}

impl Challenge {
    /// Find and read the challenge inside an answer, whatever it is wrapped in.
    pub fn find(data: &[u8]) -> Option<Challenge> {
        let msg = data.get(memchr::memmem::find(data, b"NTLMSSP\0\x02\0\0\0")?..)?;
        let field = |at| part(msg, u32_at(msg, at + 4)? as usize, u16_at(msg, at)? as usize);
        let flags = u32_at(msg, 20)?;
        let version = part(msg, 48, 4).map(|v| (v[0], v[1], u16::from_le_bytes([v[2], v[3]])));
        let mut found = Challenge {
            joined: flags & DOMAIN_MEMBER != 0,
            version: version.filter(|_| flags & HAS_VERSION != 0),
            flags,
            nonce: part(msg, 24, 8)?.to_vec(),
            info: field(40).unwrap_or_default().to_vec(),
            ..Default::default()
        };
        found.read_names();
        // Very old servers only send one name: the domain, or the computer when there is none.
        let name = text16(field(12).unwrap_or_default());
        if found.computer.is_empty() && !found.joined {
            found.computer = name.clone();
        }
        if found.domain.is_empty() {
            found.domain = name;
        }
        Some(found)
    }

    fn read_names(&mut self) {
        let info = std::mem::take(&mut self.info);
        let mut at = 0;
        while let (Some(id), Some(len)) = (u16_at(&info, at), u16_at(&info, at + 2)) {
            let Some(value) = part(&info, at + 4, len as usize) else { break };
            match id {
                0 => break,
                1 => self.computer = text16(value),
                2 => self.domain = text16(value),
                3 => self.dns_computer = text16(value),
                4 => self.dns_domain = text16(value),
                7 => self.time = u64_at(value, 0),
                _ => {}
            }
            at += 4 + value.len();
        }
        self.info = info;
    }

    /// Samba always claims to be Windows 6.1 without a build number.
    pub fn is_samba(&self) -> bool {
        self.version == Some((6, 1, 0))
    }

    /// Friendly Windows name for the reported build.
    pub fn windows(&self) -> Option<&'static str> {
        let (major, _, build) = self.version?;
        (5..=10).contains(&major).then(|| windows_name(build)).flatten()
    }

    /// Write names, domain and Windows version onto the port. `product` is the name under which bugs
    /// of this service are known, `source` the protocol that told us.
    pub fn describe(&self, port: &mut Port, product: &str, source: &str) {
        port.note("computer", &self.computer);
        port.add_name(&self.dns_computer);
        if self.joined {
            let dns = self.dns_domain.to_ascii_lowercase();
            if dns.contains('.') {
                port.note("domain", format!("{dns} ({})", self.domain));
                port.set_domain(&dns);
            } else {
                port.note("domain", &self.domain);
            }
        }
        self.describe_windows(port, product, source);
    }

    /// Write only the Windows version onto the port.
    pub fn describe_windows(&self, port: &mut Port, product: &str, source: &str) {
        if let (Some(name), Some((major, minor, build))) = (self.windows(), self.version) {
            port.note("os", format!("{name} (build {build})"));
            port.os = Some(name.into());
            port.add_software(Software::new(product, format!("{major}.{minor}.{build}"), source));
        }
    }

    /// The message that finishes the login, and for Guest the key that signs everything after it.
    pub fn login(&self, who: Who) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        let flags = self.flags & WANTED;
        if who == Who::Nobody {
            return Some((authenticate(flags | ANONYMOUS, "", &[0], &[]), None));
        }
        let time = self.time.unwrap_or_else(windows_time);
        // Our half of the challenge only protects real passwords, so any 8 bytes will do.
        let blob =
            vec![].put(&[1, 1]).zeros(6).u64(time).put(b"scout\0\0\0").zeros(4).put(&self.info).zeros(4);
        let (proof, key) = ntlmv2(&EMPTY_PASSWORD, "GUEST", &self.nonce, &blob)?;
        Some((authenticate(flags, "Guest", &[0; 24], &proof.put(&blob)), Some(key)))
    }
}

/// The third and last NTLM message. Domain, workstation and encrypted key stay empty.
fn authenticate(flags: u32, user: &str, lm: &[u8], nt: &[u8]) -> Vec<u8> {
    const HEAD: usize = 72;
    let mut head = vec![].put(SIGNATURE).u32(3);
    let mut body = Vec::new();
    for field in [lm, nt, &[], &utf16(user), &[], &[]] {
        let len = field.len() as u16;
        head = head.u16(len).u16(len).u32((HEAD + body.len()) as u32);
        body.extend_from_slice(field);
    }
    head.u32(flags).put(&VERSION).put(&body)
}

/// NTLMv2 (MS-NLMP 3.3.2): the proof that we know the password, and the session key.
/// `who` is the upper-case user name followed by the domain.
fn ntlmv2(hash: &[u8], who: &str, nonce: &[u8], blob: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let md5 = MessageDigest::md5();
    let key = hmac(md5, hash, &utf16(who))?;
    let proof = hmac(md5, &key, &[nonce, blob].concat())?;
    let session = hmac(md5, &key, &proof)?;
    Some((proof, session))
}

pub fn hmac(digest: MessageDigest, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let key = PKey::hmac(key).ok()?;
    Signer::new(digest, &key).ok()?.sign_oneshot_to_vec(data).ok()
}

/// Tenths of microseconds since 1601.
fn windows_time() -> u64 {
    let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    (unix + 11_644_473_600) * 10_000_000
}

/// Wrap the first login message in SPNEGO: "I speak NTLM, and here is my greeting".
pub fn wrap_first(token: &[u8]) -> Vec<u8> {
    const SPNEGO: &[u8] = &[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
    const NTLM: &[u8] = &[0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
    let kinds = tlv(0xa0, &tlv(SEQUENCE, NTLM));
    let token = tlv(0xa2, &tlv(OCTETS, token));
    let init = tlv(0xa0, &tlv(SEQUENCE, &[kinds, token].concat()));
    tlv(0x60, &[SPNEGO, &init].concat())
}

/// Wrap the message that finishes the login.
pub fn wrap_last(token: &[u8]) -> Vec<u8> {
    tlv(0xa1, &tlv(SEQUENCE, &tlv(0xa2, &tlv(OCTETS, token))))
}

/// Desktop and server editions share build numbers, so some names cover both.
pub fn windows_name(build: u16) -> Option<&'static str> {
    Some(match build {
        2195 => "Windows 2000",
        2600 => "Windows XP",
        3790 => "Windows Server 2003",
        6000 => "Windows Vista",
        6001 => "Windows Vista SP1 / Server 2008",
        6002 | 6003 => "Windows Vista SP2 / Server 2008 SP2",
        7600 => "Windows 7 / Server 2008 R2",
        7601 => "Windows 7 SP1 / Server 2008 R2 SP1",
        9200 => "Windows 8 / Server 2012",
        9600 => "Windows 8.1 / Server 2012 R2",
        10240 => "Windows 10 1507",
        10586 => "Windows 10 1511",
        14393 => "Windows 10 1607 / Server 2016",
        15063 => "Windows 10 1703",
        16299 => "Windows 10 1709",
        17134 => "Windows 10 1803",
        17763 => "Windows 10 1809 / Server 2019",
        18362 => "Windows 10 1903",
        18363 => "Windows 10 1909",
        19041 => "Windows 10 2004",
        19042 => "Windows 10 20H2",
        19043 => "Windows 10 21H1",
        19044 => "Windows 10 21H2",
        19045 => "Windows 10 22H2",
        20348 => "Windows Server 2022",
        22000 => "Windows 11 21H2",
        22621 => "Windows 11 22H2",
        22631 => "Windows 11 23H2",
        25398 => "Windows Server 23H2",
        26100 => "Windows 11 24H2 / Server 2025",
        26200 => "Windows 11 25H2",
        22001.. => "Windows 11",
        10241..=19999 => "Windows 10",
        _ => return None,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::model::Proto;

    /// A challenge as a Windows server sends it.
    pub fn sample(flags: u32, names: &[(u16, &str)], version: (u8, u8, u16)) -> Vec<u8> {
        let mut info = Vec::new();
        for (id, text) in names {
            let text = utf16(text);
            info = info.u16(*id).u16(text.len() as u16).put(&text);
        }
        info = info.u16(7).u16(8).u64(0x01da_0000_0000_0000).u32(0);
        let target = utf16("CICADA");
        vec![]
            .put(SIGNATURE)
            .u32(2)
            .u16(target.len() as u16)
            .u16(target.len() as u16)
            .u32(56)
            .u32(flags | WANTED | 0x80_0000)
            .put(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])
            .zeros(8)
            .u16(info.len() as u16)
            .u16(info.len() as u16)
            .u32(56 + target.len() as u32)
            .put(&[version.0, version.1])
            .u16(version.2)
            .u32(0x0f00_0000)
            .put(&target)
            .put(&info)
    }

    pub const CICADA: [(u16, &str); 4] =
        [(2, "CICADA"), (1, "CICADA-DC"), (4, "cicada.htb"), (3, "CICADA-DC.cicada.htb")];

    #[test]
    fn a_domain_controller_introduces_itself() {
        let wrapped = [&b"\xa1\x82 spnego "[..], &sample(DOMAIN_MEMBER, &CICADA, (10, 0, 20348))].concat();
        let mut port = Port::new(445, Proto::Tcp);
        Challenge::find(&wrapped).unwrap().describe(&mut port, "Microsoft Windows SMB", "smb");
        assert_eq!(port.software, [Software::new("Microsoft Windows SMB", "10.0.20348", "smb")]);
        assert_eq!(port.names, ["cicada-dc.cicada.htb"]);
        assert_eq!(port.domain.as_deref(), Some("cicada.htb"));
        assert_eq!(port.os.as_deref(), Some("Windows Server 2022"));
        let notes: Vec<_> = port.notes.iter().map(|n| format!("{}: {}", n.label, n.text)).collect();
        assert_eq!(
            notes,
            ["computer: CICADA-DC", "domain: cicada.htb (CICADA)", "os: Windows Server 2022 (build 20348)"]
        );
    }

    #[test]
    fn a_computer_without_domain_reports_none() {
        let own = [(2, "DESKTOP-1"), (1, "DESKTOP-1"), (4, "DESKTOP-1"), (3, "DESKTOP-1")];
        let mut port = Port::new(445, Proto::Tcp);
        Challenge::find(&sample(0, &own, (10, 0, 19045))).unwrap().describe(&mut port, "x", "x");
        assert_eq!((port.domain, port.names.len(), port.notes.len()), (None, 0, 2));
    }

    #[test]
    fn samba_and_fake_versions_are_not_windows() {
        let samba = Challenge::find(&sample(0, &CICADA, (6, 1, 0))).unwrap();
        assert!(samba.is_samba() && samba.windows().is_none());
        let odd = Challenge::find(&sample(0, &CICADA, (255, 255, 65535))).unwrap();
        assert!(!odd.is_samba() && odd.windows().is_none());
        let mut port = Port::new(445, Proto::Tcp);
        samba.describe(&mut port, "Microsoft Windows SMB", "smb");
        odd.describe(&mut port, "Microsoft Windows SMB", "smb");
        assert_eq!((port.os, port.software.len()), (None, 0));
    }

    #[test]
    fn broken_challenges_never_panic() {
        let good = sample(DOMAIN_MEMBER, &CICADA, (10, 0, 17763));
        for cut in 0..good.len() {
            Challenge::find(&good[..cut]);
        }
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] = 0xff;
            if let Some(challenge) = Challenge::find(&bad) {
                challenge.describe(&mut Port::new(445, Proto::Tcp), "x", "x");
                challenge.login(Who::Guest).unwrap();
            }
        }
    }

    #[test]
    fn ntlmv2_matches_the_published_example() {
        // MS-NLMP 4.2.4: user "User", domain "Domain", password "Password".
        let hash =
            [0xa4, 0xf4, 0x9c, 0x40, 0x65, 0x10, 0xbd, 0xca, 0xb6, 0x82, 0x4e, 0xe7, 0xc3, 0x0f, 0xd8, 0x52];
        let nonce = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let info = vec![].u16(2).u16(12).put(&utf16("Domain")).u16(1).u16(12).put(&utf16("Server")).u32(0);
        let blob = vec![].put(&[1, 1]).zeros(14).put(&[0xaa; 8]).zeros(4).put(&info).zeros(4);
        let (proof, key) = ntlmv2(&hash, "USERDomain", &nonce, &blob).unwrap();
        assert_eq!(proof[..4], [0x68, 0xcd, 0x0a, 0xb8]);
        assert_eq!(key[..4], [0x8d, 0xe4, 0x0c, 0xca]);
    }

    #[test]
    fn logins_point_at_their_own_fields() {
        let challenge = Challenge::find(&sample(0, &CICADA, (10, 0, 17763))).unwrap();
        let (guest, key) = challenge.login(Who::Guest).unwrap();
        let field = |msg: &[u8], at| {
            part(msg, u32_at(msg, at + 4)? as usize, u16_at(msg, at)? as usize).map(<[u8]>::to_vec)
        };
        assert_eq!(field(&guest, 36), Some(utf16("Guest")));
        assert_eq!(field(&guest, 20).unwrap().len(), 16 + 28 + challenge.info.len() + 4);
        assert_eq!(key.unwrap().len(), 16);
        let (nobody, _) = challenge.login(Who::Nobody).unwrap();
        assert_eq!((field(&nobody, 12), field(&nobody, 36)), (Some(vec![0]), Some(vec![])));
        assert_eq!(u32_at(&nobody, 60).unwrap() & ANONYMOUS, ANONYMOUS);
    }
}
