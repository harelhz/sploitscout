//! Remote desktop (RDP, port 3389).
//!
//! Learns whether anyone can open the login screen or a password is needed first ("Network Level
//! Authentication", NLA), and who the machine is. With NLA a login starts right away, and the server
//! answers its first message with computer name, domain and exact Windows version. Without NLA the
//! certificate still has a name on it. The login is never finished.

use super::ber::{INTEGER, OCTETS, SEQUENCE, tlv};
use super::ntlm::{self, Challenge};
use super::wire::{Put, part, u32_at};
use crate::model::Port;
use crate::net::{Conn, QUIET, Target, printable, read_n, read_some, within};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

// Kinds of security.
const OLD: u32 = 0;
const TLS: u32 = 1;
const NLA: u32 = 2;

// Reasons to refuse an offer.
const NO_TLS: u32 = 2;
const NO_CERTIFICATE: u32 = 3;
const NEEDS_NLA: u32 = 5;

const OPEN: &str = "anyone can open the login screen, which may show user names (NLA is not required)";
const CLOSED: &str =
    "you need a user name and password before you even see the login screen (NLA is required)";
/// Without an account, this bug cannot be reached behind NLA.
const BLUEKEEP: &str = "CVE-2019-0708";

/// What a server makes of our offer (MS-RDPBCGR 2.2.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reply {
    /// The kind of security it picked.
    Chose(u32),
    /// Why it wants none of them.
    Refused(u32),
}
use Reply::{Chose, Refused};

/// A server that has answered our offer.
struct Server {
    tcp: TcpStream,
    reply: Reply,
    /// Real Windows, not a Linux desktop that claims to be one.
    windows: bool,
}

pub async fn check(target: &Target, port: &mut Port) {
    // Every step has its own time limit. This one is for servers that answer everything slowly.
    let _ = timeout(Duration::from_secs(10), talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let server = offer(target, TLS | NLA).await?;
    let mut reply = server.reply;
    if reply == Chose(TLS) || reply == Chose(NLA) {
        introduce(target, server, port).await;
    }
    if reply == Chose(NLA) {
        // It likes to have the password first. Does it insist on that?
        reply = offer(target, TLS).await?.reply;
    }
    match reply {
        Refused(NEEDS_NLA) => {
            port.note("login", CLOSED);
            port.settled.push(BLUEKEEP);
        }
        Chose(OLD | TLS) | Refused(NO_TLS | NO_CERTIFICATE) => port.hot("login", OPEN),
        _ => {}
    }
    Some(())
}

/// Connect and offer these kinds of security.
async fn offer(target: &Target, kinds: u32) -> Option<Server> {
    const LONGEST: usize = 256;
    let mut tcp = target.connect().await.ok()?;
    let request = vec![3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0].u32(kinds);
    within(target.timeout, tcp.write_all(&request)).await.ok()?;
    let head: [u8; 4] = read_n(&mut tcp, 4, target.timeout).await.ok()?.try_into().ok()?;
    let [3, 0, len @ ..] = head else { return None };
    let len = (u16::from_be_bytes(len) as usize).checked_sub(4).filter(|len| *len <= LONGEST)?;
    let (reply, windows) = read_reply(&read_n(&mut tcp, len, target.timeout).await.ok()?)?;
    Some(Server { tcp, reply, windows })
}

/// Gives the reply, and whether it comes from a real Windows.
fn read_reply(data: &[u8]) -> Option<(Reply, bool)> {
    const CONFIRM: u8 = 0xd0;
    if *data.get(1)? != CONFIRM {
        return None;
    }
    // Windows always puts this number here. GNOME and KDE put 0, but later claim to be Windows too.
    let windows = part(data, 4, 2)? == [0x12, 0x34];
    let reply = match data.get(7) {
        Some(2) => Chose(u32_at(data, 11)?),
        Some(3) => Refused(u32_at(data, 11)?),
        Some(_) => return None,
        None => Chose(OLD), // Windows XP does not understand the offer
    };
    Some((reply, windows))
}

/// Learn who the machine is from its certificate, and with NLA from the start of a login.
async fn introduce(target: &Target, server: Server, port: &mut Port) -> Option<()> {
    let (mut conn, tls) = target.start_tls(server.tcp).await.ok()?;
    // Windows makes its own certificate and writes its name on it: "DC01.cicada.htb" or "DESKTOP-1".
    let name = printable(tls.subject.as_bytes(), 100);
    port.add_name(&name);
    let nla = server.reply == Chose(NLA);
    let challenge = if nla { start_login(&mut conn, target.timeout).await } else { None };
    if let Some(mut challenge) = challenge {
        challenge.version = challenge.version.filter(|_| server.windows);
        challenge.describe(port, "Microsoft RDP", "rdp");
    } else if is_computer_name(&name) {
        port.note("computer", name);
    }
    Some(())
}

/// One short word, not "GNOME Remote Desktop".
fn is_computer_name(name: &str) -> bool {
    (1..=15).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

/// Send our NTLM greeting and read the challenge. Both travel in a CredSSP envelope (MS-CSSP 2.2.1),
/// which holds its version and a list of login messages.
async fn start_login(tls: &mut Conn, wait: Duration) -> Option<Challenge> {
    let version = tlv(0xa0, &tlv(INTEGER, &[6]));
    let message = tlv(SEQUENCE, &tlv(0xa0, &tlv(OCTETS, &ntlm::negotiate(ntlm::SEALED))));
    let envelope = tlv(SEQUENCE, &[version, tlv(0xa1, &tlv(SEQUENCE, &message))].concat());
    within(wait, tls.write_all(&envelope)).await.ok()?;
    Challenge::find(&read_some(tls, 8192, wait, QUIET).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::ntlm::tests::{CICADA, sample};
    use crate::model::{Proto, Software};
    use openssl::asn1::Asn1Time;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::ssl::{Ssl, SslContext, SslMethod, SslVersion};
    use openssl::x509::{X509, X509Name};
    use std::pin::Pin;
    use tokio::net::TcpListener;
    use tokio_openssl::SslStream;

    const WAIT: Duration = Duration::from_millis(500);
    const WINDOWS: [u8; 2] = [0x12, 0x34];
    const LINUX: [u8; 2] = [0, 0];

    /// The first answer of a server. The bytes are those of a real Windows, from nmap's collection.
    fn answer(system: [u8; 2], reply: Reply) -> Vec<u8> {
        let (kind, value) = match reply {
            Chose(value) => (2, value),
            Refused(value) => (3, value),
        };
        vec![3, 0, 0, 19, 14, 0xd0, 0, 0].put(&system).put(&[0, kind, 0x1f, 8, 0]).u32(value)
    }

    /// A certificate that a server made for itself, and TLS no newer than Windows 7 speaks.
    fn tls_server(name: &str) -> SslContext {
        let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&curve).unwrap()).unwrap();
        let mut subject = X509Name::builder().unwrap();
        subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
        let mut certificate = X509::builder().unwrap();
        certificate.set_subject_name(&subject.build()).unwrap();
        certificate.set_pubkey(&key).unwrap();
        certificate.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        certificate.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        certificate.sign(&key, MessageDigest::sha256()).unwrap();
        let mut context = SslContext::builder(SslMethod::tls_server()).unwrap();
        context.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
        context.set_max_proto_version(Some(SslVersion::TLS1)).unwrap();
        context.set_certificate(&certificate.build()).unwrap();
        context.set_private_key(&key).unwrap();
        context.build()
    }

    /// Check a server that has `name` on its certificate and gives `answer` to an offer.
    async fn scan(name: &str, answer: impl Fn(u32) -> Vec<u8> + Send + 'static) -> Port {
        /// The same as nmap and Metasploit send, apart from the version number (6).
        const ENVELOPE: &[u8] = b"\x30\x37\xa0\x03\x02\x01\x06\xa1\x30\x30\x2e\x30\x2c\xa0\x2a\x04\x28";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let context = tls_server(name);
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let offer = read_n(&mut client, 19, WAIT).await.unwrap();
                let first = answer(u32_at(&offer, 15).unwrap());
                client.write_all(&first).await.unwrap();
                let reply = first.get(4..).and_then(read_reply);
                let Some((Chose(kind @ (TLS | NLA)), _)) = reply else { continue };
                let mut tls = SslStream::new(Ssl::new(&context).unwrap(), client).unwrap();
                Pin::new(&mut tls).accept().await.unwrap();
                if kind == NLA {
                    let login = read_n(&mut tls, ENVELOPE.len() + 40, WAIT).await.unwrap();
                    assert!(login.starts_with(ENVELOPE) && login[17..].starts_with(b"NTLMSSP\0\x01"));
                    assert_eq!(u32_at(&login, 29), Some(0xe208_8235), "what nmap and impacket both ask for");
                    // Windows may send the first byte alone, as a defence against an old attack on TLS.
                    let challenge =
                        [b"\x30 envelope ", &sample(0x1_0000, &CICADA, (10, 0, 17763))[..]].concat();
                    tls.write_all(&challenge[..1]).await.unwrap();
                    tls.write_all(&challenge[1..]).await.unwrap();
                    read_some(&mut tls, 1, WAIT, WAIT).await;
                }
            }
        });
        let mut port = Port::new(addr.port(), Proto::Tcp);
        check(&Target::new(addr.ip(), addr.port(), WAIT), &mut port).await;
        port
    }

    fn notes(port: &Port) -> Vec<String> {
        port.notes.iter().map(|n| format!("{}: {}", n.label, n.text)).collect()
    }

    #[tokio::test]
    async fn windows_introduces_itself_before_the_login() {
        let strict = |offer| answer(WINDOWS, if offer & NLA != 0 { Chose(NLA) } else { Refused(NEEDS_NLA) });
        let port = scan("CICADA-DC.cicada.htb", strict).await;
        assert_eq!(port.software, [Software::new("Microsoft RDP", "10.0.17763", "rdp")]);
        assert_eq!(port.os.as_deref(), Some("Windows 10 1809 / Server 2019"));
        assert_eq!(
            (port.domain.as_deref(), &port.names[..]),
            (Some("cicada.htb"), &["cicada-dc.cicada.htb".into()][..])
        );
        assert_eq!(
            notes(&port),
            [
                "computer: CICADA-DC",
                "domain: cicada.htb (CICADA)",
                "os: Windows 10 1809 / Server 2019 (build 17763)",
                "login: you need a user name and password before you even see the login screen (NLA is required)",
            ]
        );
        assert!(port.notes.iter().all(|n| !n.hot));

        let relaxed = |offer| answer(WINDOWS, Chose(if offer & NLA != 0 { NLA } else { TLS }));
        let port = scan("CICADA-DC.cicada.htb", relaxed).await;
        assert_eq!((port.notes.len(), port.notes[3].text.as_str(), port.notes[3].hot), (4, OPEN, true));
    }

    #[tokio::test]
    async fn linux_desktops_are_not_taken_for_windows() {
        let port = scan("GNOME", |_| answer(LINUX, Chose(NLA))).await;
        assert_eq!((port.os.as_deref(), port.software.len()), (None, 0));
        assert_eq!(notes(&port), ["computer: CICADA-DC", "domain: cicada.htb (CICADA)"]);
    }

    #[tokio::test]
    async fn without_nla_the_certificate_has_the_name() {
        let port = scan("OFFICE-PC", |_| answer(WINDOWS, Chose(TLS))).await;
        assert_eq!(notes(&port), ["computer: OFFICE-PC".to_string(), format!("login: {OPEN}")]);
        let port = scan("xrdp self signed", |_| answer(LINUX, Chose(TLS))).await;
        assert_eq!(notes(&port), [format!("login: {OPEN}")]);
    }

    #[tokio::test]
    async fn old_servers_know_no_nla() {
        let xp = |_| vec![3, 0, 0, 11, 6, 0xd0, 0, 0, 0x12, 0x34, 0];
        assert_eq!(notes(&scan("x y", xp).await), [format!("login: {OPEN}")]);
        let without_tls = |_| answer(WINDOWS, Refused(NO_CERTIFICATE));
        assert_eq!(notes(&scan("x y", without_tls).await), [format!("login: {OPEN}")]);
    }

    #[tokio::test]
    async fn anything_else_leaves_the_port_alone() {
        let good = answer(WINDOWS, Chose(NLA));
        for cut in 4..good.len() {
            read_reply(&good[4..cut]);
        }
        for bad in [
            &b"HTTP/1.1 400 Bad Request\r\n\r\n"[..],
            b"\x03\0\xff\xff",
            b"\x03\0\0\0",
            b"\x03\0\0\x05\x01",
            b"",
        ] {
            let port = scan("x y", move |_| bad.to_vec()).await;
            assert_eq!(port, Port::new(port.number, Proto::Tcp), "{bad:?}");
        }
        assert_eq!(read_reply(&answer(WINDOWS, Chose(NLA))[5..]), None);
    }
}
