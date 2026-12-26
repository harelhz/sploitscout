//! VNC (remote desktop): does it want a password?
//!
//! Both sides name a protocol version, then the server lists the kinds of login it accepts. When "None"
//! is one of them we choose it, and hang up as soon as the server agrees. Going further would make us a
//! viewer, and some servers (x11vnc) shut down when their first viewer leaves.

use super::dialog::{Reader, Wire, converse, nmap};
use crate::model::{Command, Issue, Port};
use crate::net::{Target, printable};

const NONE: u8 = 1;
const VNC_PASSWORD: u8 = 2;
const TIGHT: u8 = 16;
const ULTRA: u8 = 17;
const TLS: u8 = 18;
const VENCRYPT: u8 = 19;
const APPLE: u8 = 30;

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    let minor = read_version(&wire.read(12).await?)?;
    wire.send(format!("RFB 003.00{minor}\n").as_bytes()).await?;

    // Up to version 3.6 the server picks one kind of login, later it offers a list.
    let kinds = if minor == 3 {
        vec![Reader(&wire.read(4).await?).u32()?.try_into().ok()?]
    } else {
        let count = Reader(&wire.read(1).await?).u8()?;
        wire.read(count.into()).await?
    };
    if kinds.contains(&APPLE) && port.os.is_none() {
        port.os = Some("macOS".into());
    }
    if let [] | [0] = kinds[..] {
        let length = Reader(&wire.read(4).await?).u32()?;
        let reason = wire.read(length as usize).await?;
        port.note("access", format!("refused: {}", printable(&reason, 150)));
    } else if kinds.contains(&NONE) {
        match is_let_in(&mut wire, minor).await? {
            true => port.issue(open_issue(target)),
            false => port.hot("login", "no password is asked for, but the server still refused us"),
        }
    } else if kinds.contains(&VNC_PASSWORD) {
        port.note("login", "a password is required (only its first 8 characters count)");
    } else {
        let wants_password = match kinds.contains(&VENCRYPT) {
            true => vencrypt_wants_password(&mut wire).await,
            // These only say it after steps that we do not take.
            false => (!kinds.iter().any(|kind| [TIGHT, ULTRA, TLS].contains(kind))).then_some(true),
        };
        match wants_password {
            Some(true) => port.note("login", "a password is required"),
            Some(false) => port.issue(open_issue(target)),
            None => {
                let ask = nmap(target, "vnc-info");
                port.note("login", format!("it is not clear if it wants a password. This may tell: {ask}"));
            }
        }
    }
    Some(())
}

/// VeNCrypt is about to encrypt the connection. Before it does, it lists which logins will follow.
async fn vencrypt_wants_password(wire: &mut Wire) -> Option<bool> {
    const VERSION: [u8; 2] = [0, 2];
    // Kinds of encryption after which nobody has to log in.
    const TLS_NONE: [u8; 4] = [0, 0, 1, 1];
    const X509_NONE: [u8; 4] = [0, 0, 1, 4];
    wire.send(&[VENCRYPT]).await?;
    wire.read(2).await?; // the newest version it knows
    wire.send(&VERSION).await?;
    let is_agreed = wire.read(1).await? == [0];
    let count = Reader(&wire.read(1).await?).u8().filter(|n| is_agreed && *n > 0)?;
    let logins = wire.read(4 * usize::from(count)).await?;
    Some(!logins.as_chunks().0.iter().any(|login| [TLS_NONE, X509_NONE].contains(login)))
}

/// The minor version to speak, 3, 7 or 8, given a greeting like "RFB 003.008\n".
fn read_version(greeting: &[u8]) -> Option<u8> {
    let text = std::str::from_utf8(greeting).ok()?;
    let (major, minor) = text.strip_prefix("RFB ")?.trim_end().split_once('.')?;
    match (major.parse::<u16>().ok()?, minor.parse::<u16>().ok()?) {
        (3, ..7) => Some(3),
        (3, 7) => Some(7),
        // Apple says 3.889 and RealVNC 4.1 or 5.0, but they all speak 3.8.
        (3.., _) => Some(8),
        _ => None,
    }
}

/// Choose the login of kind "None". Only version 3.8 answers that choice.
async fn is_let_in(wire: &mut Wire, minor: u8) -> Option<bool> {
    if minor > 3 {
        wire.send(&[NONE]).await?;
    }
    if minor < 8 {
        return Some(true);
    }
    Some(Reader(&wire.read(4).await?).u32()? == 0)
}

fn open_issue(target: &Target) -> Issue {
    Issue {
        id: "vnc-no-password".into(),
        title: "VNC needs no password".into(),
        what: "Anyone can watch this screen and use its mouse and keyboard, as if sitting in front of it."
            .into(),
        score: 90,
        commands: vec![Command::new(
            format!("vncviewer {}::{}", target.url_host(), target.port),
            "opens the desktop in a window",
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    const GREETING: &[u8] = b"RFB 003.008\n";

    /// Agrees to a visit without a password. Anything after that would be the start of a desktop.
    fn open_server(request: &[u8]) -> Vec<u8> {
        match request {
            b"RFB 003.008\n" => b"\x01\x01".to_vec(),
            b"\x01" => vec![0; 4],
            _ => vec![],
        }
    }

    /// Encrypts first. `logins` is the list that comes after that.
    fn encrypted_server(request: &[u8], logins: &[u8]) -> Vec<u8> {
        match request {
            b"RFB 003.008\n" => b"\x02\x12\x13".to_vec(),
            [VENCRYPT] => vec![0, 2],
            [0, 2] => [&[0, logins.len() as u8 / 4], logins].concat(),
            _ => vec![],
        }
    }

    #[tokio::test]
    async fn an_open_desktop_is_reported() {
        let cases: [(&[u8], Reply); 4] = [
            (GREETING, open_server),
            (GREETING, |r| encrypted_server(r, &[0, 0, 1, 2, 0, 0, 1, 1])),
            (b"RFB 003.007\n", |r| if r.len() > 1 { b"\x02\x02\x01".to_vec() } else { vec![] }),
            (b"RFB 003.003\n", |r| if r.len() > 1 { b"\0\0\0\x01".to_vec() } else { vec![] }),
        ];
        for (greeting, reply) in cases {
            let target = serve(greeting, reply).await;
            let port = learn(&target, check).await;
            assert_eq!(port.issues[0].score, 90);
            assert_eq!(port.issues[0].commands[0].run, format!("vncviewer 127.0.0.1::{}", target.port));
        }
    }

    /// x11vnc shuts down when its first viewer leaves, and asking for the desktop makes us a viewer.
    #[tokio::test]
    async fn never_becomes_a_viewer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let wait = std::time::Duration::from_secs(1);
        let target = Target::new(addr.ip(), addr.port(), wait);
        let server = async {
            use tokio::io::AsyncWriteExt;
            let (mut client, _) = listener.accept().await.unwrap();
            client.write_all(GREETING).await.unwrap();
            assert_eq!(crate::net::read_n(&mut client, 12, wait).await.unwrap(), GREETING);
            client.write_all(b"\x01\x01").await.unwrap();
            assert_eq!(crate::net::read_n(&mut client, 1, wait).await.unwrap(), [NONE]);
            client.write_all(&[0; 4]).await.unwrap();
            crate::net::read_some(&mut client, 100, wait, wait).await
        };
        let (port, extra) = tokio::join!(learn(&target, check), server);
        assert_eq!((port.issues.len(), extra.len()), (1, 0));
    }

    #[tokio::test]
    async fn closed_desktops_are_explained() {
        let cases: [(&[u8], Reply, &str); 7] = [
            (GREETING, |_| b"\x01\x02".to_vec(), "first 8 characters"),
            (b"RFB 003.003\n", |_| b"\0\0\0\x02".to_vec(), "first 8 characters"),
            (GREETING, |_| b"\x01\x05".to_vec(), "a password is required"),
            (GREETING, |r| encrypted_server(r, &[0, 0, 1, 2]), "a password is required"),
            (GREETING, |r| encrypted_server(r, &[]), "it is not clear"),
            (GREETING, |_| b"\0\0\0\0\x1aToo many security failures".to_vec(), "Too many security failures"),
            (
                GREETING,
                |r| if r.len() > 1 { b"\x01\x01".to_vec() } else { b"\0\0\0\x01".to_vec() },
                "still refused us",
            ),
        ];
        for (greeting, reply, expected) in cases {
            let port = learn(&serve(greeting, reply).await, check).await;
            assert!(port.issues.is_empty());
            assert!(port.notes[0].text.contains(expected), "{port:?}");
        }
        let port = learn(&serve(b"RFB 003.889\n", |_| b"\x03\x1e\x21\x24".to_vec()).await, check).await;
        assert_eq!(port.os.as_deref(), Some("macOS"));
    }

    #[test]
    fn versions_are_understood() {
        let cases: [(&[u8], Option<u8>); 6] = [
            (b"RFB 003.005\n", Some(3)),
            (b"RFB 005.000\n", Some(8)),
            (b"RFB 000.000\n", None),
            (b"RFB 003.\xff08\n", None),
            (b"RFB 999999.0", None),
            (b"", None),
        ];
        for (greeting, minor) in cases {
            assert_eq!(read_version(greeting), minor);
        }
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        torment(GREETING, open_server, check).await;
    }
}
