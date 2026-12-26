//! PostgreSQL: how does its administrator, user postgres, log in? If without a password, the version too.
//!
//! A login starts by naming the user. The server answers with the method it wants, and there we stop,
//! unless it says that we are in already. No password is ever sent. Its error messages name a line of
//! its source code, and nmap's collection knows which versions have what on that line.

use super::dialog::{Reader, Wire, converse, distro, metasploit};
use crate::detect::fingerprints::{self, identify};
use crate::model::{Command, Issue, Port, Proto, Software};
use crate::net::{Conn, Target, printable, read_n, within};
use tokio::io::AsyncWriteExt;

/// "Can we talk TLS?" The server says S or N.
const TLS_REQUEST: &[u8] = b"\0\0\0\x08\x04\xd2\x16\x2f";
/// Protocol 3.0, user postgres, database postgres.
const LOGIN: &[u8] = b"\0\0\0\x29\0\x03\0\0user\0postgres\0database\0postgres\0\0";

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = open(target, port).await?;
    wire.send(LOGIN).await?;
    let (kind, body) = read_message(&mut wire).await?;
    let method = match (kind, Reader(&body).u32()) {
        (b'R', Some(0)) => return look_inside(&mut wire, target, port).await,
        (b'R', Some(3)) => "a password is required (plain text)".into(),
        (b'R', Some(5)) => "a password is required (md5)".into(),
        (b'R', Some(10)) => "a password is required (scram-sha-256)".into(),
        (b'R', Some(7 | 9)) => "a Kerberos or Windows login is required".into(),
        (b'E', _) => {
            let reason = read_error(&body)?;
            // pg_hba.conf lists who may log in from where.
            let closed = reason.contains("pg_hba.conf");
            if closed { "user postgres may not log in from your address".to_string() } else { reason }
        }
        _ => return None,
    };
    port.note("login", method);
    port.add_software(Software::new("PostgreSQL", "", "postgresql login"));
    let version = guess_version(target).await?;
    port.add_software(Software::new("PostgreSQL", version, "error message"));
    Some(())
}

/// "8.3.0 - 8.3.7", from the way it complains about a protocol that does not exist.
async fn guess_version(target: &Target) -> Option<String> {
    let probe = fingerprints::nmap().probe("SMBProgNeg", Proto::Tcp)?;
    let answer = target.ask(&probe.payload).await.ok()?;
    let hit = identify(probe.name, Proto::Tcp, &answer).filter(|hit| hit.service == "postgresql")?;
    Some(hit.version).filter(|version| !version.is_empty())
}

/// Connect, with TLS if the server offers it, like every PostgreSQL program does.
async fn open(target: &Target, port: &mut Port) -> Option<Wire> {
    let mut tcp = target.connect().await.ok()?;
    within(target.timeout, tcp.write_all(TLS_REQUEST)).await.ok()?;
    match read_n(&mut tcp, 1, target.timeout).await.ok()?[..] {
        [b'N'] => Some(Wire::over(Conn::Plain(tcp), target)),
        [b'S'] => {
            // Very old servers fail at this, but they accept logins in the clear too.
            let Ok((conn, tls)) = target.start_tls(tcp).await else { return Wire::open(target, false).await };
            tls.names.iter().for_each(|name| port.add_name(name));
            Some(Wire::over(conn, target))
        }
        _ => None,
    }
}

/// We are in. The server lists its settings until it is ready for questions, which we do not ask.
async fn look_inside(wire: &mut Wire, target: &Target, port: &mut Port) -> Option<()> {
    let mut version = String::new();
    let mut admin = false;
    loop {
        let (kind, body) = read_message(wire).await?;
        match kind {
            b'S' => {
                let mut r = Reader(&body);
                match (r.until_zero()?, r.until_zero()?) {
                    (b"server_version", value) => version = printable(value, 80),
                    (b"is_superuser", value) => admin = value == b"on",
                    _ => {}
                }
            }
            b'E' => {
                let reason = read_error(&body)?;
                port.add_software(Software::new("PostgreSQL", version, "postgresql login"));
                port.hot("login", format!("no password is asked for, but user postgres fails: {reason}"));
                return None;
            }
            b'Z' => break,
            _ => {}
        }
    }
    wire.send(b"X\0\0\0\x04").await; // goodbye
    if port.os.is_none() {
        port.os = distro(&version);
    }
    port.add_software(Software::new("PostgreSQL", version, "postgresql login"));
    port.issue(open_issue(target, admin));
    Some(())
}

fn open_issue(target: &Target, admin: bool) -> Issue {
    let mut commands = vec![Command::new(
        format!("psql -h {} -p {} -U postgres", target.ip, target.port),
        r"opens a prompt. Type: \l to list databases, \c NAME to open one, \dt to list its tables",
    )];
    if admin {
        commands.push(Command::new(
            metasploit("exploit/multi/postgres/postgres_copy_from_program_cmd_exec", target, "check"),
            "tests if you can run commands. If so, set LHOST to your own IP and type run",
        ));
    }
    let (score, power) = match admin {
        true => (95, "The account is an administrator, which can also run commands on the machine."),
        false => (88, "The account is not an administrator, so some data may stay hidden."),
    };
    Issue {
        id: "postgres-no-password".into(),
        title: "PostgreSQL lets user postgres in without a password".into(),
        what: format!("Anyone can read and change the databases. {power}"),
        score,
        commands,
    }
}

/// Messages are a letter, a length that counts itself, and a body.
async fn read_message(wire: &mut Wire) -> Option<(u8, Vec<u8>)> {
    let header = wire.read(5).await?;
    let mut r = Reader(&header);
    let kind = r.u8()?;
    let body = wire.read(r.u32()?.checked_sub(4)? as usize).await?;
    Some((kind, body))
}

/// The text of an error, whose fields are a letter and a zero-terminated value.
fn read_error(body: &[u8]) -> Option<String> {
    let mut r = Reader(body);
    while r.u8()? != b'M' {
        r.until_zero()?;
    }
    Some(printable(r.until_zero()?, 150))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        [&[kind][..], &(body.len() as u32 + 4).to_be_bytes(), body].concat()
    }

    /// A server without TLS that gives `answer` to our login.
    fn server(request: &[u8], answer: Vec<u8>) -> Vec<u8> {
        match request {
            TLS_REQUEST => b"N".to_vec(),
            LOGIN => answer,
            _ => vec![],
        }
    }

    fn welcome(superuser: &str) -> Vec<u8> {
        let setting = |name: &str, value: &str| message(b'S', format!("{name}\0{value}\0").as_bytes());
        [
            message(b'R', &[0; 4]),
            setting("in_hot_standby", "off"),
            setting("server_version", "14.11 (Ubuntu 14.11-0ubuntu0.22.04.1)"),
            setting("is_superuser", superuser),
            message(b'K', &[0; 8]),
            message(b'Z', b"I"),
        ]
        .concat()
    }

    #[tokio::test]
    async fn a_server_that_trusts_everyone_is_reported() {
        let target = serve(b"", |r| server(r, welcome("on"))).await;
        let port = learn(&target, check).await;
        assert_eq!(port.software[0].label(), "PostgreSQL 14.11 (Ubuntu 14.11-0ubuntu0.22.04.1)");
        assert_eq!(port.os.as_deref(), Some("Ubuntu 22.04"));
        assert_eq!((port.issues[0].score, port.issues[0].commands.len()), (95, 2));
        assert_eq!(
            port.issues[0].commands[0].run,
            format!("psql -h 127.0.0.1 -p {} -U postgres", target.port)
        );

        let port = learn(&serve(b"", |r| server(r, welcome("off"))).await, check).await;
        assert_eq!((port.issues[0].score, port.issues[0].commands.len()), (88, 1));
    }

    #[tokio::test]
    async fn broken_tls_is_no_obstacle() {
        let ancient: Reply = |request| match request {
            TLS_REQUEST => b"S".to_vec(),
            // A greeting (type 22) gets the alert "handshake failure".
            [22, ..] => b"\x15\x03\x01\0\x02\x02\x28".to_vec(),
            _ => server(request, welcome("on")),
        };
        assert_eq!(learn(&serve(b"", ancient).await, check).await.issues[0].score, 95);
    }

    #[tokio::test]
    async fn other_answers_are_explained() {
        let cases: [(Reply, &str); 5] = [
            (|r| server(r, message(b'R', b"\0\0\0\x05salt")), "(md5)"),
            (|r| server(r, message(b'R', b"\0\0\0\x0aSCRAM-SHA-256\0\0")), "(scram-sha-256)"),
            (|r| server(r, message(b'E', b"SFATAL\0C28000\0Mno pg_hba.conf entry\0\0")), "may not log in"),
            (|r| server(r, message(b'E', b"SFATAL\0C57P03\0Mstarting up\0\0")), "starting up"),
            (
                |r| {
                    let error = message(b'E', b"C28000\0Mrole \"postgres\" does not exist\0\0");
                    server(r, [message(b'R', &[0; 4]), error].concat())
                },
                "no password is asked for, but user postgres fails: role \"postgres\" does not exist",
            ),
        ];
        for (reply, expected) in cases {
            let port = learn(&serve(b"", reply).await, check).await;
            assert!(port.issues.is_empty());
            assert_eq!(port.software[0].label(), "PostgreSQL");
            assert!(port.notes[0].text.contains(expected), "{port:?}");
        }
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        torment(b"", |r| server(r, welcome("on")), check).await;
    }
}
