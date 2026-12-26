//! Microsoft SQL Server (TCP 1433) and its guide to the databases on a machine (UDP 1434).
//!
//! The first message of every connection makes the server tell its exact version, before any login.
//! The guide lists every database server on the machine and the port it listens on.
//!
//! Versions are written as "2019 (15.0.2000)": first the year, which is what people and exploit
//! titles use, then the exact build in brackets.

use super::wire::part;
use crate::model::{Port, Proto, Software};
use crate::net::{Target, clip, printable, read_n, within};
use tokio::io::AsyncWriteExt;

const PRODUCT: &str = "Microsoft SQL Server";

/// "Hello, I am version 8.0.341 and would like to talk to the instance MSSQLServer."
const HELLO: &[u8] = b"\x12\x01\0\x34\0\0\0\0\
    \0\0\x15\0\x06\x01\0\x1b\0\x01\x02\0\x1c\0\x0c\x03\0\x28\0\x04\xff\
    \x08\0\x01\x55\0\0\0MSSQLServer\0H\x0f\0\0";

pub async fn check(target: &Target, port: &mut Port) {
    if let Some(version) = ask_version(target, port.tls).await {
        port.add_software(Software::new(PRODUCT, version, "mssql"));
    }
}

async fn ask_version(target: &Target, tls: bool) -> Option<String> {
    const HEAD: usize = 8;
    const LONGEST: usize = 4096;
    const ANSWER: u8 = 4;
    let mut conn = target.open(tls).await.ok()?;
    within(target.timeout, conn.write_all(HELLO)).await.ok()?;
    let head: [u8; HEAD] = read_n(&mut conn, HEAD, target.timeout).await.ok()?.try_into().ok()?;
    if head[0] != ANSWER {
        return None;
    }
    let len = u16::from_be_bytes([head[2], head[3]]) as usize;
    let len = len.checked_sub(HEAD).filter(|_| len <= LONGEST)?;
    read_version(&read_n(&mut conn, len, target.timeout).await.ok()?)
}

/// The answer starts with a list of what is in it: kind, position and length of each item.
fn read_version(answer: &[u8]) -> Option<String> {
    const VERSION: u8 = 0;
    const END: u8 = 0xff;
    let item = answer.as_chunks::<5>().0.iter().take_while(|i| i[0] != END).find(|i| i[0] == VERSION)?;
    let at = u16::from_be_bytes([item[1], item[2]]) as usize;
    let [major, minor, build @ ..] = part(answer, at, 4)?.first_chunk::<4>()?;
    Some(name_version(&format!("{major}.{minor}.{}", u16::from_be_bytes(*build))))
}

/// "15.0.2000" is better known as SQL Server 2019.
fn name_version(number: &str) -> String {
    const YEARS: [(&str, &str); 11] = [
        ("8.", "2000"),
        ("9.", "2005"),
        ("10.5", "2008 R2"),
        ("10.", "2008"),
        ("11.", "2012"),
        ("12.", "2014"),
        ("13.", "2016"),
        ("14.", "2017"),
        ("15.", "2019"),
        ("16.", "2022"),
        ("17.", "2025"),
    ];
    match YEARS.iter().find(|(start, _)| number.starts_with(start)) {
        Some((_, year)) => format!("{year} ({number})"),
        None => number.into(),
    }
}

pub async fn probe(target: &Target) -> Option<Port> {
    const LIST_EVERYTHING: &[u8] = &[3];
    let mut port = Port::new(target.port, Proto::Udp);
    read_list(&target.ask_udp(LIST_EVERYTHING).await.ok()?, &mut port)?;
    Some(port)
}

/// "ServerName;DB01;InstanceName;SQLEXPRESS;IsClustered;No;Version;15.0.2000.5;tcp;49721;;", once for
/// every database server on the machine. `None` if this is something else.
fn read_list(answer: &[u8], port: &mut Port) -> Option<()> {
    const MOST: usize = 20;
    let text = printable(answer.strip_prefix(&[5])?.get(2..)?, 8000);
    for instance in text.split(";;").take(MOST) {
        let words: Vec<&str> = instance.split(';').collect();
        let get = |key| words.as_chunks().0.iter().find(|[k, _]| *k == key).map(|[_, value]| clip(value, 60));
        let Some(name) = get("InstanceName") else { continue };
        port.service = "mssql-browser".into();
        port.note("computer", get("ServerName").unwrap_or_default());
        let place = get("tcp").map(|number| format!(" on TCP port {number}")).unwrap_or_default();
        port.note("instance", name + &place);
        let version = get("Version").unwrap_or_default();
        port.add_software(Software::new(PRODUCT, name_version(&version), "mssql-browser"));
    }
    (!port.service.is_empty()).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::{TcpListener, UdpSocket};

    const WAIT: Duration = Duration::from_secs(1);

    /// The answer of a real SQL Server 2008 R2, from nmap's collection.
    const REAL: &[u8] = b"\x04\x01\0\x25\0\0\x01\0\
        \0\0\x15\0\x06\x01\0\x1b\0\x01\x02\0\x1c\0\x01\x03\0\x1d\0\0\xff\x0a\x32\x06\x40\0\0\x01\0";

    #[tokio::test]
    async fn the_server_tells_its_version() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = async {
            let (mut client, _) = listener.accept().await.unwrap();
            assert_eq!(read_n(&mut client, HELLO[3] as usize, WAIT).await.unwrap(), HELLO);
            client.write_all(REAL).await.unwrap();
        };
        let mut port = Port::new(addr.port(), Proto::Tcp);
        let target = Target::new(addr.ip(), addr.port(), WAIT);
        tokio::join!(check(&target, &mut port), server);
        assert_eq!(port.software, [Software::new(PRODUCT, "2008 R2 (10.50.1600)", "mssql")]);
    }

    #[tokio::test]
    async fn an_echo_is_not_a_database() {
        use crate::checks::dialog::mock::{learn, serve};
        let port = learn(&serve(b"", |request| request.to_vec()).await, check).await;
        assert!(port.software.is_empty());
    }

    #[test]
    fn broken_versions_are_ignored() {
        for cut in 8..32 {
            assert_eq!(read_version(&REAL[8..cut]), None);
        }
        assert_eq!(read_version(b"\0\xff\xff\0\x06\xff"), None);
        assert_eq!(read_version(b"\xff\0\0\0\0\0\0\x05\0\x06"), None, "nothing counts after the end");
        assert_eq!(name_version("99.1.2"), "99.1.2");
    }

    #[tokio::test]
    async fn the_guide_lists_every_instance() {
        const LIST: &str = "ServerName;DB01;InstanceName;MSSQLSERVER;IsClustered;No;Version;15.0.2000.5;tcp;1433;;\
            ServerName;DB01;InstanceName;OLD;IsClustered;No;Version;9.00.1399.06;np;\\\\DB01\\pipe\\x;;";
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let target = Target::new(addr.ip(), addr.port(), WAIT);
        let mock = async {
            let mut question = [0; 9];
            let (len, peer) = server.recv_from(&mut question).await.unwrap();
            assert_eq!(question[..len], [3]);
            let answer = [&[5][..], &(LIST.len() as u16).to_le_bytes(), LIST.as_bytes()].concat();
            server.send_to(&answer, peer).await.unwrap();
        };
        let (port, ()) = tokio::join!(probe(&target), mock);
        let port = port.unwrap();
        let notes: Vec<_> = port.notes.iter().map(|n| format!("{}: {}", n.label, n.text)).collect();
        assert_eq!(notes, ["computer: DB01", "instance: MSSQLSERVER on TCP port 1433", "instance: OLD"]);
        let versions: Vec<_> = port.software.iter().map(|s| s.version.as_str()).collect();
        assert_eq!(versions, ["2019 (15.0.2000.5)", "2005 (9.00.1399.06)"]);
    }

    #[test]
    fn other_answers_are_not_a_list() {
        for bad in [
            &b""[..],
            b"\x05",
            b"\x05\0\0",
            b"\x05\0\0;;;InstanceName;;",
            b"\x04\0\0InstanceName;A;;",
            &[0xff; 99],
        ] {
            assert!(read_list(bad, &mut Port::new(1434, Proto::Udp)).is_none(), "{bad:?}");
        }
    }
}
