//! TFTP (UDP 69): asks for a file that does not exist. An error reply proves the service is there,
//! and TFTP has no passwords. Nothing is uploaded.

use super::talk::random_name;
use crate::model::{Command, Issue, Port, Proto};
use crate::net::{Target, printable};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

pub async fn probe(target: &Target) -> Option<Port> {
    let request = format!("\0\x01{}.txt\0octet\0", random_name());
    let reply = ask(target, request.as_bytes()).await?;
    let mut port = Port::new(target.port, Proto::Udp);
    port.service = "tftp".into();
    match reply.as_slice() {
        // An error: its number, then a text that may show where the files are kept.
        [0, 5, _, _, text @ ..] => port.note("answer", printable(text, 150)),
        // The start of a file, whatever name we ask for.
        [0, 3, _, _, ..] => {}
        _ => return None,
    }
    port.issue(report(target));
    Some(port)
}

/// Servers answer from a new port of their own, so a connected socket would miss the reply.
async fn ask(target: &Target, request: &[u8]) -> Option<Vec<u8>> {
    let any: IpAddr =
        if target.ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).await.ok()?;
    let mut buf = [0u8; 1024];
    for _ in 0..2 {
        socket.send_to(request, target.addr()).await.ok()?;
        let deadline = Instant::now() + target.timeout;
        while let Ok(Ok((n, from))) = timeout_at(deadline, socket.recv_from(&mut buf)).await {
            if from.ip() == target.ip {
                return buf.get(..n).map(<[u8]>::to_vec);
            }
        }
    }
    None
}

fn report(target: &Target) -> Issue {
    let colon = if target.port == 69 { String::new() } else { format!(":{}", target.port) };
    let six = if target.ip.is_ipv6() { "-6 " } else { "" };
    Issue {
        id: "tftp-open".into(),
        title: "TFTP shares files without a password".into(),
        what:
            "Anyone who knows the name of a file can download it, but TFTP cannot list the names. Look for \
               settings of routers, phones and boot servers. Some servers also accept uploads."
                .into(),
        score: 40,
        commands: vec![
            Command::new(
                format!("sudo nmap {six}-sU -p {} --script tftp-enum {}", target.port, target.ip),
                "Try many common file names",
            ),
            Command::new(
                format!("curl -O tftp://{}{colon}/config.txt", target.url_host()),
                "Download one file, here config.txt",
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Answer the first request from a second port, as real servers do.
    async fn server(reply: &'static [u8]) -> Target {
        let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        tokio::spawn(async move {
            let mut asked = [0u8; 200];
            let (n, from) = front.recv_from(&mut asked).await.unwrap();
            assert!(asked[..n].starts_with(b"\0\x01zq") && asked[..n].ends_with(b".txt\0octet\0"));
            let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            back.send_to(reply, from).await.unwrap();
        });
        Target::new(addr.ip(), addr.port(), Duration::from_millis(200))
    }

    #[tokio::test]
    async fn an_error_reply_proves_the_service() {
        let port = probe(&server(b"\0\x05\0\x01File \x1bnot found\0").await).await.unwrap();
        assert_eq!((port.service.as_str(), port.proto), ("tftp", Proto::Udp));
        assert_eq!(port.notes[0].text, "File not found");
        assert_eq!(port.issues[0].score, 40);
        // Without -O curl refuses to show a file that is not text.
        assert!(port.issues[0].commands[1].run.starts_with("curl -O tftp://127.0.0.1:"));
        assert!(probe(&server(b"\0\x03\0\x01data").await).await.is_some());
    }

    #[tokio::test]
    async fn other_replies_do_not() {
        for reply in [&b""[..], b"\0", b"\0\x05", b"hello there"] {
            assert_eq!(probe(&server(reply).await).await, None);
        }
    }
}
