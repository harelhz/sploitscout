//! MQTT, the message service of smart devices: does it let us in without a password, and listen?
//!
//! If so we wait for one status message, `$SYS/broker/version`, and say goodbye. Nothing is published.

use super::dialog::{Reader, Wire, converse};
use crate::model::{Command, Issue, Port, Software};
use crate::net::{Target, printable};
use tokio::time::timeout;

/// Protocol 3.1.1, a clean session, no name and no password. The last part is our client id.
const CONNECT: &[u8] = b"\x10\x17\0\x04MQTT\x04\x02\0\x1e\0\x0bsploitscout";
/// Our question number 1, then two topics: the version of the broker, and "#" for everything else.
const SUBSCRIBE: &[u8] = b"\x82\x1c\0\x01\0\x13$SYS/broker/version\0\0\x01#\0";
const DISCONNECT: &[u8] = b"\xe0\0";

const CONNACK: u8 = 2;
const PUBLISH: u8 = 3;
const SUBACK: u8 = 9;

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(CONNECT).await?;
    let (first, body) = read_packet(&mut wire).await?;
    if first >> 4 != CONNACK {
        return None;
    }
    match body[..] {
        [_, 0] => {}
        [_, 4 | 5] => {
            port.note("login", "a password is required");
            return None;
        }
        _ => return None,
    }

    // A busy broker sends messages without end.
    let mut heard = Heard::default();
    timeout(target.timeout, listen(&mut wire, &mut heard)).await.ok();
    port.issue(open_issue(target, port.tls, heard.everything));
    wire.send(DISCONNECT).await;
    let version = heard.version?;
    match version.split_once(" version ") {
        Some(("mosquitto", number)) => port.add_software(Software::new("Mosquitto", number, "mqtt status")),
        Some((name, number)) => port.add_software(Software::new(name, number, "mqtt status")),
        None => port.note("version", version),
    }
    Some(())
}

#[derive(Default)]
struct Heard {
    /// May we listen to all messages?
    everything: bool,
    /// Like "mosquitto version 2.0.18". Not every broker has this message.
    version: Option<String>,
}

async fn listen(wire: &mut Wire, heard: &mut Heard) -> Option<()> {
    wire.send(SUBSCRIBE).await?;
    while heard.version.is_none() {
        let (first, body) = read_packet(wire).await?;
        match (first >> 4, &body[..]) {
            // Question number, then one answer for each topic. Those above 2 mean no.
            (SUBACK, [_, _, version, everything]) => {
                heard.everything = *everything <= 2;
                if *version > 2 {
                    return None;
                }
            }
            (PUBLISH, body) => {
                let mut r = Reader(body);
                let length = r.u16()?;
                if r.take(length.into())? == b"$SYS/broker/version" {
                    heard.version = Some(printable(r.0, 80));
                }
            }
            _ => {}
        }
    }
    Some(())
}

/// A packet is its kind, the length in groups of 7 bits (lowest first), and a body.
async fn read_packet(wire: &mut Wire) -> Option<(u8, Vec<u8>)> {
    let first = Reader(&wire.read(1).await?).u8()?;
    let mut length = 0;
    for shift in [0, 7, 14, 21] {
        let byte = Reader(&wire.read(1).await?).u8()?;
        length |= usize::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some((first, wire.read(length).await?));
        }
    }
    None
}

fn open_issue(target: &Target, tls: bool, everything: bool) -> Issue {
    let (ip, number) = (target.ip, target.port);
    let (score, topic, about, what) = if everything {
        (
            75,
            "#",
            "prints all messages while they pass by",
            "Anyone can listen to the messages that devices and programs send each other here, and send fake \
             ones to control them, unless the server has extra rules against it.",
        )
    } else {
        (
            40,
            "+/#",
            "asks for all messages in another way, which some servers forget to forbid",
            "Anyone can connect, but the server did not let us listen to all messages at once. Single topics \
             may still be open.",
        )
    };
    let listen = if tls {
        // The tool insists on a certificate it trusts, so fetch the server's own first.
        format!(
            "openssl s_client -showcerts -connect {}:{number} </dev/null >broker.pem 2>/dev/null; \
             mosquitto_sub -h {ip} -p {number} --cafile broker.pem --insecure -t '{topic}' -v",
            target.url_host()
        )
    } else {
        format!("mosquitto_sub -h {ip} -p {number} -t '{topic}' -v")
    };
    Issue {
        id: "mqtt-no-password".into(),
        title: "MQTT needs no password".into(),
        what: what.into(),
        score,
        commands: vec![Command::new(listen, about)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    const WELCOME: &[u8] = b"\x20\x02\0\0";
    const MAY_LISTEN: &[u8] = b"\x90\x04\0\x01\0\0";

    fn broker(request: &[u8]) -> Vec<u8> {
        match request {
            CONNECT => WELCOME.to_vec(),
            SUBSCRIBE => {
                let message = b"\0\x13$SYS/broker/versionmosquitto version 1.4.8";
                [MAY_LISTEN, b"\x30\x07\0\x03a/bon", &[0x31, message.len() as u8], message].concat()
            }
            _ => vec![],
        }
    }

    #[tokio::test]
    async fn an_open_broker_is_reported() {
        let target = serve(b"", broker).await;
        let port = learn(&target, check).await;
        assert_eq!(port.software[0].label(), "Mosquitto 1.4.8");
        assert_eq!(port.issues[0].score, 75);
        let command = format!("mosquitto_sub -h 127.0.0.1 -p {} -t '#' -v", target.port);
        assert_eq!(port.issues[0].commands[0].run, command);
    }

    #[tokio::test]
    async fn a_locked_broker_is_not_an_issue() {
        let cases: [(Reply, usize); 3] = [
            (|_| b"\x20\x02\0\x05".to_vec(), 1),
            (|_| b"\x20\x02\0\x04".to_vec(), 1),
            (|_| b"\x20\x02\0\x01".to_vec(), 0),
        ];
        for (reply, notes) in cases {
            let port = learn(&serve(b"", reply).await, check).await;
            assert_eq!((port.issues.len(), port.notes.len()), (0, notes));
        }
    }

    #[tokio::test]
    async fn a_broker_that_lets_nobody_listen_is_worth_less() {
        let cases: [Reply; 3] = [
            |r| if r == CONNECT { WELCOME.to_vec() } else { b"\x90\x04\0\x01\x80\x80".to_vec() },
            // The version is allowed, but not the rest.
            |r| if r == CONNECT { WELCOME.to_vec() } else { b"\x90\x04\0\x01\0\x80".to_vec() },
            // Hangs up on whoever tries.
            |r| if r == CONNECT { WELCOME.to_vec() } else { vec![] },
        ];
        for reply in cases {
            let mut target = serve(b"", reply).await;
            target.timeout = std::time::Duration::from_millis(200);
            assert_eq!(learn(&target, check).await.issues[0].score, 40);
        }
    }

    #[tokio::test]
    async fn long_messages_and_other_packets_are_handled() {
        let chatty: Reply = |request| match request {
            CONNECT => WELCOME.to_vec(),
            // 300 bytes need two length bytes: 44 + 2 * 128.
            _ => [MAY_LISTEN, b"\xd0\0\x30\xac\x02\0\x13$SYS/broker/version", &[b'v'; 279]].concat(),
        };
        let port = learn(&serve(b"", chatty).await, check).await;
        assert!(port.notes[0].text.starts_with("vvv") && port.notes[0].text.ends_with('…'));
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        torment(b"", broker, check).await;
    }
}
