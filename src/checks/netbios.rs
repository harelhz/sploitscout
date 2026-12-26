//! NetBIOS name service (UDP 137). One question, "which names do you go by?", gives the computer
//! name, its workgroup or domain, its network card address and sometimes who is logged in.

use super::wire::{Put, part};
use crate::model::{Port, Proto, Software};
use crate::net::{Target, printable};

const ID: [u8; 2] = *b"SC";
/// Record type "node status".
const NBSTAT: [u8; 2] = [0, 0x21];

pub async fn probe(target: &Target) -> Option<Port> {
    let mut anyone = [0; 16];
    anyone[0] = b'*';
    let query = vec![]
        .put(&ID)
        .put(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .put(&encode_name(anyone))
        .put(&NBSTAT)
        .put(&[0, 1]);
    let mut port = Port::new(target.port, Proto::Udp);
    read(&target.ask_udp(&query).await.ok()?, &mut port)?;
    Some(port)
}

/// NetBIOS names have 16 bytes, the last one says what kind of name it is. They travel as 32 letters.
pub fn encode_name(name: [u8; 16]) -> Vec<u8> {
    let letters = name.iter().flat_map(|b| [b'A' + (b >> 4), b'A' + (b & 15)]);
    [32].into_iter().chain(letters).chain([0]).collect()
}

/// `None` if this is not an answer to our question.
fn read(data: &[u8], port: &mut Port) -> Option<()> {
    const NAMES: usize = 57;
    if part(data, 0, 2)? != ID || data.get(2)? & 0x80 == 0 || part(data, 46, 2)? != NBSTAT {
        return None;
    }
    let count = *data.get(56)? as usize;
    port.service = "netbios".into();

    let (mut computer, mut group, mut controller, mut users) = (String::new(), String::new(), false, vec![]);
    for entry in data.get(NAMES..)?.as_chunks::<18>().0.iter().take(count) {
        let name = printable(&entry[..15], 15);
        match (entry[15], entry[16] & 0x80 != 0) {
            (0x00, false) => computer = name,
            (0x00, true) => group = name,
            (0x1c, true) => controller = true,
            (0x03, false) => users.push(name),
            _ => {}
        }
    }
    port.note("computer", &computer);
    if controller {
        port.note("domain", format!("{group} (this machine is a domain controller)"));
    } else {
        // An ordinary member does not say which of the two it is.
        port.note("workgroup or domain", group);
    }
    // The messenger service registers the computer itself and whoever is logged in.
    for user in users.iter().filter(|u| u.trim_end_matches('$') != computer) {
        port.hot("user", format!("{user} is logged in"));
    }
    match part(data, NAMES + 18 * count, 6) {
        // Samba has no network card of its own to report.
        Some([0, 0, 0, 0, 0, 0]) => {
            port.add_software(Software::new("Samba", "", "netbios"));
            port.os = Some("Linux/Unix".into());
        }
        Some(mac) => port.note("mac", mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")),
        None => {}
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    fn answer(names: &[(&str, u8, u8)], mac: [u8; 6]) -> Vec<u8> {
        let mut data = vec![].put(&ID).put(&[0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0]).put(&encode_name([b'*'; 16]));
        data = data.put(&NBSTAT).put(&[0, 1, 0, 0, 0, 0, 0, 0]).u8(names.len() as u8);
        for (name, kind, flags) in names {
            data = data.put(format!("{name:<15}").as_bytes()).put(&[*kind, *flags, 0]);
        }
        data.put(&mac).zeros(40)
    }

    fn notes(data: &[u8]) -> Option<Vec<String>> {
        let mut port = Port::new(137, Proto::Udp);
        read(data, &mut port)?;
        Some(port.notes.iter().map(|n| format!("{}: {}", n.label, n.text)).collect())
    }

    #[test]
    fn names_are_sorted_out() {
        let xp = [("LEGACY", 0, 4), ("HTB", 0, 0x84), ("LEGACY", 0x20, 4), ("LEGACY", 3, 4), ("JON", 3, 4)];
        assert_eq!(
            notes(&answer(&xp, [0, 0x50, 0x56, 0xb9, 1, 0xff])).unwrap(),
            [
                "computer: LEGACY",
                "workgroup or domain: HTB",
                "user: JON is logged in",
                "mac: 00:50:56:b9:01:ff"
            ]
        );
        let dc = [("DC01", 0, 4), ("CICADA", 0, 0x84), ("CICADA", 0x1c, 0x84)];
        assert_eq!(
            notes(&answer(&dc, [1; 6])).unwrap()[1],
            "domain: CICADA (this machine is a domain controller)"
        );
    }

    #[test]
    fn broken_answers_are_ignored() {
        let good = answer(&[("A", 0, 4), ("\x1b[2J", 0, 0x84)], [0; 6]);
        assert_eq!(notes(&good).unwrap(), ["computer: A", "workgroup or domain: [2J"]);
        for cut in 0..good.len() {
            notes(&good[..cut]);
        }
        assert_eq!(notes(&[0xff; 200]), None);
        assert_eq!(notes(b"SC"), None);
    }

    #[tokio::test]
    async fn asks_over_udp() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let target = Target::new(addr.ip(), addr.port(), Duration::from_secs(1));
        let mock = async {
            let mut buf = [0; 100];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[12..len], b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\0\0\x21\0\x01");
            server.send_to(&answer(&[("NAS", 0, 4)], [0; 6]), peer).await.unwrap();
        };
        let (port, ()) = tokio::join!(probe(&target), mock);
        let port = port.unwrap();
        assert_eq!((port.service.as_str(), port.software[0].product.as_str()), ("netbios", "Samba"));
    }
}
