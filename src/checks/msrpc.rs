//! Windows RPC (TCP 135), where programs on other computers ask how to reach the services here.
//!
//! One of its questions, "are you alive?" (ServerAlive2), needs no login. The answer has the computer's
//! name and the addresses of all its network cards, so it shows networks that we cannot see from here.

use super::wire::{part, u16_at};
use crate::model::{Port, Software};
use crate::net::{Target, printable, read_n, within};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

/// "I want to talk to the object exporter, version 0.0, in the usual format (NDR 2.0)."
const BIND: &[u8] =
    b"\x05\0\x0b\x03\x10\0\0\0\x48\0\0\0\x01\0\0\0\xb8\x10\xb8\x10\0\0\0\0\x01\0\0\0\0\0\x01\0\
    \xc4\xfe\xfc\x99\x60\x52\x1b\x10\xbb\xcb\0\xaa\0\x21\x34\x7a\0\0\0\0\
    \x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\0\x2b\x10\x48\x60\x02\0\0\0";
/// "Are you alive?" This is its question number 5, and there is nothing to fill in.
const ARE_YOU_ALIVE: &[u8] = b"\x05\0\0\x03\x10\0\0\0\x18\0\0\0\x01\0\0\0\0\0\0\0\0\0\x05\0";

pub async fn check(target: &Target, port: &mut Port) {
    // Every step has its own time limit. This one is for servers that answer everything slowly.
    let answer = timeout(Duration::from_secs(10), ask(target)).await.ok().flatten();
    if let Some(list) = answer.and_then(|answer| read_list(&answer)) {
        describe(&list, target.ip, port);
    }
}

async fn ask(target: &Target) -> Option<Vec<u8>> {
    const HEAD: usize = 16;
    const ANSWER: u8 = 2;
    const BIND_ACCEPTED: u8 = 12;
    let mut conn = target.connect().await.ok()?;
    let mut answer = Vec::new();
    for (question, kind) in [(BIND, BIND_ACCEPTED), (ARE_YOU_ALIVE, ANSWER)] {
        within(target.timeout, conn.write_all(question)).await.ok()?;
        let head = read_n(&mut conn, HEAD, target.timeout).await.ok()?;
        if !head.starts_with(&[5, 0, kind]) {
            return None;
        }
        let len = (u16_at(&head, 8)? as usize).checked_sub(HEAD)?;
        answer = read_n(&mut conn, len, target.timeout).await.ok()?;
    }
    Some(answer)
}

/// The names and addresses in the answer. Each comes as a protocol number, text and a zero, and an
/// empty one ends the list. `None` if there is no list.
fn read_list(answer: &[u8]) -> Option<Vec<String>> {
    const LENGTH: usize = 22;
    const LIST: usize = 24;
    let list = part(answer, LIST, u16_at(answer, LENGTH)? as usize * 2)?;
    let units: Vec<u16> = list.as_chunks().0.iter().map(|&unit| u16::from_le_bytes(unit)).collect();
    let entries = units.split(|&unit| unit == 0).take_while(|entry| !entry.is_empty());
    let text = |entry: &[u16]| printable(String::from_utf16_lossy(&entry[1..]).as_bytes(), 100);
    Some(entries.map(text).collect()).filter(|list: &Vec<_>| !list.is_empty())
}

fn describe(list: &[String], scanned: IpAddr, port: &mut Port) {
    const MOST: usize = 8;
    // Only Windows has an answer to this question.
    port.add_software(Software::new("Microsoft Windows RPC", "", "msrpc"));
    port.os.get_or_insert_with(|| "Windows".into());

    let (mut names, mut addresses) = (Vec::new(), Vec::new());
    for text in list {
        // An address can be followed by "%4", the number of its network card, or "[135]", a port.
        match text.split(['%', '[']).next().unwrap_or_default().parse::<IpAddr>() {
            Ok(ip) if ip == scanned || is_only_local(ip) || addresses.contains(&ip) => {}
            Ok(ip) => addresses.push(ip),
            Err(_) => names.push(text),
        }
    }
    names.truncate(MOST);
    addresses.truncate(MOST);
    if let Some(name) = names.first() {
        port.note("computer", *name);
    }
    names.iter().for_each(|name| port.add_name(name));

    let (inside, others): (Vec<IpAddr>, Vec<IpAddr>) =
        addresses.into_iter().partition(|ip| is_other_network(*ip, scanned));
    let join = |ips: &[IpAddr]| ips.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(" and ");
    if !inside.is_empty() {
        let networks = if inside.len() == 1 { "a network" } else { "networks" };
        port.hot(
            "network",
            format!("also connected to {}, {networks} you may reach through this machine", join(&inside)),
        );
    }
    if !others.is_empty() {
        port.note("also at", format!("{} (scan it too: the firewall may be more open there)", join(&others)));
    }
}

/// Addresses that mean nothing outside the machine or its own cable.
fn is_only_local(ip: IpAddr) -> bool {
    let link_local = match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    link_local || ip.is_loopback() || ip.is_unspecified()
}

/// A private address outside the network we scanned, which is taken to have the usual size (/24).
fn is_other_network(ip: IpAddr, scanned: IpAddr) -> bool {
    match (ip, scanned) {
        (IpAddr::V4(ip), IpAddr::V4(scanned)) => ip.is_private() && ip.octets()[..3] != scanned.octets()[..3],
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::wire::Put;
    use crate::model::Proto;
    use regex::bytes::RegexBuilder;
    use tokio::net::TcpListener;

    /// For the scanner's rule file, in the format of nmap-service-probes: finds this service on any port.
    const PROBE: &str = r"Probe TCP MSRPC q|\x05\0\x0b\x03\x10\0\0\0\x48\0\0\0\x01\0\0\0\xb8\x10\xb8\x10\0\0\0\0\x01\0\0\0\0\0\x01\0\xc4\xfe\xfc\x99\x60\x52\x1b\x10\xbb\xcb\0\xaa\0\x21\x34\x7a\0\0\0\0\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\0\x2b\x10\x48\x60\x02\0\0\0|";
    const MATCH: &str =
        r"match msrpc m|^\x05\0[\x0c\r]\x03\x10\0\0\0.\0\0\0\x01\0\0\0|s p/Microsoft Windows RPC/ o/Windows/";

    /// What impacket's server says to our first question, on a port 135 of its own.
    const ACCEPTED: &[u8] = b"\x05\0\x0c\x03\x10\0\0\0\x3c\0\0\0\x01\0\0\0\xb8\x10\xb8\x10\x34\x12\0\0\
        \x04\x00135\0AA\x01\0\0\0\0\0\0\0\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\0\x2b\x10\x48\x60\x02\0\0\0";
    /// The answer of DC01 with the addresses 10.10.10.5, 192.168.56.10 and dead:beef::1c1, as impacket writes it.
    const ANSWER: &[u8] = b"\x05\0\x02\x03\x10\0\0\0\xc4\0\0\0\x01\0\0\0\xac\0\0\0\0\0\0\0\
        \x05\0\x07\0\x25\xa3\0\0\x48\0\0\0\x48\0\x32\0\
        \x07\0D\0C\x000\x001\0\0\0\x07\x001\x000\0.\x001\x000\0.\x001\x000\0.\x005\0\0\0\
        \x07\x001\x009\x002\0.\x001\x006\x008\0.\x005\x006\0.\x001\x000\0\0\0\
        \x07\0d\0e\0a\0d\0:\0b\0e\0e\0f\0:\0:\x001\0c\x001\0\0\0\0\0\
        \x09\0\xff\xff\0\0\x1e\0\xff\xff\0\0\x10\0\xff\xff\0\0\x0a\0\xff\xff\0\0\x16\0\xff\xff\0\0\
        \x1f\0\xff\xff\0\0\x0e\0\xff\xff\0\0\0\0\x4f\xe2\0\0\0\0\0\0\0\0\0\0";

    fn notes(list: &[&str], scanned: &str) -> Vec<String> {
        let mut port = Port::new(135, Proto::Tcp);
        let list: Vec<String> = list.iter().map(|text| text.to_string()).collect();
        describe(&list, scanned.parse().unwrap(), &mut port);
        let shown = |hot| if hot { "! " } else { "" };
        port.notes.iter().map(|n| format!("{}{}: {}", shown(n.hot), n.label, n.text)).collect()
    }

    #[test]
    fn the_answer_shows_every_network() {
        let list = read_list(&ANSWER[16..]).unwrap();
        assert_eq!(list, ["DC01", "10.10.10.5", "192.168.56.10", "dead:beef::1c1"]);
        let list: Vec<&str> = list.iter().map(String::as_str).collect();
        assert_eq!(
            notes(&list, "10.10.10.5"),
            [
                "computer: DC01",
                "! network: also connected to 192.168.56.10, a network you may reach through this machine",
                "also at: dead:beef::1c1 (scan it too: the firewall may be more open there)",
            ]
        );
    }

    #[test]
    fn addresses_are_sorted_out() {
        let useless = ["10.10.10.5", "127.0.0.1", "169.254.7.7", "0.0.0.0", "::1", "fe80::1%4", "fe80::2"];
        assert_eq!(notes(&useless, "10.10.10.5").len(), 0);
        assert_eq!(
            notes(&["10.10.10.6", "10.1.2.3[135]", "172.16.0.9", "8.8.4.4", "10.1.2.3"], "10.10.10.5"),
            [
                "! network: also connected to 10.1.2.3 and 172.16.0.9, networks you may reach through this machine",
                "also at: 10.10.10.6 and 8.8.4.4 (scan it too: the firewall may be more open there)",
            ]
        );
        // From here nobody can tell whether the other address belongs to another network.
        assert!(notes(&["10.10.10.5"], "dead:beef::1").iter().all(|note| !note.starts_with('!')));
        let many: Vec<String> = (0..99).map(|n| format!("10.0.{n}.1")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(notes(&many, "10.10.10.5")[0].matches(" and ").count(), 7);
    }

    #[tokio::test]
    async fn the_conversation_takes_two_questions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = async {
            let (mut client, _) = listener.accept().await.unwrap();
            for (question, answer) in [(BIND, ACCEPTED), (ARE_YOU_ALIVE, ANSWER)] {
                let asked = read_n(&mut client, question.len(), Duration::from_secs(1)).await.unwrap();
                assert_eq!(asked, question);
                client.write_all(answer).await.unwrap();
            }
        };
        let mut port = Port::new(addr.port(), Proto::Tcp);
        let target = Target::new(addr.ip(), addr.port(), Duration::from_secs(1));
        tokio::join!(check(&target, &mut port), server);
        assert_eq!(
            (port.software[0].label().as_str(), port.os.as_deref()),
            ("Microsoft Windows RPC", Some("Windows"))
        );
        assert!(port.notes.iter().any(|n| n.text == "DC01"));
    }

    #[tokio::test]
    async fn refusals_and_other_services_are_left_alone() {
        const REFUSED: &[u8] = b"\x05\0\r\x03\x10\0\0\0\x18\0\0\0\x01\0\0\0\x04\0\x01\x05\0\0\0\0";
        const FAULT: &[u8] =
            b"\x05\0\x03\x23\x10\0\0\0\x20\0\0\0\x01\0\0\0\x20\0\0\0\0\0\0\0\x03\0\x01\x1c\0\0\0\0";
        const NO_LENGTH: &[u8] = b"\x05\0\x0c\x03\x10\0\0\0\0\0\0\0\x01\0\0\0";
        // "Access denied" where the list should be.
        const NO_LIST: &[u8] = b"\x05\0\x02\x03\x10\0\0\0\x28\0\0\0\x01\0\0\0\x10\0\0\0\0\0\0\0\
            \x05\0\x07\0\0\0\0\0\0\0\0\0\x05\0\0\0";
        for answer in [
            REFUSED,
            &[ACCEPTED, FAULT].concat(),
            &[ACCEPTED, NO_LIST].concat(),
            NO_LENGTH,
            &ACCEPTED[..40],
            b"HTTP/1.1 400 Bad\r\n",
            b"",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = async {
                let (mut client, _) = listener.accept().await.unwrap();
                client.write_all(answer).await.unwrap();
                read_n(&mut client, 999, Duration::from_secs(1)).await.ok();
            };
            let mut port = Port::new(addr.port(), Proto::Tcp);
            let target = Target::new(addr.ip(), addr.port(), Duration::from_millis(200));
            tokio::join!(check(&target, &mut port), server);
            assert_eq!(port, Port::new(addr.port(), Proto::Tcp), "{answer:?}");
        }
    }

    #[test]
    fn broken_lists_never_panic() {
        let good = &ANSWER[16..];
        for at in 0..good.len() {
            for byte in [0, 0xd8, 0xff] {
                let mut bad = good.to_vec();
                bad[at] = byte;
                for data in [&bad[..], &good[..at]] {
                    let list = read_list(data).unwrap_or_default();
                    describe(&list, [10, 10, 10, 5].into(), &mut Port::new(135, Proto::Tcp));
                }
            }
        }
    }

    /// The way these numbers travel: the first three groups are little-endian.
    fn uuid(text: &str) -> Vec<u8> {
        let groups: Vec<Vec<u8>> = text
            .split('-')
            .map(|group| {
                (0..group.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&group[i..i + 2], 16).unwrap())
                    .collect()
            })
            .collect();
        let (numbers, rest) = groups.split_at(3);
        numbers.iter().flat_map(|group| group.iter().rev().copied()).chain(rest.concat()).collect()
    }

    #[test]
    fn the_scanner_rule_says_the_same() {
        const BIND_REQUEST: u8 = 11;
        const WHOLE: u8 = 3;
        let interface = uuid("99fcfec4-5260-101b-bbcb-00aa0021347a").u32(0);
        let format = uuid("8a885d04-1ceb-11c9-9fe8-08002b104860").u32(2);
        let head = vec![5, 0, BIND_REQUEST, WHOLE, 0x10, 0, 0, 0].u16(72).u16(0).u32(1);
        let body = vec![].u16(4280).u16(4280).u32(0).u32(1).u16(0).u16(1).put(&interface).put(&format);
        assert_eq!([head, body].concat(), BIND);
        let escaped = |b: &u8| if *b == 0 { r"\0".into() } else { format!(r"\x{b:02x}") };
        assert_eq!(PROBE, format!("Probe TCP MSRPC q|{}|", BIND.iter().map(escaped).collect::<String>()));

        let pattern = MATCH.split('|').nth(1).unwrap().replace(r"\0", r"\x00");
        let rule = RegexBuilder::new(&pattern).unicode(false).dot_matches_new_line(true).build().unwrap();
        // The refusal is the one nmap knows from Windows, with the number of our question in it.
        let refused = b"\x05\0\r\x03\x10\0\0\0\x18\0\0\0\x01\0\0\0\x04\0\x01\x05\0\0\0\0";
        assert!(rule.is_match(ACCEPTED) && rule.is_match(refused));
        assert!(!rule.is_match(ANSWER) && !rule.is_match(BIND) && !rule.is_match(b"HTTP/1.1 200 OK"));
    }
}
