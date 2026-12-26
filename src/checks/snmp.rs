//! SNMP (UDP 161): asks with the default password "public" what the machine says about itself, and
//! whether the list of running programs and Windows user names can be read too.

use super::talk::random;
use crate::model::{Command, Issue, Port, Proto};
use crate::net::{Target, printable};
use regex::Regex;
use std::sync::LazyLock;

/// Kinds of request.
const GET: u8 = 0xa0;
const GET_NEXT: u8 = 0xa1;
/// Version numbers as they are sent: 0 is "v1", 1 is "v2c".
const V1: u8 = 0;
const V2C: u8 = 1;
/// The error that means "wrong password".
const NOT_ALLOWED: u8 = 16;

/// 1.3.6.1.2.1.1.x.0, what the machine says about itself.
const SYSTEM: [(&str, &[u8]); 4] = [
    ("system", b"\x2b\x06\x01\x02\x01\x01\x01\x00"),
    ("name", b"\x2b\x06\x01\x02\x01\x01\x05\x00"),
    ("contact", b"\x2b\x06\x01\x02\x01\x01\x04\x00"),
    ("location", b"\x2b\x06\x01\x02\x01\x01\x06\x00"),
];
/// 1.3.6.1.2.1.25.4.2.1.5, arguments of running programs.
const PROGRAMS: &[u8] = b"\x2b\x06\x01\x02\x01\x19\x04\x02\x01\x05";
/// 1.3.6.1.4.1.77.1.2.25, Windows user names.
const USERS: &[u8] = b"\x2b\x06\x01\x04\x01\x4d\x01\x02\x19";

/// What Linux distributions ship in the contact and location fields.
const DEFAULTS: [&str; 4] = ["me@example.org", "Dock of the Bay", "edit /etc/snmp", "configure /etc/snmp"];

pub async fn probe(target: &Target) -> Option<Port> {
    let wanted = SYSTEM.map(|(_, id)| id);
    let (new, old) = tokio::join!(ask(target, V2C, GET, &wanted), ask(target, V1, GET, &wanted));
    let (version, facts) = new.map(|f| (V2C, f)).or(old.map(|f| (V1, f)))?;

    let mut port = Port::new(target.port, Proto::Udp);
    port.service = "snmp".into();
    for (label, id) in SYSTEM {
        let Some((_, value)) = facts.iter().find(|(i, _)| i == id) else { continue };
        let value = printable(value, 250);
        match label {
            "system" => {
                port.os = os_hint(&value);
                port.note(label, value);
            }
            "name" => {
                port.add_name(&value);
                port.note(label, value);
            }
            _ if DEFAULTS.iter().any(|d| value.contains(d)) => {}
            _ => port.hot(label, value),
        }
    }
    let (programs, users) = tokio::join!(has(target, version, PROGRAMS), has(target, version, USERS));
    // Some agents hide these facts and still show others, which all begin with 1.3.
    if programs || users || !facts.is_empty() || has(target, version, b"\x2b").await {
        port.issue(report(target, version, programs, users));
    } else {
        port.note("access", "it accepts the password \"public\", but shows nothing with it");
    }
    Some(port)
}

/// Is there anything to read below this object id?
async fn has(target: &Target, version: u8, id: &[u8]) -> bool {
    let next = ask(target, version, GET_NEXT, &[id]).await.unwrap_or_default();
    next.iter().any(|(found, _)| found.starts_with(id))
}

/// Object ids and their raw values.
type Facts = Vec<(Vec<u8>, Vec<u8>)>;

async fn ask(target: &Target, version: u8, kind: u8, ids: &[&[u8]]) -> Option<Facts> {
    let id = (random() as u32) >> 1;
    let reply = target.ask_udp(&request(version, kind, id, ids)).await.ok()?;
    read_reply(&reply, id)
}

fn request(version: u8, kind: u8, id: u32, ids: &[&[u8]]) -> Vec<u8> {
    let wanted: Vec<u8> = ids.iter().flat_map(|id| tlv(0x30, &[&tlv(0x06, &[id]), &[5, 0]])).collect();
    let pdu = tlv(kind, &[&tlv(2, &[&id.to_be_bytes()]), &[2, 1, 0], &[2, 1, 0], &tlv(0x30, &[&wanted])]);
    tlv(0x30, &[&[2, 1, version], &tlv(4, &[b"public"]), &pdu])
}

/// One BER element: tag, length, contents.
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let [high, low] = (body.len() as u16).to_be_bytes();
    let mut out = if body.len() < 128 { vec![tag, low] } else { vec![tag, 0x82, high, low] };
    out.extend(body);
    out
}

/// Take one BER element off the front of `data`.
fn take<'a>(data: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&[tag, first], mut rest) = data.split_first_chunk::<2>()?;
    let mut length = first as usize;
    if first >= 128 {
        let (size, after) = rest.split_at_checked(length - 128)?;
        if size.is_empty() || size.len() > 3 {
            return None;
        }
        length = size.iter().fold(0, |n, b| n << 8 | *b as usize);
        rest = after;
    }
    let (body, rest) = rest.split_at_checked(length)?;
    *data = rest;
    Some((tag, body))
}

/// Take one element and insist on its tag.
fn expect<'a>(data: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    take(data).filter(|(t, _)| *t == tag).map(|(_, body)| body)
}

/// `None` unless this is the answer to request `id`. An answer may well be empty.
fn read_reply(mut data: &[u8], id: u32) -> Option<Facts> {
    let mut message = expect(&mut data, 0x30)?;
    let _version = expect(&mut message, 2)?;
    let _community = expect(&mut message, 4)?;
    let mut pdu = expect(&mut message, 0xa2)?;
    let answered = expect(&mut pdu, 2)?.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
    if answered != u64::from(id) {
        return None;
    }
    let error = expect(&mut pdu, 2)?.last().copied()?;
    let _which = expect(&mut pdu, 2)?;
    if error == NOT_ALLOWED {
        return None;
    }
    let mut list = expect(&mut pdu, 0x30)?;
    let mut facts = vec![];
    while error == 0
        && let Some(mut pair) = expect(&mut list, 0x30)
    {
        let (object, (kind, value)) = (expect(&mut pair, 6)?, take(&mut pair)?);
        // 0x80 to 0x82 stand for "no such thing".
        if !(0x80..=0x82).contains(&kind) {
            facts.push((object.to_vec(), value.to_vec()));
        }
    }
    Some(facts)
}

/// Read the system out of descriptions such as "Linux web01 5.4.0-90-generic #101-Ubuntu SMP ...".
fn os_hint(text: &str) -> Option<String> {
    static UNIX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(Linux|FreeBSD|OpenBSD|NetBSD|pfSense|SunOS|Darwin|VMware ESXi)(?: \S+)? (\d\S*)")
            .unwrap()
    });
    static BUILD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Windows.*\(Build (\d+)").unwrap());
    static CISCO: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"Cisco.*?(IOS|NX-OS|Adaptive).*?Version ([^\s,]+)").unwrap());
    if let Some(m) = BUILD.captures(text) {
        return Some(windows_name(m[1].parse().unwrap_or(0)).into());
    }
    if let Some(m) = CISCO.captures(text) {
        return Some(format!("Cisco {} {}", if &m[1] == "Adaptive" { "ASA" } else { &m[1] }, &m[2]));
    }
    let m = UNIX.captures(text)?;
    let kernel = format!("{} {}", &m[1], &m[2]);
    Some(match ["Ubuntu", "Debian"].iter().find(|d| text.contains(**d)) {
        Some(distribution) => format!("{distribution} ({kernel})"),
        None => kernel,
    })
}

pub fn windows_name(build: u32) -> &'static str {
    match build {
        2195 => "Windows 2000",
        2600 => "Windows XP",
        3790 => "Windows Server 2003",
        6000..=6003 => "Windows Vista or Server 2008",
        7600 | 7601 => "Windows 7 or Server 2008 R2",
        9200 => "Windows 8 or Server 2012",
        9600 => "Windows 8.1 or Server 2012 R2",
        14393 => "Windows 10 or Server 2016",
        17763 => "Windows 10 or Server 2019",
        20348 => "Windows Server 2022",
        26100 => "Windows 11 or Server 2025",
        10240..=19045 => "Windows 10",
        22000.. => "Windows 11",
        _ => "Windows",
    }
}

fn report(target: &Target, version: u8, programs: bool, users: bool) -> Issue {
    let port = if target.port == 161 { String::new() } else { format!(":{}", target.port) };
    let host = format!("{}{}{port}", if target.ip.is_ipv6() { "udp6:" } else { "" }, target.url_host());
    let walk = if version == V2C { "snmpbulkwalk -v2c" } else { "snmpwalk -v1" };
    let mut what =
        String::from("SNMP is a service for watching over machines, and this one tells anyone about itself.");
    let mut commands = vec![];
    if programs {
        what += " It shows every running program, and their command lines sometimes contain passwords.";
        commands.push(Command::new(
            format!("{walk} -c public {host} .1.3.6.1.2.1.25.4.2.1"),
            "List the running programs with their command lines",
        ));
    }
    if users {
        what += " It also gives away the Windows user names.";
        commands.push(Command::new(
            format!("{walk} -c public {host} .1.3.6.1.4.1.77.1.2.25"),
            "List the Windows user names",
        ));
    }
    commands.push(Command::new(
        format!("{walk} -c public {host} .1 | tee snmp.txt"),
        "Read everything it knows and save it",
    ));
    Issue {
        id: "snmp-public".into(),
        title: "SNMP accepts the default password \"public\"".into(),
        what,
        score: if programs || users { 65 } else { 50 },
        commands,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    /// A reply from an agent that uses long-form lengths where it can.
    fn reply(id: u32, error: u8, facts: &[(&[u8], &[u8])]) -> Vec<u8> {
        let list: Vec<u8> =
            facts.iter().flat_map(|(id, value)| tlv(0x30, &[&tlv(6, &[id]), &tlv(4, &[value])])).collect();
        let pdu = [&tlv(2, &[&id.to_be_bytes()])[..], &[2, 1, error, 2, 1, 0], &tlv(0x30, &[&list])].concat();
        tlv(0x30, &[&[2, 1, 1], &tlv(4, &[b"public"]), &tlv(0xa2, &[&pdu])])
    }

    #[test]
    fn requests_are_plain_ber() {
        let expected =
            b"\x30\x2b\x02\x01\x01\x04\x06public\xa0\x1e\x02\x04\x01\x02\x03\x04\x02\x01\x00\x02\x01\x00\
            \x30\x10\x30\x0e\x06\x0a\x2b\x06\x01\x02\x01\x19\x04\x02\x01\x05\x05\x00";
        assert_eq!(request(V2C, GET, 0x0102_0304, &[PROGRAMS]), expected);
    }

    #[test]
    fn reads_replies_and_survives_bad_ones() {
        let long = "x".repeat(300);
        let good = reply(7, 0, &[(SYSTEM[0].1, long.as_bytes()), (SYSTEM[1].1, b"")]);
        let facts = read_reply(&good, 7).unwrap();
        assert_eq!((facts[0].1.len(), facts.len()), (300, 2));
        assert_eq!(read_reply(&good, 8), None);
        assert_eq!(read_reply(&reply(7, 2, &[]), 7), Some(vec![]));
        assert_eq!(read_reply(&reply(7, NOT_ALLOWED, &[]), 7), None);
        for cut in 0..good.len() {
            assert_eq!(read_reply(&good[..cut], 7), None);
        }
        for bad in [
            &b"\x30\x80"[..],
            b"\x30\x88\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\x30\x83\xff\xff\xff\x02",
            b"\x30",
        ] {
            assert_eq!(take(&mut &bad[..]), None);
        }
    }

    #[test]
    fn descriptions_name_the_system() {
        let os = |text: &str| os_hint(text).unwrap_or_default();
        assert_eq!(os("Linux web01 5.4.0-90-generic #101-Ubuntu SMP Fri"), "Ubuntu (Linux 5.4.0-90-generic)");
        assert_eq!(os("Linux metasploitable 2.6.24-16-server #1 SMP"), "Linux 2.6.24-16-server");
        assert_eq!(os("VMware ESXi 6.7.0 build-8169922 VMware, Inc. x86_64"), "VMware ESXi 6.7.0");
        let windows =
            "Hardware: Intel64 Family 6 - Software: Windows Version 6.3 (Build 14393 Multiprocessor Free)";
        assert_eq!(os(windows), "Windows 10 or Server 2016");
        let cisco = "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE1, RELEASE";
        assert_eq!(os(cisco), "Cisco IOS 12.2(55)SE1");
        let old =
            "Cisco Internetwork Operating System Software IOS (tm) C2600 Software, Version 12.2(1), RELEASE";
        assert_eq!(os(old), "Cisco IOS 12.2(1)");
        assert_eq!(os("HP ETHERNET MULTI-ENVIRONMENT"), "");
    }

    type Answer = &'static [(&'static [u8], &'static [u8])];

    /// Check an agent with these answers to GET and to GET_NEXT.
    async fn visit(get: Answer, get_next: fn(&[u8]) -> Answer) -> Port {
        let agent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = agent.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let (n, from) = agent.recv_from(&mut buf).await.unwrap();
                let call = &buf[..n];
                // version, community (13 bytes in), then the PDU with its 4-byte id
                let id = u32::from_be_bytes(call[17..21].try_into().unwrap());
                let facts = if call[13] == GET { get } else { get_next(call) };
                agent.send_to(&reply(id, 0, facts), from).await.unwrap();
            }
        });
        probe(&Target::new(addr.ip(), addr.port(), Duration::from_secs(1))).await.unwrap()
    }

    #[tokio::test]
    async fn an_agent_with_the_default_password_is_reported() {
        let facts: Answer = &[
            (SYSTEM[0].1, b"Linux box 4.15.0 #1 SMP"),
            (SYSTEM[1].1, b"box.acme.htb"),
            (SYSTEM[2].1, b"Me <me@example.org>"),
            (SYSTEM[3].1, b"\x1b[2JAttic"),
        ];
        let port = visit(facts, |call| match call.ends_with(b"\x02\x01\x05\x05\x00") {
            true => &[(b"\x2b\x06\x01\x02\x01\x19\x04\x02\x01\x05\x01", b"--password=x")],
            false => &[(b"\x2b\x06\x01\x06", b"something else")],
        })
        .await;
        assert_eq!((port.service.as_str(), port.proto), ("snmp", Proto::Udp));
        assert_eq!(
            (port.os.as_deref(), port.names.as_slice()),
            (Some("Linux 4.15.0"), &["box.acme.htb".to_string()][..])
        );
        let labels: Vec<_> = port.notes.iter().map(|n| (n.label.as_str(), n.text.as_str())).collect();
        assert_eq!(labels[1..], [("name", "box.acme.htb"), ("location", "[2JAttic")]);
        assert_eq!((port.issues[0].score, port.issues[0].commands.len()), (65, 2));
    }

    #[tokio::test]
    async fn an_agent_that_shows_nothing_is_no_issue() {
        let port = visit(&[], |_| &[]).await;
        assert_eq!((port.issues.len(), port.notes[0].label.as_str()), (0, "access"));
        // This one only hides the usual facts.
        let port = visit(&[], |_| &[(b"\x2b\x06\x01\x06", b"something else")]).await;
        assert_eq!((port.issues.len(), port.notes.len()), (1, 0));
    }

    #[tokio::test]
    async fn silence_and_garbage_are_not_snmp() {
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = other.local_addr().unwrap();
        let target = Target::new(addr.ip(), addr.port(), Duration::from_millis(100));
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (_, from) = other.recv_from(&mut buf).await.unwrap();
            other.send_to(b"\x30\x03\x02\x01\x01", from).await.unwrap();
        });
        assert_eq!(probe(&target).await, None);
    }
}
