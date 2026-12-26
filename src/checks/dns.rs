//! DNS: asks the server for its own version and name, and asks for whole zones (AXFR), which a
//! careless server hands over with every host name in them.

use super::snmp::windows_name;
use super::talk::{PATIENCE, random, some_of};
use crate::model::{Command, Issue, Port, Proto, Software, clean_hostname};
use crate::net::{Target, clip, printable, read_n, within};
use regex::Regex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

/// Name, type and value, e.g. ("www.acme.htb", "A", "10.10.10.3").
type Record = (String, String, String);

const NS: u16 = 2;
const TXT: u16 = 16;
const AXFR: u16 = 252;
const INTERNET: u16 = 1;
/// The class servers use for questions about themselves.
const CHAOS: u16 = 3;

const MAX_DOMAINS: usize = 5;
/// Where reading a zone ends, even if the server has more to tell.
const MAX_RECORDS: usize = 5000;
const MAX_BYTES: usize = 2 << 20;

pub async fn check(target: &Target, port: &mut Port) {
    let (version, name) = tokio::join!(
        ask_tcp(target, "version.bind", TXT, CHAOS),
        ask_tcp(target, "hostname.bind", TXT, CHAOS)
    );
    describe(port, version.as_deref(), name.as_deref());
}

pub async fn probe(target: &Target) -> Option<Port> {
    // The last question is for servers that ignore the first two.
    let (version, name, root) = tokio::join!(
        ask_udp(target, "version.bind", TXT, CHAOS),
        ask_udp(target, "hostname.bind", TXT, CHAOS),
        ask_udp(target, "", NS, INTERNET),
    );
    if version.is_none() && name.is_none() && root.is_none() {
        return None;
    }
    let mut port = Port::new(target.port, Proto::Udp);
    port.service = "dns".into();
    describe(&mut port, version.as_deref(), name.as_deref());
    Some(port)
}

/// Add what the server said about its version and host name.
fn describe(port: &mut Port, version: Option<&[Record]>, name: Option<&[Record]>) {
    let first =
        |records: Option<&[Record]>| records.and_then(|r| r.first()).map(|(_, _, value)| value.clone());
    if let Some(name) = first(name) {
        port.add_name(&name);
        port.note("name", name);
    }
    let Some(text) = first(version) else { return };
    let software = software(&text);
    if software.as_ref().is_none_or(|s| s.version.is_empty()) {
        port.note("version", &text);
    }
    if let Some(software) = software {
        port.os = port.os.take().or_else(|| os_hint(&text));
        port.add_software(software);
    }
}

/// "9.11.3-1ubuntu1.2-Ubuntu" is how BIND answers. Others start with their name, or say only that.
fn software(text: &str) -> Option<Software> {
    static ANSWER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(.*?)[-/ v]*(?:(\d+\.\d\S*).*)?$").unwrap());
    const NAMES: [(&str, &str); 9] = [
        ("dnsmasq", "dnsmasq"),
        ("recursor", "PowerDNS Recursor"),
        ("powerdns", "PowerDNS"),
        ("unbound", "Unbound"),
        ("microsoft dns", "Microsoft DNS"),
        ("knot", "Knot DNS"),
        ("coredns", "CoreDNS"),
        ("nsd", "NSD"),
        ("bind", "ISC BIND"),
    ];
    let found = ANSWER.captures(text)?;
    let (name, version) = (found[1].to_lowercase(), found.get(2).map_or("", |v| v.as_str()));
    let product = match name.as_str() {
        "" if !version.is_empty() => "ISC BIND",
        name => NAMES.iter().find(|(word, _)| name.contains(word))?.1,
    };
    Some(Software::new(product, version, "version.bind"))
}

/// Package versions tell which system they were built for: "0ubuntu0.22.04.1", "+deb8u15", ".el7".
fn os_hint(version: &str) -> Option<String> {
    static PACKAGE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(ubuntu0\.|\bdeb|\.el|\.fc|DNS \d+\.\d\.)(\d+(?:\.\d\d)?)").unwrap());
    let Some(found) = PACKAGE.captures(version) else {
        return ["Ubuntu", "Debian"].into_iter().find(|s| version.contains(s)).map(str::to_string);
    };
    let system = match &found[1] {
        "ubuntu0." => "Ubuntu",
        "deb" => "Debian",
        ".el" => "CentOS or Red Hat",
        ".fc" => "Fedora",
        // "Microsoft DNS 6.1.7601"
        _ => return found[2].parse().ok().map(|build| windows_name(build).to_string()),
    };
    Some(format!("{system} {}", &found[2]))
}

/// Try a zone transfer for each domain. A success is an issue, and reveals host names.
pub async fn check_domains(target: &Target, port: &mut Port, domains: &[String]) {
    let deadline = Instant::now() + PATIENCE;
    let mut tried: Vec<String> = vec![];
    for domain in domains.iter().filter_map(|d| clean_hostname(d)) {
        if tried.contains(&domain) {
            continue;
        }
        if tried.len() == MAX_DOMAINS {
            break;
        }
        if let Ok(Some((records, complete))) = timeout_at(deadline, zone_transfer(target, &domain)).await {
            report(target, port, &domain, &records, complete);
        }
        tried.push(domain);
    }
}

fn report(target: &Target, port: &mut Port, domain: &str, records: &[Record], complete: bool) {
    names_here(target.ip, domain, records).into_iter().for_each(|name| port.add_name(name));
    // "v=spf1" and the like are mail settings.
    for (name, _, text) in records.iter().filter(|(_, k, v)| k == "TXT" && !v.starts_with("v=")).take(5) {
        port.hot("text record", format!("{name}: {}", clip(text, 150)));
    }
    let hosts: Vec<String> = records
        .iter()
        .filter(|(name, kind, _)| matches!(kind.as_str(), "A" | "AAAA" | "CNAME") && name != domain)
        .map(|(name, _, value)| format!("{name} ({value})"))
        .collect();
    let count = if complete { "" } else { "at least " };
    let mut what = format!("The server sends its whole list for {domain}, {count}{} entries", records.len());
    if !hosts.is_empty() {
        what += &format!(", for example {}", some_of(&hosts, 4));
    }
    what += ". Such names often lead to web sites and machines that are not linked anywhere.";
    let number = if target.port == 53 { String::new() } else { format!("-p {} ", target.port) };
    port.issue(Issue {
        id: "dns-zone-transfer".into(),
        title: format!("DNS gives away every name in {domain}"),
        what,
        score: 65,
        commands: vec![Command::new(
            format!("dig axfr {domain} @{} {number}", target.ip).trim_end(),
            "Show the whole list",
        )],
    });
}

/// The names in a zone that lead to this machine. All others belong to its neighbours.
fn names_here<'a>(ip: IpAddr, domain: &str, records: &'a [Record]) -> Vec<&'a str> {
    let of_kind = |wanted| records.iter().filter(move |(_, kind, _)| kind == wanted);
    let aliases: HashMap<&str, &str> = of_kind("CNAME").map(|(name, _, real)| (&**name, &**real)).collect();
    let mut addresses: HashMap<&str, Vec<IpAddr>> = HashMap::new();
    for (name, _, address) in of_kind("A").chain(of_kind("AAAA")) {
        addresses.entry(name).or_default().extend(address.parse::<IpAddr>());
    }
    let find = |name: &str| {
        // An alias may lead to another alias.
        let real = (0..5).fold(name, |name, _| aliases.get(name).unwrap_or(&name));
        addresses.get(real).cloned().unwrap_or_default()
    };

    let mut here = vec![ip];
    if !addresses.values().flatten().any(|address| *address == ip) {
        // The zone knows this machine under an address that we do not know, because it has moved or
        // is behind a router. It is one of the zone's name servers, so if there is only one, that is it.
        let mut servers = of_kind("NS").map(|(_, _, server)| find(server));
        let first = servers.next().unwrap_or_default();
        if servers.all(|other| other == first) {
            here.extend(first);
        }
    }
    let leads_here = |name: &str| {
        let found = find(name);
        found.iter().any(|a| a.is_loopback() || here.contains(a)) || (found.is_empty() && name == domain)
    };
    // Names like "gc._msdcs.acme.htb" stand for services, not machines.
    let is_host = |name: &&str| !name.contains('_') && leads_here(name);
    records.iter().map(|(name, _, _)| name.as_str()).filter(is_host).collect()
}

/// Ask for the complete contents of a domain. Also tells whether that was all of it. `None` if the
/// server refuses, as it should.
async fn zone_transfer(target: &Target, domain: &str) -> Option<(Vec<Record>, bool)> {
    let mut records = vec![];
    // When a huge zone takes too long, what has arrived by then is good enough.
    let end = timeout(PATIENCE / 2, transfer(target, domain, &mut records)).await;
    let is_zone = records.len() > 1 && records.first().is_some_and(|(_, kind, _)| kind == "SOA");
    is_zone.then_some((records, matches!(end, Ok(Some(())))))
}

/// Read the zone into `records`. `None` if it broke off or is too big.
async fn transfer(target: &Target, domain: &str, records: &mut Vec<Record>) -> Option<()> {
    let id = random() as u16;
    let mut conn = target.connect().await.ok()?;
    send(&mut conn, &question(id, domain, AXFR, INTERNET)?, target.timeout).await?;
    let mut size = 0;
    while records.len() < MAX_RECORDS && size < MAX_BYTES {
        let message = receive(&mut conn, target.timeout).await?;
        size += message.len();
        let part = read_answers(&message, id).filter(|p| !p.is_empty())?;
        for record in part {
            // The SOA record comes first, and once more to mark the end.
            if record.1 == "SOA" && !records.is_empty() {
                return Some(());
            }
            records.push(record);
        }
    }
    None
}

async fn ask_udp(target: &Target, name: &str, kind: u16, class: u16) -> Option<Vec<Record>> {
    let id = random() as u16;
    let reply = target.ask_udp(&question(id, name, kind, class)?).await.ok()?;
    read_answers(&reply, id)
}

async fn ask_tcp(target: &Target, name: &str, kind: u16, class: u16) -> Option<Vec<Record>> {
    let id = random() as u16;
    let mut conn = target.connect().await.ok()?;
    send(&mut conn, &question(id, name, kind, class)?, target.timeout).await?;
    read_answers(&receive(&mut conn, target.timeout).await?, id)
}

/// Over TCP every message comes after its length in two bytes.
async fn send(conn: &mut TcpStream, message: &[u8], limit: Duration) -> Option<()> {
    let mut data = (message.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(message);
    within(limit, conn.write_all(&data)).await.ok()
}

async fn receive(conn: &mut TcpStream, limit: Duration) -> Option<Vec<u8>> {
    let length = read_n(conn, 2, limit).await.ok()?;
    let length = u16::from_be_bytes(length.try_into().ok()?);
    read_n(conn, length.into(), limit).await.ok()
}

fn question(id: u16, name: &str, kind: u16, class: u16) -> Option<Vec<u8>> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(u8::try_from(label.len()).ok().filter(|n| *n < 64)?);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend(kind.to_be_bytes());
    out.extend(class.to_be_bytes());
    Some(out)
}

/// The answers in a message. `None` unless it is a reply to question `id`.
fn read_answers(message: &[u8], id: u16) -> Option<Vec<Record>> {
    let head = message.first_chunk::<12>()?;
    let word = |i: usize| u16::from_be_bytes([head[i], head[i + 1]]);
    let is_reply = word(2) >> 15 == 1;
    if word(0) != id || !is_reply {
        return None;
    }
    let mut at = 12;
    for _ in 0..word(4) {
        at = read_name(message, at)?.1 + 4;
    }
    let mut answers = vec![];
    for _ in 0..word(6) {
        let Some((record, end)) = read_record(message, at) else { break };
        answers.push(record);
        at = end;
    }
    Some(answers)
}

/// One record, and where it ends.
fn read_record(message: &[u8], at: usize) -> Option<(Record, usize)> {
    let (name, at) = read_name(message, at)?;
    let &[k1, k2, _, _, _, _, _, _, l1, l2] = message.get(at..)?.first_chunk::<10>()?;
    let start = at + 10;
    let end = start + usize::from(u16::from_be_bytes([l1, l2]));
    let data = message.get(start..end)?;
    let name_at = |offset| read_name(message, start + offset);
    let number = |offset| Some(u16::from_be_bytes([*data.get(offset)?, *data.get(offset + 1)?]));
    let (kind, value) = match u16::from_be_bytes([k1, k2]) {
        1 => ("A", Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).to_string()),
        2 => ("NS", name_at(0)?.0),
        5 => ("CNAME", name_at(0)?.0),
        6 => {
            let (server, next) = name_at(0)?;
            ("SOA", format!("{server} {}", read_name(message, next)?.0))
        }
        12 => ("PTR", name_at(0)?.0),
        13 => ("HINFO", read_strings(data, " ")),
        15 => ("MX", format!("{} {}", number(0)?, name_at(2)?.0)),
        16 => ("TXT", read_strings(data, "")),
        28 => ("AAAA", Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).to_string()),
        33 => ("SRV", format!("{} {} {} {}", number(0)?, number(2)?, number(4)?, name_at(6)?.0)),
        257 => ("CAA", printable(data, 100)),
        other => return Some(((name, format!("TYPE{other}"), printable(data, 100)), end)),
    };
    Some(((name, kind.into(), value), end))
}

/// A name, and where it ends. Names may point back to an earlier one for their last part.
fn read_name(message: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    // A proper name has at most 127 parts, so this cannot be led around in circles.
    for _ in 0..150 {
        let length = usize::from(*message.get(at)?);
        match length {
            0 => return Some((name.to_ascii_lowercase(), end.unwrap_or(at + 1))),
            1..64 => {
                let label = message.get(at + 1..at + 1 + length)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name += &printable(label, 63);
                at += 1 + length;
            }
            192.. => {
                end = end.or(Some(at + 2));
                at = (length - 192) << 8 | usize::from(*message.get(at + 1)?);
            }
            _ => return None,
        }
        if name.len() > 255 {
            return None;
        }
    }
    None
}

/// Strings with their length in front, as used by TXT records.
fn read_strings(mut data: &[u8], between: &str) -> String {
    let mut parts = vec![];
    while let Some((length, rest)) = data.split_first() {
        let (part, rest) = rest.split_at(rest.len().min(usize::from(*length)));
        parts.push(printable(part, 255));
        data = rest;
    }
    parts.join(between)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, UdpSocket};

    /// A reply to question 7, "acme.htb", with these answers. The name in the question sits at 12.
    fn reply(answers: &[&[u8]]) -> Vec<u8> {
        let mut out = b"\0\x07\x84\0\0\x01\0\0\0\0\0\0\x04acme\x03htb\0\0\xfc\0\x01".to_vec();
        out[7] = answers.len() as u8;
        out.extend(answers.concat());
        out
    }

    fn record(name: &[u8], kind: u8, data: &[u8]) -> Vec<u8> {
        [name, &[0, kind, 0, 1, 0, 0, 1, 44, 0, data.len() as u8], data].concat()
    }

    const ZONE: &[u8] = b"\xc0\x0c";

    fn soa() -> Vec<u8> {
        record(ZONE, 6, b"\x02ns\xc0\x0c\x05admin\xc0\x0c\0\0\0\x01\0\0\0\x01\0\0\0\x01\0\0\0\x01\0\0\0\x01")
    }

    #[test]
    fn reads_compressed_records() {
        let answers = [
            soa(),
            record(b"\x03WWW\xc0\x0c", 1, &[10, 10, 10, 3]),
            record(b"\x02_x\xc0\x0c", 33, b"\0\x01\0\x02\x01\xbb\x03www\xc0\x0c"),
            record(ZONE, 15, b"\0\x0a\x02mx\xc0\x0c"),
            record(ZONE, 16, b"\x03a\x1bb\x02cd\xff"),
            record(ZONE, 99, b"?"),
        ];
        let message = reply(&answers.iter().map(Vec::as_slice).collect::<Vec<_>>());
        let records = read_answers(&message, 7).unwrap();
        let lines: Vec<String> = records.iter().map(|(n, k, v)| format!("{n} {k} {v}")).collect();
        assert_eq!(
            lines,
            [
                "acme.htb SOA ns.acme.htb admin.acme.htb",
                "www.acme.htb A 10.10.10.3",
                "_x.acme.htb SRV 1 2 443 www.acme.htb",
                "acme.htb MX 10 mx.acme.htb",
                "acme.htb TXT a bcd",
                "acme.htb TYPE99 ?",
            ]
        );
        assert_eq!(read_answers(&message, 8), None);
        for cut in 0..message.len() {
            assert!(read_answers(&message[..cut], 7).is_none_or(|r| r.len() < 6));
        }
    }

    #[test]
    fn names_that_go_in_circles_are_refused() {
        assert_eq!(read_name(b"\xc0\x00", 0), None);
        assert_eq!(read_name(b"\x01a\xc0\x00", 0), None);
        assert_eq!(read_name(b"\xc0\x02\xc0\x00", 0), None);
        assert_eq!(read_name(b"\xc0", 0), None);
        assert_eq!(read_name(b"\x40a", 0), None);
        assert_eq!(read_name(b"\x05ab", 0), None);
        assert_eq!(read_name(&[1; 600], 0), None);
        assert_eq!(read_name(b"\0\x01a\xc0\x00", 1), Some(("a".into(), 5)));
        assert_eq!(question(1, &"a".repeat(64), NS, INTERNET), None);
    }

    #[test]
    fn versions_name_the_software() {
        let read = |text: &str| software(text).map(|s| s.label());
        assert_eq!(read("9.9.5-9+deb8u15-Debian").as_deref(), Some("ISC BIND 9.9.5-9+deb8u15-Debian"));
        assert_eq!(read("dnsmasq-2.79").as_deref(), Some("dnsmasq 2.79"));
        assert_eq!(read("dnsmasq-pi-hole-v2.87").as_deref(), Some("dnsmasq 2.87"));
        assert_eq!(
            read("PowerDNS Authoritative Server 4.1.1 (built Dec)").as_deref(),
            Some("PowerDNS 4.1.1")
        );
        assert_eq!(read("unbound 1.9.0").as_deref(), Some("Unbound 1.9.0"));
        assert_eq!(read("unbound").as_deref(), Some("Unbound"));
        assert_eq!(read("Microsoft DNS 6.1.7601 (1DB1446A)").as_deref(), Some("Microsoft DNS 6.1.7601"));
        for text in ["", " ", "none", "go away", "go away 1.2", "9"] {
            assert_eq!(read(text), None, "{text}");
        }
        assert_eq!(os_hint("9.9.5-9+deb8u15-Debian").as_deref(), Some("Debian 8"));
        assert_eq!(os_hint("9.11.3-1ubuntu1.2-Ubuntu").as_deref(), Some("Ubuntu"));
        assert_eq!(os_hint("9.18.28-0ubuntu0.22.04.1-Ubuntu").as_deref(), Some("Ubuntu 22.04"));
        assert_eq!(os_hint("9.11.4-P2-RedHat-9.11.4-26.P2.el7").as_deref(), Some("CentOS or Red Hat 7"));
        assert_eq!(
            os_hint("Microsoft DNS 6.1.7601 (1DB1446A)").as_deref(),
            Some("Windows 7 or Server 2008 R2")
        );
        assert_eq!(os_hint("Microsoft DNS 10.0.17763").as_deref(), Some("Windows 10 or Server 2019"));
        assert_eq!(os_hint("9.18.1"), None);
    }

    #[tokio::test]
    async fn an_open_zone_is_reported() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut asked = [0u8; 200];
                let n = conn.read(&mut asked).await.unwrap();
                let mail = record(b"\x04mail\xc0\x0c", 1, &[10, 0, 0, 4]);
                let hint = record(ZONE, 16, b"\x04hint");
                let refused = reply(&[]);
                let answers = if asked[..n].windows(4).any(|w| w == b"acme") {
                    vec![reply(&[&soa(), &mail]), reply(&[&hint]), reply(&[&soa(), &mail])]
                } else {
                    vec![refused]
                };
                for mut message in answers {
                    message[..2].copy_from_slice(&asked[2..4]);
                    send(&mut conn, &message, Duration::from_secs(1)).await.unwrap();
                }
            }
        });
        let target = Target::new(addr.ip(), addr.port(), Duration::from_secs(1));
        let mut port = Port::new(target.port, Proto::Tcp);
        let domains = ["closed.htb", "ACME.htb", "acme.htb.", "bad name"].map(String::from);
        check_domains(&target, &mut port, &domains).await;
        assert_eq!(port.names, ["acme.htb"]);
        assert_eq!(port.notes[0].text, "acme.htb: hint");
        assert_eq!(port.issues.len(), 1);
        assert!(port.issues[0].what.contains("3 entries, for example mail.acme.htb (10.0.0.4)."));
        let run = format!("dig axfr acme.htb @127.0.0.1 -p {}", target.port);
        assert_eq!(port.issues[0].commands[0].run, run);
    }

    #[test]
    fn only_names_of_this_machine_are_learned() {
        let here = |ip: &str, domain: &str, zone: &str| {
            let words = |line: &str| line.split_whitespace().map(String::from).collect::<Vec<_>>();
            let record = |line| <[String; 3]>::try_from(words(line)).unwrap().into();
            let records: Vec<Record> = zone.split(',').map(record).collect();
            names_here(ip.parse().unwrap(), domain, &records).join(" ")
        };
        let corp = "corp.lan NS ns.corp.lan, corp.lan TXT 10.0.0.9, ns.corp.lan A 10.0.0.5, \
                    dc.corp.lan A 10.0.0.9, gc._msdcs.corp.lan A 10.0.0.9, www.corp.lan CNAME host.example.net, \
                    in.corp.lan CNAME ns.corp.lan, x.corp.lan CNAME in.corp.lan";
        let ours = "corp.lan corp.lan ns.corp.lan in.corp.lan x.corp.lan";
        assert_eq!(here("10.0.0.5", "corp.lan", corp), ours);
        assert_eq!(here("10.0.0.9", "corp.lan", corp), "corp.lan corp.lan dc.corp.lan");
        // The machine has moved: then it is the only name server.
        assert_eq!(here("10.129.0.7", "corp.lan", corp), ours);
        // With two of them nobody knows which one it is.
        let two = format!("{corp}, corp.lan NS dc.corp.lan");
        assert_eq!(here("10.129.0.7", "corp.lan", &two), "corp.lan corp.lan corp.lan");
        // The domain itself may live elsewhere.
        let hosted = "a.b A 192.0.2.1, ns.a.b A 10.0.0.5, dev.a.b AAAA ::1, a.b.a.b CNAME a.b.a.b";
        assert_eq!(here("10.0.0.5", "a.b", hosted), "ns.a.b dev.a.b");
    }

    #[tokio::test]
    async fn any_dns_reply_proves_the_service() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut asked = [0u8; 200];
            loop {
                let (n, from) = server.recv_from(&mut asked).await.unwrap();
                if asked[..n].windows(7).any(|w| w == b"version") {
                    // "Not implemented", without repeating the question.
                    let refused = [asked[0], asked[1], 0x80, 4, 0, 0, 0, 0, 0, 0, 0, 0];
                    server.send_to(&refused, from).await.unwrap();
                } else {
                    server.send_to(b"hello", from).await.unwrap();
                }
            }
        });
        let target = Target::new(addr.ip(), addr.port(), Duration::from_secs(1));
        let port = probe(&target).await.unwrap();
        assert_eq!((port.service.as_str(), port.proto, port.software.len()), ("dns", Proto::Udp, 0));
    }
}
