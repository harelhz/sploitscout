//! Understands what the user typed: a machine, a network, a file or a product to look up.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    Address(IpAddr),
    Network(Ipv4Addr, u8),
    Name(String),
    NmapFile(String),
    /// Results that were saved as JSON.
    Report(String),
    Product(String),
}

/// One machine to scan, and the name the user gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub ip: IpAddr,
    pub name: Option<String>,
}

/// Nobody wants to scan more than this by accident.
const SMALLEST_PREFIX: u32 = 16;

/// Work out what one word on the command line means. A list file gives several targets.
pub fn understand(text: &str) -> Result<Vec<What>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("the target is empty".into());
    }
    let target = one(text);
    // These can only be machines, even if a file happens to have the same name.
    if text.contains("://") || matches!(target, Ok(What::Address(_) | What::Network(..))) {
        return target.map(|w| vec![w]);
    }
    let lower = text.to_ascii_lowercase();
    if lower.ends_with(".xml") {
        return Ok(vec![What::NmapFile(text.into())]);
    }
    if lower.ends_with(".json") {
        return Ok(vec![What::Report(text.into())]);
    }
    if text == "-" || Path::new(text).is_file() {
        return read_list(text);
    }
    // No machine is called that, so do not ask a name server for it.
    if [".txt", ".lst", ".csv"].iter().any(|ending| lower.ends_with(ending)) {
        return Err(format!("cannot read {text}: there is no such file"));
    }
    target.map(|w| vec![w])
}

fn read_list(file: &str) -> Result<Vec<What>, String> {
    let text =
        if file == "-" { std::io::read_to_string(std::io::stdin()) } else { std::fs::read_to_string(file) };
    let text = text.map_err(|e| format!("cannot read {file}: {e}"))?;
    if text.starts_with("# Nmap") || text.starts_with("Starting Nmap") {
        return Err(format!("{file} is the text output of nmap. Use its XML file: nmap -oX scan.xml"));
    }
    // Windows puts an invisible mark at the start of a text file.
    let lines = text.trim_start_matches('\u{feff}').lines();
    let lines = lines.map(|l| l.split('#').next().unwrap_or_default().trim()).filter(|l| !l.is_empty());
    let out: Vec<What> = lines
        .map(one)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{file} should list one target per line, but {e}"))?;
    if out.is_empty() { Err(format!("{file} contains no targets")) } else { Ok(out) }
}

fn one(text: &str) -> Result<What, String> {
    // For addresses the first word is enough: "10.10.10.3 demo.htb" is a line from /etc/hosts.
    let first_word = |text: &str| text.split_whitespace().next().unwrap_or_default().to_string();
    if let Some((ip, bits)) = first_word(text).split_once('/')
        && let (Ok(ip), Ok(bits)) = (ip.parse::<Ipv4Addr>(), bits.parse::<u32>())
    {
        return match bits {
            0..SMALLEST_PREFIX => {
                Err(format!("{text} is too big: use /{SMALLEST_PREFIX} or smaller networks"))
            }
            SMALLEST_PREFIX..=32 => Ok(What::Network(ip, bits as u8)),
            _ => Err(format!("\"{text}\" is not a network (try 10.10.10.0/24)")),
        };
    }
    // Pasted from a browser: keep only the machine.
    let (is_url, rest) = text.split_once("://").map_or((false, text), |(_, rest)| (true, rest));
    let machine = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let machine = machine.rsplit('@').next().unwrap_or_default();
    let machine = match machine.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() && (host.ends_with(']') || !host.contains(':')) => {
            host
        }
        _ => machine,
    };
    if let Ok(ip) = first_word(machine).trim_matches(['[', ']']).parse() {
        return Ok(What::Address(ip));
    }
    // "nginx 1.18.0" has a space, "metasploitable" could be either: names win only with a dot. The last
    // part of a name starts with a letter, that of "vsftpd-2.3.4" does not.
    let ending = machine.trim_end_matches('.').rsplit_once('.').map(|(_, ending)| ending);
    let looks_like_a_name = machine == "localhost"
        || ending.is_some_and(|e| e.starts_with(|c: char| c.is_ascii_alphabetic()))
        || (is_url && machine.contains(|c: char| c.is_ascii_alphabetic()));
    let clean = machine.len() <= 253
        && machine.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if clean && looks_like_a_name {
        return Ok(What::Name(machine.to_ascii_lowercase()));
    }
    let has_version = !split_product(text).1.is_empty();
    if !is_url
        && text.contains(|c: char| c.is_ascii_alphabetic())
        && (has_version || !text.contains(['/', '\\', ':', '@']))
    {
        return Ok(What::Product(text.into()));
    }
    Err(format!("\"{text}\" is not an address, a network such as 10.10.10.0/24, or a product name"))
}

/// A name server that has not answered by now never will.
const LOOKUP_LIMIT: Duration = Duration::from_secs(10);

/// Turn everything that can be scanned into addresses, without duplicates.
pub async fn resolve(wanted: &[What]) -> Result<Vec<Machine>, String> {
    let mut out: Vec<Machine> = Vec::new();
    let mut known: HashMap<IpAddr, usize> = HashMap::new();
    let mut add = |m: Machine| {
        let at = *known.entry(m.ip).or_insert(out.len());
        match out.get_mut(at) {
            Some(have) if have.name.is_none() => have.name = m.name,
            Some(_) => {}
            None => out.push(m),
        }
    };
    for what in wanted {
        match what {
            What::Address(ip) => add(Machine { ip: *ip, name: None }),
            What::Network(ip, bits) => {
                let size = 1u32 << (32 - bits);
                let first = u32::from(*ip) & !(size - 1);
                // The first and last address of a real network are not machines.
                let (skip, take) = if size > 2 { (1, size - 2) } else { (0, size) };
                for n in 0..take {
                    add(Machine { ip: Ipv4Addr::from(first + skip + n).into(), name: None });
                }
            }
            What::Name(name) => {
                let lookup = tokio::net::lookup_host((name.as_str(), 0));
                let mut found: Vec<IpAddr> = match tokio::time::timeout(LOOKUP_LIMIT, lookup).await {
                    Ok(Ok(found)) => found.map(|a| a.ip()).collect(),
                    _ => vec![],
                };
                found.sort_by_key(|ip| ip.is_ipv6());
                let Some(ip) = found.first() else {
                    return Err(format!(
                        "cannot find the address of \"{name}\". If it is a lab machine, use its IP, or add the name \
                         to /etc/hosts"
                    ));
                };
                add(Machine { ip: *ip, name: Some(name.clone()) });
            }
            What::NmapFile(_) | What::Report(_) | What::Product(_) => {}
        }
    }
    Ok(out)
}

/// Split "vsftpd 2.3.4" or "Apache httpd 2.4.49 (Unix)" in front of the first word that starts with a
/// digit, unless that would leave no product. Servers also write "Apache/2.4.49" or "OpenSSH_7.4p1".
pub fn split_product(text: &str) -> (&str, &str) {
    // The start of every SSH greeting is the version of the protocol.
    let text = text.trim().trim_start_matches("SSH-2.0-");
    let digit = |part: &str| part.starts_with(|c: char| c.is_ascii_digit());
    // A number in front of the version: the 4 in "HP iLO 4 2.55" belongs to the name, the 2 in
    // "Struts 2 2.5.16" only says the same twice.
    let before_version = |rest: &'_ str| {
        let (number, version) = rest.split_once(' ')?;
        let plain = version.trim_start().trim_start_matches(['v', 'V']);
        let major = plain.split_once('.')?.0;
        (number.chars().all(|c| c.is_ascii_digit()) && digit(major)).then(|| number == major)
    };
    for (at, separator) in text.match_indices([' ', '/', '_', '-']).filter(|(at, _)| *at > 0) {
        let mut version = &text[at + 1..];
        match before_version(version).filter(|_| separator == " ") {
            Some(true) => version = version.split_once(' ').map_or(version, |(_, v)| v.trim_start()),
            Some(false) => continue,
            None => {}
        }
        let word =
            version.trim_start_matches(['v', 'V']).split([' ', '/', '_', '-']).next().unwrap_or_default();
        // Without a space it takes a dot as well, because "CVE-2021-44228" is no version of "CVE".
        if digit(word) && (separator == " " || word.contains('.') && word.split('.').all(digit)) {
            return (text[..at].trim(), version.trim());
        }
    }
    (text, "")
}

/// The address this computer uses to reach the target, for reverse shells.
pub fn own_address(target: IpAddr) -> Option<String> {
    let any = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(any).ok()?;
    socket.connect((target, 9)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then(|| ip.to_string())
}

/// A target as part of a file name.
pub fn file_name(target: Option<&String>) -> String {
    let text = target.map_or("report", |t| t.as_str());
    text.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' { c } else { '_' }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_understood() {
        let ip = |s: &str| What::Address(s.parse().unwrap());
        for (text, want) in [
            ("10.10.10.3", ip("10.10.10.3")),
            ("10.10.10.3/", ip("10.10.10.3")),
            ("http://10.10.10.3:8080/login?x=1", ip("10.10.10.3")),
            ("10.10.10.3:80", ip("10.10.10.3")),
            ("10.10.10.3:8080/login", ip("10.10.10.3")),
            ("10.10.10.3/login.php", ip("10.10.10.3")),
            ("10.10.10.3 demo.htb", ip("10.10.10.3")),
            ("http://10.10.10.3/sitemap.xml", ip("10.10.10.3")),
            ("[::1]", ip("::1")),
            ("[::1]:8080", ip("::1")),
            ("https://[2001:db8::5]:8443/login", ip("2001:db8::5")),
            ("10.10.10.0/24", What::Network(Ipv4Addr::new(10, 10, 10, 0), 24)),
            ("10.10.10.0/24 office", What::Network(Ipv4Addr::new(10, 10, 10, 0), 24)),
            ("Demo.HTB", What::Name("demo.htb".into())),
            ("https://demo.htb/x", What::Name("demo.htb".into())),
            ("demo.htb:8080/login", What::Name("demo.htb".into())),
            ("http://dc01/", What::Name("dc01".into())),
            ("localhost", What::Name("localhost".into())),
            ("vsftpd 2.3.4", What::Product("vsftpd 2.3.4".into())),
            ("unrealircd", What::Product("unrealircd".into())),
            ("Apache/2.4.49 (Unix)", What::Product("Apache/2.4.49 (Unix)".into())),
            ("vsftpd-2.3.4", What::Product("vsftpd-2.3.4".into())),
            ("CVE-2021-44228", What::Product("CVE-2021-44228".into())),
            ("scan.xml", What::NmapFile("scan.xml".into())),
            ("a/Report.JSON", What::Report("a/Report.JSON".into())),
        ] {
            assert_eq!(understand(text), Ok(vec![want]), "{text}");
        }
        for bad in [
            "",
            "10.0.0.0/8",
            "10.10.10.0/33",
            "300.1.1.1",
            "10.10.10",
            "10.10.10.0-255",
            "10.10.10.1-20",
            "fe80::1%eth0",
            "/etc/nothing-here",
            "targtes.txt",
        ] {
            assert!(understand(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_wrong_file_of_nmap_is_explained() {
        let file = std::env::temp_dir().join(format!("sploitscout-test-{}.nmap", std::process::id()));
        std::fs::write(&file, "# Nmap 7.98 scan initiated as: nmap -oN\n").unwrap();
        let answer = understand(file.to_str().unwrap());
        std::fs::remove_file(&file).unwrap();
        assert!(answer.unwrap_err().contains("nmap -oX"));
    }

    #[test]
    fn products_are_split_from_versions() {
        assert_eq!(split_product("vsftpd 2.3.4"), ("vsftpd", "2.3.4"));
        assert_eq!(split_product("Apache httpd 2.4.49 (Unix)"), ("Apache httpd", "2.4.49 (Unix)"));
        assert_eq!(split_product("unrealircd"), ("unrealircd", ""));
        assert_eq!(split_product("3proxy 0.6"), ("3proxy", "0.6"));
        assert_eq!(split_product("wordpress v5.0"), ("wordpress", "v5.0"));
        assert_eq!(split_product("Apache Tomcat/9.0.30"), ("Apache Tomcat", "9.0.30"));
        assert_eq!(split_product("SSH-2.0-OpenSSH_7.4p1 Debian-10"), ("OpenSSH", "7.4p1 Debian-10"));
        assert_eq!(split_product("samba-3.0.20-Debian"), ("samba", "3.0.20-Debian"));
        assert_eq!(split_product("7-zip 9.20"), ("7-zip", "9.20"));
        assert_eq!(split_product("HP iLO 4 2.55"), ("HP iLO 4", "2.55"));
        assert_eq!(split_product("Vitogate 300 v3.0.1"), ("Vitogate 300", "v3.0.1"));
        assert_eq!(split_product("Apache Struts 2 2.5.16"), ("Apache Struts", "2.5.16"));
        assert_eq!(split_product("Exchange 2019 CU14"), ("Exchange", "2019 CU14"));
        assert_eq!(split_product("Smart Slider-3 3.5.0.8"), ("Smart Slider-3", "3.5.0.8"));
        assert_eq!(split_product("CVE-2021-44228"), ("CVE-2021-44228", ""));
    }

    #[tokio::test]
    async fn networks_become_machines() {
        let m = resolve(&understand("192.168.1.7/29").unwrap()).await.unwrap();
        let ips: Vec<String> = m.iter().map(|m| m.ip.to_string()).collect();
        assert_eq!((ips.len(), ips[0].as_str(), ips[5].as_str()), (6, "192.168.1.1", "192.168.1.6"));
        assert_eq!(resolve(&understand("192.168.1.7/32").unwrap()).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn every_machine_is_scanned_once_and_keeps_its_name() {
        let wanted = [What::Address([127, 0, 0, 1].into()), What::Name("localhost".into())];
        let me = Machine { ip: [127, 0, 0, 1].into(), name: Some("localhost".into()) };
        assert_eq!(resolve(&wanted).await.unwrap(), [me]);
    }
}
