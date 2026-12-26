//! Reads the XML that `nmap -oX` writes, so old scans can be ranked without scanning again.

use crate::detect::os;
use crate::model::{Host, Port, Proto, Software, clean_hostname};
use crate::net::printable;
use crate::web::tech;
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub fn parse(text: &str) -> Result<Vec<Host>, String> {
    // nmap writes a harmless <!DOCTYPE nmaprun> but never an entity, because those can fill the memory.
    if text.contains("<!ENTITY") {
        return Err("this XML file was not made by nmap".into());
    }
    let options = ParsingOptions { allow_dtd: true, nodes_limit: 5_000_000, ..Default::default() };
    let doc =
        Document::parse_with_options(text, options).map_err(|e| format!("not a valid XML file: {e}"))?;
    let root = doc.root_element();
    if !root.has_tag_name("nmaprun") {
        return Err("this XML file was not made by nmap".into());
    }
    let tcp = root.children().find(|n| n.has_tag_name("scaninfo") && n.attribute("protocol") == Some("tcp"));
    let scanned = tcp.and_then(|n| n.attribute("numservices")?.parse().ok()).unwrap_or(0);
    // Without -sV every name is only looked up by port number.
    let asked = root.descendants().any(|n| n.attribute("method") == Some("probed"));
    let mut hosts: BTreeMap<IpAddr, Host> = BTreeMap::new();
    for node in root.children().filter(|n| n.has_tag_name("host")) {
        read_host(node, asked, &mut hosts);
    }
    for host in hosts.values_mut() {
        host.scanned = scanned;
        host.os = os::decide(host, None).or(host.os.take());
        host.ports.sort_by_key(|p| (p.proto, p.number, p.service.is_empty()));
        host.ports.dedup_by_key(|p| (p.proto, p.number));
    }
    Ok(hosts.into_values().collect())
}

fn child<'a>(node: Node<'a, 'a>, name: &str) -> Option<Node<'a, 'a>> {
    node.children().find(|n| n.has_tag_name(name))
}

fn is_guess(service: Node) -> bool {
    service.attribute("method") == Some("table")
}

/// Add what this part of the file says to its machine: masscan writes a <host> for every port.
fn read_host(node: Node, asked: bool, hosts: &mut BTreeMap<IpAddr, Host>) -> Option<()> {
    let mut addresses = node.children().filter(|n| n.has_tag_name("address"));
    let ip = addresses.find(|a| a.attribute("addrtype") != Some("mac"))?.attribute("addr")?;
    // It ends up in commands, so nothing but an address will do.
    let ip: IpAddr = ip.parse().ok()?;
    let is_open = |n: &Node| child(*n, "state").is_some_and(|s| s.attribute("state") == Some("open"));
    let open: Vec<Node> = child(node, "ports")?.children().filter(is_open).collect();
    let mut ports: Vec<Port> = open.iter().filter_map(|port| read_port(*port, asked)).collect();
    if let Some(version) = samba_version(node) {
        for port in ports.iter_mut().filter(|p| p.service == "smb") {
            // "Samba smbd 3.X - 4.X" is all that nmap knows without its script.
            port.software.retain(|sw| !sw.product.contains("Samba"));
            port.add_software(Software::new("Samba", &version, "nmap"));
        }
    }
    if ports.is_empty() {
        return None;
    }
    let host = hosts.entry(ip).or_insert_with(|| Host::new(ip.to_string()));
    host.ports.extend(ports);
    for name in node.descendants().filter(|n| n.has_tag_name("hostname")) {
        if let Some(name) = name.attribute("name").and_then(clean_hostname)
            && !host.names.contains(&name)
        {
            host.names.push(name);
        }
    }
    let guess = node.descendants().find(|n| n.has_tag_name("osmatch")).and_then(|n| n.attribute("name"));
    host.os = guess.map(|g| printable(g.as_bytes(), 60)).or(host.os.take());
    if !asked
        && host.remarks.is_empty()
        && open.iter().any(|port| child(*port, "service").is_some_and(is_guess))
    {
        let remark =
            "nmap recognised nothing here, so the service names are only guesses from the port numbers.";
        host.remarks.push(remark.into());
    }
    Some(())
}

/// What the script smb-os-discovery found out: "OS: Unix (Samba 3.0.20-Debian)".
fn samba_version(host: Node) -> Option<String> {
    let mut scripts = host.descendants().filter(|n| n.has_tag_name("script"));
    let script = scripts.find(|n| n.attribute("id") == Some("smb-os-discovery"))?;
    let (_, rest) = script.attribute("output")?.split_once("(Samba ")?;
    let version = printable(rest.split_once(')')?.0.as_bytes(), 60);
    version.starts_with(|c: char| c.is_ascii_digit()).then_some(version)
}

/// A TCP or UDP port. Other scans have "ports" too, but there it is the number of a protocol.
fn read_port(node: Node, asked: bool) -> Option<Port> {
    let proto = match node.attribute("protocol")? {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        _ => return None,
    };
    let number = node.attribute("portid")?.parse().ok().filter(|number| *number > 0)?;
    let mut port = Port::new(number, proto);
    let clean = |text: Option<&str>| printable(text.unwrap_or_default().as_bytes(), 120);
    if let Some(service) = child(node, "service") {
        let name = clean(service.attribute("name"));
        port.service = crate::detect::friendly(&name).to_string();
        if asked && is_guess(service) {
            port.service += "?"; // as nmap shows it
        }
        port.tls = service.attribute("tunnel") == Some("ssl");
        let product = clean(service.attribute("product"));
        let (mut version, extra) =
            (clean(service.attribute("version")), clean(service.attribute("extrainfo")));
        if extra.starts_with('(') && !version.is_empty() {
            version = format!("{version} {extra}");
        }
        port.add_name(service.attribute("hostname").unwrap_or_default());
        let system = clean(service.attribute("ostype"));
        port.os = os::from_software(&product, &version).or(Some(system)).filter(|os| !os.is_empty());
        port.add_software(Software::new(product, version, "nmap"));
    }
    for script in node.children().filter(|n| n.has_tag_name("script")) {
        let output = clean(script.attribute("output"));
        match script.attribute("id").unwrap_or_default() {
            "http-title" => port.note("title", output),
            "http-generator" => {
                // "WordPress 5.2.4", "Drupal 7 (http://drupal.org)"
                let text = output.split(" (").next().unwrap_or_default();
                let (product, version) = match text.rsplit_once(' ') {
                    Some((p, v)) if v.starts_with(|c: char| c.is_ascii_digit()) => (p, v),
                    _ => (text, ""),
                };
                port.add_software(Software::new(product, version, "page source"));
            }
            "ftp-anon" if output.contains("login allowed") => port.hot("login", "anonymous login works"),
            "http-robots.txt" => port.note("robots.txt", output),
            "http-server-header" => {
                // One header per line: "Apache/2.4.49 (Unix) PHP/5.2.4"
                let mut found = Vec::new();
                for header in script.attribute("output").unwrap_or_default().lines().take(10) {
                    tech::read_server(&clean(Some(header)), &mut found);
                }
                found.into_iter().for_each(|sw| port.add_software(sw));
            }
            _ => {}
        }
    }
    Some(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_sample_scan() {
        let hosts = parse(include_str!("../examples/sample_scan.xml")).unwrap();
        assert_eq!(hosts.len(), 1);
        let labels: Vec<String> =
            hosts[0].ports.iter().flat_map(|p| &p.software).map(|s| s.label()).collect();
        assert!(labels.contains(&"vsftpd 2.3.4".to_string()), "{labels:?}");
        assert!(hosts[0].ports.iter().any(|p| p.service == "smb"), "{:?}", hosts[0].ports);
        // Only the scripts know these.
        for exact in ["Samba 3.0.20-Debian", "PHP 5.2.4"] {
            assert!(labels.contains(&exact.to_string()), "{labels:?}");
        }
        assert!(!labels.iter().any(|l| l.contains("3.X")), "{labels:?}");
        assert_eq!(labels.iter().filter(|l| l.starts_with("Apache httpd")).count(), 1, "{labels:?}");
    }

    #[test]
    fn other_files_are_refused() {
        assert!(parse("hello").is_err());
        assert!(parse("<html></html>").unwrap_err().contains("not made by nmap"));
        assert!(parse("<nmaprun><host><ports/></host></nmaprun>").unwrap().is_empty());
        let bomb = "<!DOCTYPE nmaprun [<!ENTITY a 'aaaa'>]><nmaprun args='&a;&a;&a;'/>";
        assert!(parse(bomb).unwrap_err().contains("not made by nmap"));
    }

    /// Hosts made of (address, protocol, port, the rest of its service).
    fn file(ports: &[(&str, &str, u32, &str)]) -> String {
        let host = |(addr, protocol, number, service): &(&str, &str, u32, &str)| {
            format!(
                "<host><address addr=\"{addr}\" addrtype=\"ipv4\"/><ports><port protocol='{protocol}' \
                portid='{number}'><state state='open'/><service {service}/></port></ports></host>"
            )
        };
        let hosts: String = ports.iter().map(host).collect();
        format!("<nmaprun><scaninfo protocol='tcp' numservices='1000'/>{hosts}</nmaprun>")
    }

    #[test]
    fn one_machine_is_one_host() {
        let hosts = parse(&file(&[
            ("10.0.0.5", "tcp", 80, ""),
            ("10.0.0.4", "tcp", 22, "name='ssh'"),
            ("10.0.0.5", "tcp", 22, ""),
            ("10.0.0.5", "tcp", 22, "name='ssh'"),
            ("10.0.0.5", "sctp", 80, "name='http'"),
            ("10.0.0.5", "ip", 1, "name='icmp'"),
            ("10.0.0.5", "tcp", 0, "name='http'"),
        ]))
        .unwrap();
        let ports = |h: &Host| h.ports.iter().map(|p| (p.number, p.service.clone())).collect::<Vec<_>>();
        assert_eq!(hosts.iter().map(|h| h.addr.as_str()).collect::<Vec<_>>(), ["10.0.0.4", "10.0.0.5"]);
        assert_eq!(ports(&hosts[1]), [(22, "ssh".to_string()), (80, String::new())]);
        assert_eq!(hosts[1].scanned, 1000);
    }

    #[test]
    fn a_crafted_file_cannot_write_into_commands_or_the_terminal() {
        assert_eq!(parse(&file(&[("10.0.0.5';id;'", "tcp", 80, "")])).unwrap(), []);
        let hosts = parse(&file(&[("::1", "tcp", 80, "name='http' ostype='Linux&#x9b;31m'")])).unwrap();
        assert_eq!(hosts[0].os.as_deref(), Some("Linux 31m"));
    }

    #[test]
    fn guesses_are_marked() {
        let guess = ("10.0.0.5", "tcp", 3000, "name='ppp' method='table'");
        let plain = &parse(&file(&[guess])).unwrap()[0];
        assert_eq!((plain.ports[0].service.as_str(), plain.remarks.len()), ("ppp", 1));
        let known = ("10.0.0.5", "tcp", 22, "name='ssh' method='probed'");
        let asked = &parse(&file(&[guess, known])).unwrap()[0];
        assert_eq!((asked.ports[1].service.as_str(), asked.remarks.len()), ("ppp?", 0));
    }
}
