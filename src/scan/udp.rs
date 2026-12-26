//! UDP services. Silence means nothing over UDP, so each one is asked a question it must answer.

use crate::model::{Command, Issue, Port, Proto, Software, clean_hostname};
use crate::net::{Target, printable};
use regex::Regex;
use std::sync::LazyLock;

/// A UDP service we know how to greet.
struct Question {
    port: u16,
    service: &'static str,
    ask: &'static [u8],
    /// Look at the reply: fill in the port, or return false if this is not the service we expected.
    read: fn(&[u8], &Target, &mut Port) -> bool,
}

const QUESTIONS: [Question; 6] = [
    Question { port: 123, service: "ntp", ask: &NTP, read: |r, _, _| r.len() >= 48 && r[0] & 7 == 4 },
    Question { port: 500, service: "ike", ask: &IKE, read: read_ike },
    Question { port: 623, service: "ipmi", ask: &IPMI, read: read_ipmi },
    Question {
        port: 1194,
        service: "openvpn",
        ask: &OPENVPN,
        read: |r, _, _| r.len() >= 14 && r[0] >> 3 == 8,
    },
    Question { port: 1900, service: "upnp", ask: SSDP, read: read_ssdp },
    Question { port: 5060, service: "sip", ask: SIP, read: read_sip },
];

/// NTP version 3 client request.
const NTP: [u8; 48] = {
    let mut p = [0; 48];
    p[0] = 0x1b;
    p
};

/// IKEv1 main mode, offering 3DES-SHA1 with a pre-shared key and Diffie-Hellman group 2.
const IKE: [u8; 80] = [
    0x5c, 0x0a, 0x7e, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0, 0, 0, 0, 0, 0, 0, // cookies
    1, 0x10, 2, 0, 0, 0, 0, 0, 0, 0, 0, 80, // SA payload, version 1.0, main mode, total length
    0, 0, 0, 52, 0, 0, 0, 1, 0, 0, 0, 1, // SA: 52 bytes, IPsec, identity only
    0, 0, 0, 40, 1, 1, 0, 1, // proposal 1: ISAKMP with one transform
    0, 0, 0, 32, 1, 1, 0, 0, // transform 1: IKE
    0x80, 1, 0, 5, 0x80, 2, 0, 2, 0x80, 3, 0, 1, 0x80, 4, 0, 2, 0x80, 11, 0, 1, 0x80, 12, 0x70, 0x80,
];

/// RMCP "get channel authentication capabilities", asking for IPMI 2.0 data.
const IPMI: [u8; 23] =
    [6, 0, 0xff, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0x20, 0x18, 0xc8, 0x81, 0, 0x38, 0x8e, 4, 0xb5];

/// "Hard reset" that opens every OpenVPN session.
const OPENVPN: [u8; 14] = [0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0];

const SSDP: &[u8] =
    b"M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";

const SIP: &[u8] = b"OPTIONS sip:info@sip SIP/2.0\r\nVia: SIP/2.0/UDP nm;branch=z9hG4bKss1\r\nFrom: <sip:s@s>;tag=r1\r\n\
To: <sip:s@s>\r\nCall-ID: 50000\r\nCSeq: 42 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\nContact: <sip:s@s>\r\n\
Accept: application/sdp\r\n\r\n";

/// The ports with a question here. `crate::checks` has those for DNS, SNMP, TFTP, NetBIOS and SQL Server.
pub fn ports() -> impl Iterator<Item = u16> {
    QUESTIONS.iter().map(|q| q.port)
}

/// Ask the question that belongs to the port.
pub async fn probe(target: &Target) -> Option<Port> {
    let q = QUESTIONS.iter().find(|q| q.port == target.port)?;
    let reply = target.ask_udp(q.ask).await.ok()?;
    let mut port = Port::new(q.port, Proto::Udp);
    port.service = q.service.into();
    (q.read)(&reply, target, &mut port).then_some(port)
}

fn read_ike(reply: &[u8], _: &Target, port: &mut Port) -> bool {
    if reply.len() < 28 || reply[..8] != IKE[..8] {
        return false;
    }
    port.note("vpn", "IPsec VPN login");
    true
}

fn read_ipmi(reply: &[u8], target: &Target, port: &mut Port) -> bool {
    // 4 bytes RMCP, 10 bytes session, 6 bytes header, completion code, channel, auth types, status.
    if reply.len() < 24 || reply[0] != 6 || reply[3] != 7 {
        return false;
    }
    let v2 = reply[20] == 0 && reply[22] & 0x80 != 0;
    port.note("version", if v2 { "IPMI 2.0" } else { "IPMI 1.5" });
    if v2 {
        let ip = target.url_host();
        port.issue(Issue {
            id: "ipmi-hash-dump".into(),
            title: "Server management gives out password hashes".into(),
            what: "IPMI 2.0 sends the password hash of any account to anyone who asks. Collect the hashes, then \
                   crack them on your own computer."
                .into(),
            score: 85,
            commands: vec![Command::new(
                format!("msfconsole -q -x \"use auxiliary/scanner/ipmi/ipmi_dumphashes; set RHOSTS {ip}; run\""),
                "collects the hashes (hashcat mode 7300 cracks them)",
            )],
        });
    }
    true
}

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

fn read_ssdp(reply: &[u8], _: &Target, port: &mut Port) -> bool {
    let text = String::from_utf8_lossy(reply);
    if !text.starts_with("HTTP/1.") {
        return false;
    }
    if let Some(server) = header(&text, "server") {
        port.note("server", printable(server.as_bytes(), 80));
    }
    if let Some(location) = header(&text, "location") {
        port.note("description", printable(location.as_bytes(), 100));
    }
    true
}

fn read_sip(reply: &[u8], _: &Target, port: &mut Port) -> bool {
    let text = String::from_utf8_lossy(reply);
    if !text.starts_with("SIP/2.0") {
        return false;
    }
    if let Some(agent) = header(&text, "server").or_else(|| header(&text, "user-agent")) {
        // "Asterisk PBX 16.2.1~dfsg-1", "FPBX-15.0.16.75(16.2.1)", "3CXPhoneSystem 18.0.3.461"
        static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[ (/-]+v?(\d+\.\d[^ ()]*)").unwrap());
        let agent = printable(agent.as_bytes(), 80);
        let (name, version) = match VERSION.captures(&agent) {
            Some(found) => (&agent[..found.get(0).unwrap().start()], found.get(1).unwrap().as_str()),
            None => (&agent[..], ""),
        };
        if name.split(' ').any(|word| clean_hostname(word).is_some()) {
            port.banner = agent; // the name of a machine, not of a product
        } else {
            port.add_software(Software::new(name.trim_end_matches(" PBX"), version, "sip header"));
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn read(f: fn(&[u8], &Target, &mut Port) -> bool, reply: &[u8]) -> Option<Port> {
        let target = Target::new("10.10.10.3".parse().unwrap(), 1, Duration::from_secs(1));
        let mut port = Port::new(1, Proto::Udp);
        f(reply, &target, &mut port).then_some(port)
    }

    #[test]
    fn sip_agents() {
        let label = |agent: &str| {
            let reply = format!("SIP/2.0 200 OK\r\nVia: x\r\nServer: {agent}\r\n\r\n");
            read(read_sip, reply.as_bytes()).unwrap().software[0].label()
        };
        assert_eq!(label("Asterisk PBX 16.2.1~dfsg-1"), "Asterisk 16.2.1~dfsg-1");
        assert_eq!(label("FPBX-15.0.16.75(16.2.1)"), "FPBX 15.0.16.75");
        assert_eq!(label("kamailio (5.2.1 (x86_64/linux))"), "kamailio 5.2.1");
        assert_eq!(label("3CXPhoneSystem 18.0.3.461 (4213)"), "3CXPhoneSystem 18.0.3.461");
        assert_eq!(label("AVM FRITZ!Box 7490 113.07.29"), "AVM FRITZ!Box 7490 113.07.29");
        assert_eq!(label("snom370/8.7.3.25"), "snom370 8.7.3.25");
        assert_eq!(label("2N"), "2N");
        assert_eq!(label("Cisco"), "Cisco");
        let port = read(read_sip, b"SIP/2.0 200 OK\r\nServer: PBX pbx01.acme.local 16.2.1\r\n\r\n").unwrap();
        assert_eq!((port.software.len(), port.banner.as_str()), (0, "PBX pbx01.acme.local 16.2.1"));
    }

    #[test]
    fn ipmi_2_is_reported_and_junk_is_not() {
        let mut r = vec![
            6, 0, 0xff, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0x81, 0x1c, 0x63, 0x20, 0, 0x38, 0, 1, 0x97, 4,
        ];
        assert_eq!(read(read_ipmi, &r).unwrap().issues.len(), 1);
        r[22] = 0x17;
        assert_eq!(read(read_ipmi, &r).unwrap().issues.len(), 0);
        assert!(read(read_ipmi, &r[..20]).is_none());
        assert!(read(read_ike, &[0; 40]).is_none());
    }

    /// The length fields inside the hand-written packets must add up.
    #[test]
    fn packets_are_well_formed() {
        assert_eq!(usize::from(IKE[27]), IKE.len());
        assert_eq!(usize::from(IKE[31]), IKE.len() - 28);
        assert_eq!(usize::from(IKE[43]), IKE.len() - 40);
        assert_eq!(usize::from(IKE[51]), IKE.len() - 48);
        let sum = |b: &[u8]| b.iter().fold(0u8, |a, x| a.wrapping_add(*x));
        assert_eq!(usize::from(IPMI[13]), IPMI.len() - 14);
        assert_eq!((sum(&IPMI[14..17]), sum(&IPMI[17..])), (0, 0));
    }
}
