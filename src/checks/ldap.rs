//! LDAP, the address book of a network (ports 389 and 3268, over TLS 636 and 3269).
//!
//! Every server introduces itself to strangers: which domain it serves, its own name and who made
//! it. Badly set up ones also let strangers search, which gives away the account names.

use super::ber::{INTEGER, OCTETS, Reader, SEQUENCE, header, tlv};
use super::ntlm::{self, Challenge};
use crate::model::{Command, Issue, Port, Software, shell_quote};
use crate::net::{Conn, Target, printable, read_n, within};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

// Kinds of values.
const BOOL: u8 = 0x01;
const ENUM: u8 = 0x0a;
const SET: u8 = 0x31;

// Requests and answers.
const BIND: u8 = 0x60;
const SEARCH: u8 = 0x63;
const ENTRY: u8 = 0x64;
const REFERRAL: u8 = 0x73;

// How far a search goes.
const THIS_ENTRY: u8 = 0;
const EVERYTHING_BELOW: u8 = 2;

/// What we ask a server about itself.
const ABOUT: [&str; 9] = [
    "objectClass",
    "namingContexts",
    "defaultNamingContext",
    "dnsHostName",
    "domainFunctionality",
    "domainControllerFunctionality",
    "supportedCapabilities",
    "vendorName",
    "vendorVersion",
];

pub async fn check(target: &Target, port: &mut Port) {
    // Every answer has its own time limit. This one is for servers that never stop answering.
    let _ = timeout(Duration::from_secs(10), talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let conn = target.open(port.tls).await.ok()?;
    let mut server = Server { conn, wait: target.timeout, id: 0 };
    let about = server.search("", THIS_ENTRY, &present("objectClass"), &ABOUT).await?.into_iter().next()?;
    let active_directory = about.is_active_directory();
    about.describe(port);
    let base = about.base();
    if !base.is_empty() && server.log_in_as_nobody().await? {
        look_around(&mut server, base, active_directory, target, port).await?;
    }
    if active_directory {
        // Start a Windows login and leave it at that: the answer tells the exact Windows build.
        const WINDOWS_LOGIN: u8 = 0x8a;
        const PRODUCT: &str = "Microsoft Windows Active Directory LDAP";
        let (_, answer) = server.bind(&tlv(WINDOWS_LOGIN, &ntlm::negotiate(0))).await?;
        Challenge::find(&answer)?.describe_windows(port, PRODUCT, "ldap");
    }
    Some(())
}

/// Search as nobody. If anything comes back, everyone on the network can do the same.
async fn look_around(
    server: &mut Server,
    base: &str,
    ad: bool,
    target: &Target,
    port: &mut Port,
) -> Option<()> {
    const WANTED: [&str; 3] = ["sAMAccountName", "uid", "userPassword"];
    // On Active Directory this number means "account of a person", not of a computer or group.
    let people = if ad { equal("sAMAccountType", "805306368") } else { present("uid") };
    let mut found = server.search(base, EVERYTHING_BELOW, &people, &WANTED).await?;
    if found.is_empty() {
        found = server.search(base, EVERYTHING_BELOW, &present("objectClass"), &WANTED).await?;
        if found.len() < 2 {
            return Some(()); // the base itself, which we know already
        }
    }

    const EVERYWHERE: [&str; 4] = ["Administrator", "Guest", "krbtgt", "DefaultAccount"];
    let mut names: Vec<&str> =
        found.iter().map(|e| e.first(if ad { WANTED[0] } else { WANTED[1] })).collect();
    names.retain(|n| !n.is_empty());
    names.sort_by_key(|n| EVERYWHERE.contains(n));
    names.truncate(5);
    let passwords = found.iter().any(|e| !e.first("userPassword").is_empty());

    let tool = if port.tls { "LDAPTLS_REQCERT=never ldapsearch" } else { "ldapsearch" };
    let (scheme, usual) = if port.tls { ("ldaps", 636) } else { ("ldap", 389) };
    let number = if target.port == usual { String::new() } else { format!(":{}", target.port) };
    let search =
        format!("{tool} -x -LLL -H {scheme}://{}{number} -b {}", target.url_host(), shell_quote(base));
    let mut commands = vec![Command::new(search.clone(), "Show everything in the directory")];
    let mut what = String::from("Anyone can search it");
    if !names.is_empty() {
        what += &format!(" and list the user names, for example {}", names.join(", "));
        let filter = if ad { "'(objectClass=user)' sAMAccountName" } else { "'(uid=*)' uid" };
        let run = format!("{search} {filter} description");
        commands.insert(0, Command::new(run, "List the user names. Descriptions sometimes hold passwords"));
    }
    if passwords {
        what += ". Password hashes are readable too: crack them offline with john or hashcat";
        let run = format!("{search} '(userPassword=*)' uid userPassword");
        commands.insert(0, Command::new(run, "Show the password hashes"));
    }
    port.issue(Issue {
        id: "ldap-anonymous".into(),
        title: "The user directory can be read without a password".into(),
        what: what + ".",
        score: if passwords {
            88
        } else if names.is_empty() {
            55
        } else {
            68
        },
        commands,
    });
    Some(())
}

/// One entry of the directory: attributes with their values.
#[derive(Debug, Default)]
struct Entry(Vec<(String, Vec<String>)>);

impl Entry {
    fn read(body: &[u8]) -> Option<Entry> {
        const MOST: usize = 50;
        let mut parts = Reader(body);
        parts.get(OCTETS)?; // its name
        let attribute = |(_, one): (u8, &[u8])| {
            let mut parts = Reader(one);
            let name = printable(parts.get(OCTETS)?, 60);
            let values = Reader(parts.get(SET)?).take(MOST).map(|(_, value)| printable(value, 200));
            Some((name, values.collect()))
        };
        Some(Entry(Reader(parts.get(SEQUENCE)?).take(MOST).filter_map(attribute).collect()))
    }

    fn all(&self, name: &str) -> &[String] {
        self.0.iter().find(|(have, _)| have.eq_ignore_ascii_case(name)).map_or(&[], |(_, values)| values)
    }

    fn first(&self, name: &str) -> &str {
        self.all(name).first().map_or("", String::as_str)
    }

    /// Samba can be a domain controller too, and says so in the same way.
    fn is_active_directory(&self) -> bool {
        self.all("supportedCapabilities").iter().any(|c| c == "1.2.840.113556.1.4.800")
    }

    /// Where the interesting part of the directory starts: "DC=htb,DC=local".
    fn base(&self) -> &str {
        match self.first("defaultNamingContext") {
            "" => self.first("namingContexts"),
            base => base,
        }
    }

    /// Write what a server says about itself onto the port.
    fn describe(&self, port: &mut Port) {
        let domain = domain_of(self.base());
        port.add_name(self.first("dnsHostName"));
        port.add_name(&domain);
        let vendor = self.first("vendorName");
        if vendor.starts_with("Samba") {
            port.add_software(Software::new("Samba", "", "ldap"));
        } else if self.all("objectClass").iter().any(|c| c == "OpenLDAProotDSE") {
            port.add_software(Software::new("OpenLDAP", "", "ldap"));
        } else {
            let (product, version) = split_version(vendor, self.first("vendorVersion"));
            port.add_software(Software::new(product, version, "ldap"));
        }
        if !self.is_active_directory() {
            port.note("base dn", self.all("namingContexts").join(" and "));
            return;
        }
        let windows = |level| windows_of_level(self.first(level)).unwrap_or("unknown");
        port.note("domain", format!("{domain} (Active Directory, level {})", windows("domainFunctionality")));
        port.set_domain(&domain);
        port.os = match windows("domainControllerFunctionality") {
            _ if vendor.starts_with("Samba") => None,
            "unknown" => None,
            // The two versions after it brought no new level.
            "2016" => Some("Windows Server 2016 to 2022".into()),
            version => Some(format!("Windows Server {version}")),
        };
    }
}

/// "DC=htb,DC=local" is the domain htb.local.
fn domain_of(base: &str) -> String {
    let base = base.to_ascii_lowercase();
    base.split(',').filter_map(|part| part.trim().strip_prefix("dc=")).collect::<Vec<_>>().join(".")
}

/// "389-Directory/1.4.4.11" and "OpenDJ Server 2.6.0" hold both. Others only give a version.
fn split_version<'a>(vendor: &'a str, version: &'a str) -> (&'a str, &'a str) {
    let is_split = |(at, _): &(usize, &str)| version[at + 1..].starts_with(|c: char| c.is_ascii_digit());
    match version.match_indices(['/', ' ']).find(is_split) {
        Some((at, _)) => (&version[..at], &version[at + 1..]),
        None => (vendor, version),
    }
}

/// Active Directory levels are named after the Windows Server that introduced them.
fn windows_of_level(level: &str) -> Option<&'static str> {
    Some(match level {
        "0" => "2000",
        "2" => "2003",
        "3" => "2008",
        "4" => "2008 R2",
        "5" => "2012",
        "6" => "2012 R2",
        "7" => "2016",
        "10" => "2025",
        _ => return None,
    })
}

/// Filter: the entry has this attribute.
fn present(attribute: &str) -> Vec<u8> {
    tlv(0x87, attribute.as_bytes())
}

/// Filter: the attribute has exactly this value.
fn equal(attribute: &str, value: &str) -> Vec<u8> {
    tlv(0xa3, &[tlv(OCTETS, attribute.as_bytes()), tlv(OCTETS, value.as_bytes())].concat())
}

struct Server {
    conn: Conn,
    wait: Duration,
    /// Number of our last request. Answers repeat it.
    id: u8,
}

impl Server {
    /// Find at most 10 entries.
    async fn search(
        &mut self,
        base: &str,
        scope: u8,
        filter: &[u8],
        attributes: &[&str],
    ) -> Option<Vec<Entry>> {
        const NEVER: u8 = 0;
        const NO: u8 = 0;
        let seconds = self.wait.as_secs().clamp(1, 9) as u8;
        let attributes: Vec<u8> = attributes.iter().flat_map(|a| tlv(OCTETS, a.as_bytes())).collect();
        let request = [
            tlv(OCTETS, base.as_bytes()),
            tlv(ENUM, &[scope]),
            tlv(ENUM, &[NEVER]), // follow aliases
            tlv(INTEGER, &[10]),
            tlv(INTEGER, &[seconds]),
            tlv(BOOL, &[NO]), // leave out the values
            filter.to_vec(),
            tlv(SEQUENCE, &attributes),
        ];
        Some(self.ask(&tlv(SEARCH, &request.concat())).await?.0)
    }

    async fn log_in_as_nobody(&mut self) -> Option<bool> {
        const EMPTY_PASSWORD: [u8; 2] = [0x80, 0];
        const OK: &[u8] = &[0];
        let (_, answer) = self.bind(&EMPTY_PASSWORD).await?;
        Some(Reader(&answer).get(ENUM) == Some(OK))
    }

    /// Log in without a name. `proof` is what stands in for the password.
    async fn bind(&mut self, proof: &[u8]) -> Option<(Vec<Entry>, Vec<u8>)> {
        self.ask(&tlv(BIND, &[&tlv(INTEGER, &[3]), &tlv(OCTETS, b""), proof].concat())).await
    }

    /// Send a request. Gives the entries that came back and the message that ended the answer.
    async fn ask(&mut self, request: &[u8]) -> Option<(Vec<Entry>, Vec<u8>)> {
        const MOST_MESSAGES: usize = 50;
        self.id += 1;
        let message = tlv(SEQUENCE, &[&tlv(INTEGER, &[self.id]), request].concat());
        within(self.wait, self.conn.write_all(&message)).await.ok()?;
        let mut entries = Vec::new();
        for _ in 0..MOST_MESSAGES {
            let message = self.read().await?;
            let mut parts = Reader(&message);
            let ours = parts.get(INTEGER)?.last() == Some(&self.id);
            match parts.next()? {
                (ENTRY, body) if ours => entries.extend(Entry::read(body)),
                (REFERRAL, _) => {}
                (_, body) if ours => return Some((entries, body.to_vec())),
                _ => {}
            }
        }
        None
    }

    async fn read(&mut self) -> Option<Vec<u8>> {
        const LONGEST: usize = 256 * 1024;
        /// Covers every length field, and no answer is shorter.
        const HEAD: usize = 6;
        let mut message = read_n(&mut self.conn, HEAD, self.wait).await.ok()?;
        let (kind, start, len) = header(&message)?;
        if kind != SEQUENCE || len > LONGEST {
            return None;
        }
        let missing = (start + len).checked_sub(HEAD)?;
        message.extend(read_n(&mut self.conn, missing, self.wait).await.ok()?);
        Some(message.split_off(start))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::ntlm::tests::{CICADA, sample};
    use crate::model::Proto;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    const WAIT: Duration = Duration::from_millis(300);
    const FOUND: u8 = 0x65;
    const LOGGED_IN: u8 = 0x61;

    type Message = (u8, Vec<u8>);

    /// Lengths the way Active Directory writes them.
    fn long(tag: u8, value: &[u8]) -> Vec<u8> {
        [&[tag, 0x84][..], &(value.len() as u32).to_be_bytes(), value].concat()
    }

    fn entry(attributes: &[(&str, &[&str])]) -> Message {
        let attribute = |(name, values): &(&str, &[&str])| {
            let values: Vec<u8> = values.iter().flat_map(|v| tlv(OCTETS, v.as_bytes())).collect();
            long(SEQUENCE, &[tlv(OCTETS, name.as_bytes()), long(SET, &values)].concat())
        };
        let list: Vec<u8> = attributes.iter().flat_map(attribute).collect();
        (ENTRY, [tlv(OCTETS, b"CN=x"), long(SEQUENCE, &list)].concat())
    }

    fn done(kind: u8, code: u8, text: &[u8]) -> Message {
        (kind, [tlv(ENUM, &[code]), tlv(OCTETS, text), tlv(OCTETS, b"")].concat())
    }

    /// A domain controller. `people` is what it shows to strangers.
    fn controller(kind: u8, request: &[u8], base: &str, people: Vec<Message>) -> Vec<Message> {
        match (kind, request) {
            (BIND, [.., 0x80, 0]) => vec![done(LOGGED_IN, 0, b"")],
            (BIND, _) => vec![done(LOGGED_IN, 0, &sample(0x1_0000, &CICADA, (10, 0, 20348)))],
            (_, [OCTETS, 0, ..]) => vec![
                entry(&[
                    ("defaultNamingContext", &[base]),
                    ("dnsHostName", &["CICADA-DC.cicada.htb"]),
                    ("domainFunctionality", &["6"]),
                    ("domainControllerFunctionality", &["7"]),
                    ("supportedCapabilities", &["1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1670"]),
                ]),
                done(FOUND, 0, b""),
            ],
            _ if people.is_empty() => vec![done(FOUND, 1, b"000004DC: LdapErr: DSID-0C090A5C")],
            _ => [people, vec![(REFERRAL, tlv(OCTETS, b"ldap://x")), done(FOUND, 4, b"")]].concat(),
        }
    }

    /// Check a server that answers with `answer`, every message changed by `damage` on its way.
    async fn scan(
        answer: impl Fn(u8, &[u8]) -> Vec<Message> + Send + Sync + 'static,
        damage: impl Fn(Vec<u8>) -> Vec<u8> + Send + Sync + 'static,
    ) -> Port {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let script = Arc::new((answer, damage));
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut client = Server { conn: Conn::Plain(stream), wait: WAIT, id: 0 };
            while let Some(request) = client.read().await {
                let mut parts = Reader(&request);
                let id = parts.get(INTEGER).unwrap();
                let (kind, body) = parts.next().unwrap();
                for (kind, body) in (script.0)(kind, body) {
                    let message = [tlv(INTEGER, &[0, 0, 0, id[0]]), long(kind, &body)].concat();
                    client.conn.write_all(&(script.1)(long(SEQUENCE, &message))).await.ok();
                }
            }
        });
        let mut port = Port::new(addr.port(), Proto::Tcp);
        check(&Target::new(addr.ip(), addr.port(), WAIT), &mut port).await;
        port
    }

    #[tokio::test]
    async fn a_closed_domain_controller_only_introduces_itself() {
        let port = scan(|k, r| controller(k, r, "DC=cicada,DC=htb", vec![]), |m| m).await;
        assert_eq!(port.domain.as_deref(), Some("cicada.htb"));
        assert_eq!(port.names, ["cicada-dc.cicada.htb", "cicada.htb"]);
        assert_eq!(port.os.as_deref(), Some("Windows Server 2022"), "the login knows better than the level");
        let notes: Vec<_> = port.notes.iter().map(|n| format!("{}: {}", n.label, n.text)).collect();
        assert_eq!(
            notes,
            ["domain: cicada.htb (Active Directory, level 2012 R2)", "os: Windows Server 2022 (build 20348)"]
        );
        assert_eq!(
            port.software,
            [Software::new("Microsoft Windows Active Directory LDAP", "10.0.20348", "ldap")]
        );
        assert!(port.issues.is_empty());
    }

    #[tokio::test]
    async fn an_open_directory_is_reported() {
        let people = || {
            let names = ["Guest", "", "emily\x1b[2J", "michael.wrightson"];
            names.iter().map(|n| entry(&[("sAMAccountName", &[n])])).collect()
        };
        let port = scan(move |k, r| controller(k, r, "DC=it's,DC=htb", people()), |m| m).await;
        let issue = &port.issues[0];
        assert_eq!(issue.score, 68);
        assert_eq!(
            issue.what,
            "Anyone can search it and list the user names, for example emily [2J, michael.wrightson, Guest."
        );
        let search =
            format!(r"ldapsearch -x -LLL -H ldap://127.0.0.1:{} -b 'DC=it'\''s,DC=htb'", port.number);
        assert_eq!(
            issue.commands[0].run,
            format!("{search} '(objectClass=user)' sAMAccountName description")
        );
        assert_eq!(issue.commands[1].run, search);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn damaged_and_endless_answers_are_survived() {
        let people = || (0..60).map(|_| entry(&[("uid", &["x"])])).collect::<Vec<_>>();
        let mut runs = Vec::new();
        for seed in 0..300usize {
            let answer = move |k, r: &[u8]| controller(k, r, "DC=a", people());
            runs.push(tokio::spawn(scan(answer, move |mut message| {
                let at = seed.wrapping_mul(7919) % message.len();
                match seed % 3 {
                    0 => message[at] ^= 1 << (seed % 8),
                    1 => message[at] = 0xff,
                    _ => message.truncate(at),
                }
                message
            })));
        }
        for run in runs {
            timeout(Duration::from_secs(12), run).await.expect("must end").expect("must not panic");
        }
        let flood = scan(move |k, r| controller(k, r, "DC=a,DC=b", people()), |m| m).await;
        assert!(flood.issues.is_empty(), "nobody sends 60 entries when asked for 10");
    }

    #[test]
    fn vendors_and_bases_are_taken_apart() {
        let split = |version| split_version("Example Inc.", version);
        assert_eq!(split("389-Directory/1.4.4.11 B2021.042"), ("389-Directory", "1.4.4.11 B2021.042"));
        assert_eq!(split("OpenDJ Server 2.6.0"), ("OpenDJ Server", "2.6.0"));
        assert_eq!(split("2.0.0.AM26"), ("Example Inc.", "2.0.0.AM26"));
        assert_eq!(split("é/"), ("Example Inc.", "é/"));
        assert_eq!(domain_of("OU=People, DC=Example,DC=org"), "example.org");
        assert_eq!(domain_of("o=ipaca"), "");
    }
}
