//! IRC: joins a chat server for a moment to learn exactly which software it runs, how many people use
//! it and which channels it has. No channel is entered.
//!
//! Servers only tell their version once a visitor has given a nickname and answered a PING.

use super::talk::{PATIENCE, Talk, random_name, some_of};
use crate::model::{Port, Software};
use crate::net::{Target, printable};
use crate::web::page::looks_local;
use regex::Regex;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::time::timeout;

const MAX_LINES: usize = 3000;

pub async fn check(target: &Target, port: &mut Port) {
    let mut seen = Seen::default();
    // Whatever was heard before the time ran out still counts.
    let _ = timeout(PATIENCE - Duration::from_secs(1), visit(target, port.tls, &mut seen)).await;
    seen.fill(port);
}

async fn visit(target: &Target, tls: bool, seen: &mut Seen) -> Option<()> {
    let mut irc = Talk::open(target, tls).await.ok()?;
    // Before the welcome, servers may spend many seconds looking up our name.
    irc.limit = PATIENCE;
    let nick = random_name();
    irc.send(&format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n")).await.ok()?;
    let mut welcome = false;
    for _ in 0..MAX_LINES {
        let Some(line) = irc.line().await else { break };
        let message = Message::parse(&line);
        seen.learn(&message);
        match message.command {
            "PING" => irc.send(&format!("PONG :{}\r\n", message.last())).await.ok()?,
            "001" | "002" | "003" | "004" if !welcome => {
                welcome = true;
                irc.limit = target.timeout;
                // If the server refuses to list its channels, the answer to our PING marks the end.
                irc.send("VERSION\r\nLIST\r\nPING :end\r\n").await.ok()?;
            }
            "323" | "PONG" | "ERROR" => break,
            _ => {}
        }
    }
    irc.send("QUIT\r\n").await.ok()
}

/// ":irc.acme.htb 322 nick #staff 3 :Lunch?" is from "irc.acme.htb", command "322", four parameters.
struct Message<'a> {
    from: &'a str,
    command: &'a str,
    params: Vec<&'a str>,
}

impl<'a> Message<'a> {
    fn parse(line: &'a str) -> Self {
        let (from, rest) = match line.strip_prefix(':') {
            Some(line) => line.split_once(' ').unwrap_or((line, "")),
            None => ("", line),
        };
        let (words, text) = match rest.split_once(" :") {
            Some((words, text)) => (words, Some(text)),
            None => (rest, None),
        };
        let mut words = words.split_whitespace();
        Message { from, command: words.next().unwrap_or(""), params: words.chain(text).collect() }
    }

    fn param(&self, i: usize) -> &'a str {
        self.params.get(i).copied().unwrap_or("")
    }

    fn last(&self) -> &'a str {
        self.params.last().copied().unwrap_or("")
    }
}

/// Everything the server told us.
#[derive(Default)]
struct Seen {
    server: String,
    software: Option<Software>,
    users: String,
    channels: Vec<String>,
    motd: String,
    refusal: String,
}

impl Seen {
    fn learn(&mut self, m: &Message) {
        let is_number = m.command.len() == 3 && m.command.bytes().all(|b| b.is_ascii_digit());
        if (is_number || m.command == "NOTICE") && !m.from.contains('!') && !m.from.is_empty() {
            self.server = m.from.to_string();
        }
        let version = match m.command {
            // "Your host is irc.acme.htb, running version Unreal3.2.8.1"
            "002" => m.last().split("running version ").nth(1).unwrap_or(""),
            // nick, server name, version, supported modes
            "004" => m.param(2),
            // nick, version, server name
            "351" => m.param(1),
            _ => "",
        };
        if self.software.is_none() {
            self.software = software(version);
        }
        match m.command {
            "251" => self.users = m.last().to_string(),
            "322" if self.channels.len() < 100 => {
                let topic = if m.params.len() > 3 { m.last() } else { "" };
                self.channels.push(format!("{} ({} users) {topic}", m.param(1), m.param(2)));
            }
            "372" if self.motd.len() < 1000 => {
                self.motd += " ";
                self.motd += m.last().trim_start_matches(['-', ' ']);
            }
            "464" => self.refusal = "the server wants a password".into(),
            "ERROR" => {
                self.refusal = m.last().to_string();
                // UnrealIRCd's own words, sent even when it says nothing else.
                const UNREAL: [&str; 2] =
                    ["Throttled: Reconnecting too fast", "Too many unknown connections from your IP"];
                if UNREAL.iter().any(|words| self.refusal.contains(words)) {
                    self.software.get_or_insert(Software::new("UnrealIRCd", "", "irc"));
                }
            }
            _ => {}
        }
    }

    fn fill(self, port: &mut Port) {
        port.add_name(&self.server);
        port.note("name", printable(self.server.as_bytes(), 100));
        port.note("users", printable(self.users.as_bytes(), 100));
        let channels: Vec<String> = self.channels.iter().map(|c| printable(c.as_bytes(), 100)).collect();
        port.hot("channels", some_of(&channels, 8));
        port.note("message", printable(self.motd.as_bytes(), 200));
        // "(Throttled: Reconnecting too fast) -Email admin@acme.htb for more information."
        static ADMIN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"Email ([a-zA-Z0-9._+-]+@([a-zA-Z0-9.-]+)) for more").unwrap());
        if let Some(admin) = ADMIN.captures(&self.refusal) {
            // The mail may well live elsewhere, but names like acme.htb only exist in labs.
            if looks_local(&admin[2], &[]) {
                port.add_name(&admin[2]);
            }
            port.hot("admin", &admin[1]);
        }
        if ["too fast", "oo many"].iter().any(|words| self.refusal.contains(words)) {
            port.note("refused", "too many connections from your address, scan again in a minute");
        } else {
            port.note("refused", printable(self.refusal.as_bytes(), 150));
        }
        if let Some(software) = self.software {
            port.add_software(software);
        }
    }
}

/// Split "Unreal3.2.8.1", "InspIRCd-2.0", "hybrid-1:8.2.24+dfsg.1-1" or "u2.10.12.10" into the
/// product's proper name and its version.
fn software(text: &str) -> Option<Software> {
    static VERSION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^([A-Za-z][A-Za-z_-]*?)?[-_]?(?:\d:)?(\d[\w.+()~-]*)").unwrap());
    let found = VERSION.captures(text)?;
    let name = found.get(1).map_or("", |m| m.as_str());
    let product = match name.to_lowercase().as_str() {
        n if n.starts_with("unreal") => "UnrealIRCd",
        n if n.starts_with("inspircd") => "InspIRCd",
        n if n.starts_with("ngircd") => "ngIRCd",
        n if n.ends_with("hybrid") => "ircd-hybrid",
        "u" => "ircu",
        "" | "irc" => "ircd",
        _ => name,
    };
    Some(Software::new(product, found[2].trim_end_matches(['.', '-']), "irc"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::talk::tests::server_saying;
    use crate::model::Proto;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn learn(lines: &[&str]) -> Port {
        let mut seen = Seen::default();
        lines.iter().for_each(|l| seen.learn(&Message::parse(l)));
        let mut port = Port::new(6667, Proto::Tcp);
        seen.fill(&mut port);
        port
    }

    #[test]
    fn a_single_line_is_enough_for_the_version() {
        let port = learn(&[":irc.pentest-target.thm 004 nick irc.pentest-target.thm Unreal3.2.8.1 \
                            iowghraAsORTVSxNCWqBzvdHtGp lvhopsmntikrRcaqOALQbSeIKVfMCuzNTGj"]);
        assert_eq!(
            (port.software[0].product.as_str(), port.software[0].version.as_str()),
            ("UnrealIRCd", "3.2.8.1")
        );
        assert_eq!(port.names, ["irc.pentest-target.thm"]);
    }

    #[test]
    fn versions_get_their_proper_names() {
        let read = |text: &str| software(text).map(|s| s.label()).unwrap_or_default();
        for (text, label) in [
            ("Unreal3.2.8.1.", "UnrealIRCd 3.2.8.1"),
            ("Unreal3.2.10.6-gs", "UnrealIRCd 3.2.10.6-gs"),
            ("UnrealIRCd-6.1.0", "UnrealIRCd 6.1.0"),
            ("InspIRCd-3", "InspIRCd 3"),
            ("ngircd-21 (x86_64/pc/linux-gnu)", "ngIRCd 21"),
            ("hybrid-1:8.2.24+dfsg.1-1", "ircd-hybrid 8.2.24+dfsg.1-1"),
            ("ircd-hybrid-8.2.26", "ircd-hybrid 8.2.26"),
            ("u2.10.12.10+snircd(1.3.4a)", "ircu 2.10.12.10+snircd(1.3.4a)"),
            ("2.11.2p3", "ircd 2.11.2p3"),
            ("charybdis-4.1.2", "charybdis 4.1.2"),
            ("", ""),
            ("soon", ""),
            ("\x1b[31m3.2", ""),
        ] {
            assert_eq!(read(text), label);
        }
    }

    #[test]
    fn refusals_are_explained() {
        let port = learn(&["ERROR :Closing Link: [10.10.14.5] (Throttled: Reconnecting too fast) \
                            -Email dave@irc.acme.htb for more information."]);
        assert_eq!(port.software[0].label(), "UnrealIRCd");
        assert_eq!(port.names, ["irc.acme.htb"]);
        assert_eq!((port.notes[0].text.as_str(), port.notes[0].hot), ("dave@irc.acme.htb", true));
        assert_eq!(port.notes[1].text, "too many connections from your address, scan again in a minute");
        let port =
            learn(&["ERROR :x (Throttled: Reconnecting too fast) -Email dave@example.com for more info"]);
        assert_eq!((port.names.len(), port.notes[0].text.as_str()), (0, "dave@example.com"));
        let port = learn(&["ERROR :Closing Link: [10.10.14.5] (Too many unknown connections from your IP)"]);
        assert_eq!((port.software[0].label().as_str(), port.notes.len()), ("UnrealIRCd", 1));
        let port = learn(&[
            ":irc.x.htb NOTICE AUTH :*** Looking up your hostname...",
            "ERROR :Closing Link: (No more connections allowed)",
        ]);
        assert_eq!((port.names[0].as_str(), port.software.len()), ("irc.x.htb", 0));
        assert_eq!(port.notes[1].text, "Closing Link: (No more connections allowed)");
        let empty =
            learn(&["", ":", ": ", ":a", " :", "PING", "ERROR", ":a!b@c 004", ":x 322", ":x 372 :\x1b[2J"]);
        assert_eq!(empty.software, []);
    }

    /// A server that insists on an answered PING, like UnrealIRCd with spoof protection.
    #[tokio::test]
    async fn joins_answers_the_ping_and_leaves() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let mut conn = BufReader::new(conn);
            conn.write_all(b":irc.acme.htb NOTICE AUTH :*** Looking up your hostname...\r\n").await.unwrap();
            let mut said = vec![];
            let mut line = String::new();
            while conn.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                let answer = match line.split_whitespace().next().unwrap_or("") {
                    "USER" => "PING :4F2A\r\n",
                    "PONG" => {
                        ":irc.acme.htb 001 zq :Welcome\r\n\
                         :irc.acme.htb 002 zq :Your host is irc.acme.htb, running version Unreal3.2.8.1\r\n\
                         :irc.acme.htb 251 zq :There are 2 users and 0 invisible on 1 servers\r\n\
                         :irc.acme.htb 372 zq :- Hello\r\n:irc.acme.htb 372 zq :- there\r\n"
                    }
                    "LIST" => {
                        ":irc.acme.htb 322 zq #staff 2 :Password is on the wiki\r\n:irc.acme.htb 323 zq :End\r\n"
                    }
                    "PING" => ":irc.acme.htb PONG irc.acme.htb :end\r\n",
                    _ => "",
                };
                conn.write_all(answer.as_bytes()).await.unwrap();
                said.push(line.trim_end().to_string());
                line.clear();
            }
            said
        });
        let mut port = Port::new(addr.port(), Proto::Tcp);
        check(&Target::new(addr.ip(), addr.port(), Duration::from_secs(1)), &mut port).await;
        let said = server.await.unwrap();
        assert_eq!(said[2..], ["PONG :4F2A", "VERSION", "LIST", "PING :end", "QUIT"]);
        let notes: Vec<_> = port.notes.iter().map(|n| (n.label.as_str(), n.text.as_str())).collect();
        assert_eq!(
            notes,
            [
                ("name", "irc.acme.htb"),
                ("users", "There are 2 users and 0 invisible on 1 servers"),
                ("channels", "#staff (2 users) Password is on the wiki"),
                ("message", "Hello there"),
            ]
        );
        assert_eq!(port.software[0].label(), "UnrealIRCd 3.2.8.1");
    }

    #[tokio::test]
    async fn ignores_other_services() {
        for data in [&b"220 ftp ready\r\n"[..], b"\xff\xfe\x00\r\n:\r\n", b""] {
            let target = server_saying(data).await;
            let mut port = Port::new(target.port, Proto::Tcp);
            check(&target, &mut port).await;
            assert_eq!(port, Port::new(target.port, Proto::Tcp));
        }
    }
}
