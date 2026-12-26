//! The data every part of the tool passes around.

use crate::net::printable;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    #[default]
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// A product and version running on a port, e.g. `vsftpd` `2.3.4`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Software {
    /// Product name as people write it: "vsftpd", "Apache httpd", "WordPress Plugin Mail Masta".
    pub product: String,
    /// Version exactly as the service reported it: "7.4p1 Debian 10+deb9u7". Empty if unknown.
    pub version: String,
    /// Where it was learned: "banner", "http header", "page source", "smb"...
    pub source: String,
    /// Address of the folder a web application lives in: "http://10.10.10.3/blog/".
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub url: String,
}

impl Software {
    pub fn new(product: impl Into<String>, version: impl Into<String>, source: &str) -> Self {
        let (product, version, source) = (product.into(), version.into(), source.into());
        Software { product, version, source, url: String::new() }
    }

    /// "vsftpd 2.3.4", or just "vsftpd" when the version is unknown.
    pub fn label(&self) -> String {
        if self.version.is_empty() {
            self.product.clone()
        } else {
            format!("{} {}", self.product, self.version)
        }
    }
}

/// A fact shown next to a port, e.g. label "title", text "Login - Acme".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub label: String,
    pub text: String,
    /// Worth highlighting: this fact helps an attacker.
    pub hot: bool,
}

/// A command the user can copy and paste, and what it does in a few words.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub run: String,
    pub why: String,
}

impl Command {
    pub fn new(run: impl Into<String>, why: impl Into<String>) -> Self {
        Command { run: run.into(), why: why.into() }
    }
}

/// Quote a word for a POSIX shell, only when it needs it.
pub fn shell_quote(word: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "-_./:@%+=,".contains(c);
    if !word.is_empty() && word.chars().all(safe) {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// Something wrong that was *confirmed* by talking to the service, with no version guessing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    /// Stable slug for scripts: "ftp-anonymous".
    pub id: String,
    /// Short headline: "Anonymous FTP login works".
    pub title: String,
    /// One or two plain sentences: what it means and what it gives you.
    pub what: String,
    /// 0-100, on the same scale as exploits.
    pub score: u8,
    pub commands: Vec<Command>,
}

/// One open port and everything learned about it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub number: u16,
    pub proto: Proto,
    /// The service is wrapped in TLS.
    pub tls: bool,
    /// Short service name: "http", "ssh", "smb". Empty when it could not be identified.
    pub service: String,
    /// What runs here, most important first.
    pub software: Vec<Software>,
    pub notes: Vec<Note>,
    pub issues: Vec<Issue>,
    /// Bugs, by CVE or by the id of the issue, that a check has a definite answer about. What the
    /// version suggests about them no longer matters.
    #[serde(skip)]
    pub settled: Vec<&'static str>,
    /// Address of the website, as a visitor ends up there: "http://unika.htb/".
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub url: String,
    /// Hostnames this port gave away (certificate, redirect, SMB...).
    pub names: Vec<String>,
    /// Active Directory domain, if this port revealed one.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub domain: Option<String>,
    /// Operating system hint: "Ubuntu 22.04", "Windows Server 2019".
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub os: Option<String>,
    /// First readable text the service sent, for services nobody recognises.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub banner: String,
}

impl Port {
    pub fn new(number: u16, proto: Proto) -> Self {
        Port { number, proto, ..Default::default() }
    }

    /// Add a product. If it is already listed, keep whichever version says more.
    pub fn add_software(&mut self, mut sw: Software) {
        if sw.product.trim().is_empty() {
            return;
        }
        // MariaDB puts this in front of its version, so that old programs take it for a MySQL.
        if let Some(real) = sw.version.strip_prefix("5.5.5-") {
            sw.version = real.to_string();
        }
        // "10.3.23-0+deb10u1" says all that "10.3.23" does. But "2.4.49" is not a longer "2.4.4".
        let covers = |long: &str, short: &str| {
            let rest = long.strip_prefix(short);
            rest.is_some_and(|rest| short.is_empty() || !rest.starts_with(|c: char| c.is_ascii_digit()))
        };
        for have in self.software.iter_mut().filter(|have| have.product.eq_ignore_ascii_case(&sw.product)) {
            if covers(&have.version, &sw.version) {
                return;
            }
            if covers(&sw.version, &have.version) {
                *have = sw;
                return;
            }
        }
        self.software.push(sw);
    }

    pub fn note(&mut self, label: &str, text: impl Into<String>) {
        self.push_note(label, text.into(), false);
    }

    /// A note worth highlighting.
    pub fn hot(&mut self, label: &str, text: impl Into<String>) {
        self.push_note(label, text.into(), true);
    }

    fn push_note(&mut self, label: &str, text: String, hot: bool) {
        // Most of it was written by the target, so nothing in it may control the terminal.
        let text = printable(text.as_bytes(), usize::MAX);
        if text.is_empty() || self.notes.iter().any(|n| n.label == label && n.text == text) {
            return;
        }
        self.notes.push(Note { label: label.into(), text, hot });
    }

    pub fn issue(&mut self, issue: Issue) {
        if !self.issues.iter().any(|i| i.id == issue.id && i.title == issue.title) {
            self.issues.push(issue);
        }
    }

    /// Remember a hostname, ignoring anything that is not one.
    pub fn add_name(&mut self, name: &str) {
        if let Some(name) = clean_hostname(name)
            && !self.names.contains(&name)
        {
            self.names.push(name);
        }
    }

    /// Remember the domain, ignoring anything that is not one: it is used in commands.
    pub fn set_domain(&mut self, name: &str) {
        self.domain = clean_hostname(name).or(self.domain.take());
    }
}

/// Lower-case a hostname and drop a leading `*.`; `None` for IPs, "localhost" and junk.
pub fn clean_hostname(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let name = name.strip_prefix("*.").unwrap_or(&name).to_string();
    let ok = name.len() <= 253
        && name.contains('.')
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && !name.rsplit('.').next().unwrap_or("").bytes().all(|b| b.is_ascii_digit());
    const JUNK: [&str; 6] = [
        "localhost.localdomain",
        "localhost.localhost",
        "example.com",
        "www.example.com",
        "example.org",
        "ubuntu.localdomain",
    ];
    (ok && !JUNK.contains(&name.as_str())).then_some(name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeadKind {
    /// Confirmed by talking to the service.
    Confirmed,
    /// A public exploit that works over the network.
    Remote,
    /// Needs a shell on the box first (privilege escalation).
    Local,
}

/// Where an exploit was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRef {
    /// "metasploit", "exploit-db" or "github".
    pub kind: String,
    /// Module path, EDB id or repository.
    pub id: String,
    /// Short quality hint: "excellent", "verified", "★212".
    pub quality: String,
    pub url: String,
}

/// One ranked way in: an exploit or a confirmed issue, merged across every source that lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lead {
    pub score: u8,
    pub title: String,
    /// Plain-English explanation.
    pub what: String,
    /// Why it was matched: "exact version match (2.3.4)".
    pub why: String,
    pub kind: LeadKind,
    pub port: u16,
    pub proto: Proto,
    /// Other ports of the same machine with the same problem.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub more_ports: Vec<u16>,
    pub software: String,
    /// Only works once you have valid credentials.
    pub needs_login: bool,
    pub cves: Vec<String>,
    pub sources: Vec<SourceRef>,
    pub commands: Vec<Command>,
}

/// One machine.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub addr: String,
    pub names: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub latency_ms: Option<f64>,
    /// How many TCP ports were tried, and how many of those never answered.
    #[serde(default)]
    pub scanned: usize,
    #[serde(default)]
    pub silent: usize,
    /// What the reader should know about this scan, such as being cut short.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub remarks: Vec<String>,
    pub ports: Vec<Port>,
    pub leads: Vec<Lead>,
}

impl Host {
    pub fn new(addr: impl Into<String>) -> Self {
        Host { addr: addr.into(), ..Default::default() }
    }

    /// Not a machine but a product the user wants to know about: it has one port, number 0.
    pub fn is_lookup(&self) -> bool {
        self.ports.first().is_some_and(|p| p.number == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames_are_cleaned() {
        assert_eq!(clean_hostname("*.Site.HTB.").as_deref(), Some("site.htb"));
        for junk in ["10.10.10.3", "localhost", "a..b", "-x.com", "", "foo bar.com", "1.2.3"] {
            assert_eq!(clean_hostname(junk), None, "{junk}");
        }
    }

    #[test]
    fn software_keeps_the_better_version() {
        let mut p = Port::new(80, Proto::Tcp);
        p.add_software(Software::new("PHP", "", "x"));
        p.add_software(Software::new("php", "5.2.4", "http header"));
        p.add_software(Software::new("PHP", "", "y"));
        assert_eq!(p.software.len(), 1);
        assert_eq!(p.software[0].label(), "php 5.2.4");

        for version in ["5.5.5-10.3.23", "10.3.23-0+deb10u1", "10.3.23", "10.3.2"] {
            p.add_software(Software::new("MariaDB", version, "x"));
        }
        let labels: Vec<String> = p.software.iter().skip(1).map(Software::label).collect();
        assert_eq!(labels, ["MariaDB 10.3.23-0+deb10u1", "MariaDB 10.3.2"]);
    }

    #[test]
    fn a_target_cannot_write_into_commands_or_the_terminal() {
        let mut p = Port::new(389, Proto::Tcp);
        p.set_domain("$(id).local");
        assert_eq!(p.domain, None);
        p.set_domain("Corp.Local");
        p.set_domain("x;id");
        assert_eq!(p.domain.as_deref(), Some("corp.local"));
        p.note("message", "a\u{1b}[31m\u{9b}31m\n b");
        assert_eq!(p.notes[0].text, "a [31m 31m b");
    }

    #[test]
    fn quoting_is_safe() {
        assert_eq!(shell_quote("DC=corp,DC=local"), "DC=corp,DC=local");
        assert_eq!(shell_quote("a b; rm 'x'"), r"'a b; rm '\''x'\'''");
        assert_eq!(shell_quote(""), "''");
    }
}
