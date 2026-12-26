//! Saving results: JSON for programs, Markdown for write-ups, plain text for everything else.

use super::terminal::{self, View};
use crate::advice::next_steps;
use crate::model::{Command, Host, Lead};
use crate::net::{is_trick, printable};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Markdown,
    Text,
}

impl Format {
    /// Chosen by the ending of the file name.
    pub fn of(path: &str) -> Result<Format, String> {
        match path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).as_deref() {
            Some("json") => Ok(Format::Json),
            Some("md" | "markdown") => Ok(Format::Markdown),
            Some("txt" | "log") => Ok(Format::Text),
            _ => Err(format!("\"{path}\" should end in .json, .md or .txt")),
        }
    }
}

/// The whole result of one run.
#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    /// Seconds since 1970, when the scan started.
    pub started: u64,
    pub seconds: f64,
    pub hosts: Vec<Host>,
}

impl Report {
    pub fn new(started: u64, seconds: f64, hosts: Vec<Host>) -> Self {
        let version = env!("CARGO_PKG_VERSION").to_string();
        Report { tool: "sploitscout".into(), version, started, seconds, hosts }
    }

    /// Read results that were saved as JSON.
    pub fn open(file: &str) -> Result<Report, String> {
        let text = std::fs::read(file).map_err(|e| format!("cannot read {file}: {e}"))?;
        let report = serde_json::from_slice(&text).and_then(|mut json| {
            clean(&mut json);
            serde_json::from_value(json)
        });
        report.map_err(|e| format!("{file} is not a report that sploitscout saved ({e})"))
    }

    pub fn render(&self, format: Format, view: &View) -> String {
        match format {
            Format::Json => serde_json::to_string_pretty(self).unwrap_or_default() + "\n",
            Format::Markdown => self.markdown(view),
            Format::Text => {
                self.hosts.iter().map(|h| terminal::plain(&terminal::host(h, view))).collect::<String>()
            }
        }
    }

    fn markdown(&self, view: &View) -> String {
        let mut out = String::from("# Recon report\n");
        for host in &self.hosts {
            markdown_host(&mut out, host, view);
        }
        let _ = write!(
            out,
            "\n---\nMade with sploitscout {} in {}.\n",
            self.version,
            terminal::duration(self.seconds)
        );
        out
    }
}

/// The file may come from somebody else, and nothing in it may control the terminal.
fn clean(json: &mut Value) {
    match json {
        Value::String(text) if text.chars().any(|c| c.is_control() || is_trick(c)) => {
            *text = printable(text.as_bytes(), usize::MAX);
        }
        Value::Array(list) => list.iter_mut().for_each(clean),
        Value::Object(map) => map.values_mut().for_each(clean),
        _ => {}
    }
}

/// Text from the network must not turn into Markdown or HTML.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '|' | '*' | '_' | '`' | '[' | ']' | '#' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A code block that survives backticks inside the command.
fn code_block(out: &mut String, command: &str) {
    let longest = command.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    let _ = write!(out, "\n{fence}bash\n{command}\n{fence}\n");
}

/// What a command does, as a line of its own.
fn explanation(out: &mut String, command: &Command) {
    if !command.why.is_empty() {
        let _ = write!(out, "\n{}\n", escape(&terminal::capital(&command.why)));
    }
}

fn markdown_host(out: &mut String, host: &Host, view: &View) {
    // For a lookup, there is no machine but only the name of the product.
    let title = host.names.first().filter(|_| host.is_lookup()).unwrap_or(&host.addr);
    let _ = write!(out, "\n## {}\n", escape(title));
    if !host.is_lookup() {
        markdown_machine(out, host);
    }
    let section = |out: &mut String, title: &str, leads: Vec<&Lead>| {
        if !leads.is_empty() {
            let _ = write!(out, "\n### {title}\n");
        }
        for (i, lead) in leads.into_iter().enumerate() {
            markdown_lead(out, i + 1, lead);
        }
    };
    let ways_in = terminal::choose(host, false, view).0;
    if ways_in.is_empty() {
        out.push_str("\n### Ways in\n\nNo good exploit found.\n");
    } else if host.is_lookup() {
        let _ = write!(out, "\nWrite the machine's address where a command says {}.\n", host.addr);
    }
    section(out, "Ways in, best first", ways_in);
    let steps = if host.is_lookup() { vec![] } else { next_steps(host, view.tools, usize::MAX) };
    if !steps.is_empty() {
        out.push_str("\n### Next steps\n");
    }
    for step in &steps {
        explanation(out, step);
        code_block(out, &step.run);
    }
    section(out, "Later, once you have a shell", terminal::choose(host, true, view).0);
}

/// What was learned about the machine, and its open ports.
fn markdown_machine(out: &mut String, host: &Host) {
    out.push('\n');
    if let Some(os) = &host.os {
        let _ = writeln!(out, "- System: {}", escape(os));
    }
    if !host.names.is_empty() {
        let _ = writeln!(out, "- Names: {}", escape(&host.names.join(", ")));
    }
    if host.scanned > 0 {
        let _ = writeln!(out, "- {}", terminal::port_count(host));
    }
    for remark in &host.remarks {
        let _ = writeln!(out, "- Note: {}", escape(remark));
    }
    let names = terminal::useful_names(host);
    if !names.is_empty() {
        out.push_str("\nThis makes the names work on your computer:\n");
        code_block(out, &terminal::teach_names(host, &names));
    }
    if !host.ports.is_empty() {
        out.push_str("\n### Open ports\n\n| Port | Service | Software | Details |\n|---|---|---|---|\n");
    }
    for port in &host.ports {
        let software: Vec<String> = port.software.iter().map(|s| escape(&s.label())).collect();
        let mut notes: Vec<String> = port
            .notes
            .iter()
            .map(|n| {
                let text = escape(&format!("{}: {}", n.label, n.text));
                if n.hot { format!("**{text}**") } else { text }
            })
            .collect();
        if !port.banner.is_empty() {
            notes.push(format!("says \"{}\"", escape(&port.banner)));
        }
        let _ = writeln!(
            out,
            "| {}/{} | {}{} | {} | {} |",
            port.number,
            port.proto.as_str(),
            escape(&port.service),
            if port.tls { " (TLS)" } else { "" },
            software.join("<br>"),
            notes.join("<br>")
        );
    }
}

fn markdown_lead(out: &mut String, number: usize, lead: &Lead) {
    let mut place = terminal::place(lead, usize::MAX);
    if !place.is_empty() {
        place.insert_str(0, ", ");
    }
    let _ = write!(out, "\n#### {number}. {} (score {}{place})\n\n", escape(&lead.title), lead.score);
    let _ = writeln!(out, "{}\n", escape(&lead.what));
    let _ = writeln!(out, "- Why it fits: {}", escape(&lead.why));
    if lead.needs_login {
        out.push_str("- Needs a valid login first\n");
    }
    if !lead.cves.is_empty() {
        let _ = writeln!(out, "- {}", escape(&lead.cves.join(", ")));
    }
    for source in &lead.sources {
        let _ = writeln!(
            out,
            "- [{} {}]({}) {}",
            source.kind,
            escape(&source.id),
            source.url,
            escape(&source.quality)
        );
    }
    for command in &lead.commands {
        code_block(out, &command.run);
        explanation(out, command);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exploit::commands::Toolbox;
    use crate::model::{LeadKind, Port, Proto, Software};

    fn report() -> Report {
        let mut h = Host::new("10.10.10.3");
        let mut p = Port::new(80, Proto::Tcp);
        p.service = "http".into();
        p.note("title", "<script>alert(1)</script> | *x*");
        h.ports.push(p);
        h.leads.push(Lead {
            score: 90,
            title: "Something `odd`".into(),
            what: "w".into(),
            why: "y".into(),
            kind: LeadKind::Confirmed,
            port: 80,
            proto: Proto::Tcp,
            more_ports: vec![8080],
            software: String::new(),
            needs_login: false,
            cves: vec![],
            sources: vec![],
            commands: vec![Command::new("echo ```x", "says x")],
        });
        Report::new(0, 1.0, vec![h])
    }

    #[test]
    fn formats_follow_the_file_name() {
        assert_eq!(Format::of("a/b.JSON"), Ok(Format::Json));
        assert_eq!(Format::of("x.md"), Ok(Format::Markdown));
        assert!(Format::of("x.html").is_err() && Format::of("x").is_err());
    }

    #[test]
    fn json_round_trips() {
        let tools = Toolbox::default();
        let view = View { width: 80, all: false, tools: &tools };
        let r = report();
        let file = std::env::temp_dir().join(format!("sploitscout-test-{}.json", std::process::id()));
        std::fs::write(&file, r.render(Format::Json, &view)).unwrap();
        assert_eq!(Report::open(file.to_str().unwrap()).unwrap().hosts, r.hosts);
        // Somebody else's file must not control our terminal.
        let mut evil = report();
        evil.hosts[0].names.push("a\u{1b}[2Jb\u{202e}c".into());
        std::fs::write(&file, evil.render(Format::Json, &view)).unwrap();
        assert_eq!(Report::open(file.to_str().unwrap()).unwrap().hosts[0].names, ["a [2Jb c"]);
        std::fs::write(&file, "{\"a\": 1}").unwrap();
        assert!(Report::open(file.to_str().unwrap()).unwrap_err().contains("is not a report"));
        std::fs::remove_file(&file).unwrap();
    }

    fn markdown(report: &Report, all: bool) -> String {
        report.render(Format::Markdown, &View { width: 80, all, tools: &Toolbox::default() })
    }

    #[test]
    fn markdown_is_not_injectable() {
        let text = markdown(&report(), false);
        assert!(!text.contains("<script>"), "{text}");
        assert!(text.contains(r"\| \*x\*"), "{text}");
        assert!(text.contains("\n````bash\necho ```x\n````\n\nSays x\n"), "{text}");
        assert!(text.contains("(score 90, ports 80, 8080)"), "{text}");
    }

    #[test]
    fn markdown_shows_what_was_asked_for() {
        let mut r = report();
        r.hosts[0].leads[0].score = 5;
        assert!(markdown(&r, false).contains("No good exploit found."));
        assert!(markdown(&r, true).contains("(score 5, "));
        // A product instead of a machine.
        let mut port = Port::new(0, Proto::Tcp);
        port.add_software(Software::new("foo", "1.2", "you"));
        let mut lookup = Host::new("TARGET");
        (lookup.names, lookup.ports) = (vec!["foo 1.2".into()], vec![port]);
        lookup.leads = std::mem::take(&mut r.hosts[0].leads);
        r.hosts = vec![lookup];
        let text = markdown(&r, false);
        assert!(text.contains("\n## foo 1.2\n\n### Ways in\n\nNo good exploit found.\n"), "{text}");
        assert!(!text.contains("Open ports") && !text.contains("TARGET"), "{text}");
        assert!(markdown(&r, true).contains("\n## foo 1.2\n\nWrite the machine's address where"));
    }
}
