//! Recognises services by what they say.
//!
//! The rules come from two places: a small table of our own (`builtin.txt`), which is always there,
//! and nmap's `nmap-service-probes`, read from the user's own nmap installation when there is one.
//! That file has about 12,000 rules, so a rule is only compiled after a plain text search says it
//! could match at all.

use crate::model::Proto;
use fancy_regex::{Regex as FancyRegex, RegexBuilder as FancyBuilder};
use regex::bytes::{Regex, RegexBuilder};
use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// What a reply gives away about the service behind it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hit {
    /// Service name as nmap calls it: "http", "microsoft-ds".
    pub service: String,
    pub product: String,
    pub version: String,
    pub info: String,
    pub hostname: String,
    pub os: String,
    pub device: String,
    /// Only the kind of service is certain, not which product.
    pub soft: bool,
}

/// A question to ask a service, and the rules for reading the answer.
#[derive(Debug)]
pub struct Probe {
    pub name: &'static str,
    pub proto: Proto,
    pub payload: Vec<u8>,
    /// 1 = useful nearly everywhere, 9 = almost never.
    pub rarity: u8,
    ports: Vec<(u16, u16)>,
    tls_ports: Vec<(u16, u16)>,
    /// Other probes whose rules also apply to answers to this one.
    fallback: Vec<&'static str>,
    rules: Vec<Rule>,
}

impl Probe {
    pub fn expects(&self, port: u16, tls: bool) -> bool {
        let list = if tls { &self.tls_ports } else { &self.ports };
        list.iter().any(|(a, b)| (*a..=*b).contains(&port))
    }
}

#[derive(Debug)]
struct Rule {
    service: &'static str,
    soft: bool,
    pattern: &'static str,
    ignore_case: bool,
    dot_all: bool,
    /// The `p/…/ v/…/` part, read only when the rule matches.
    fields: &'static str,
    /// Text that must be present for the pattern to have a chance.
    needle: Vec<u8>,
    engine: OnceLock<Option<Engine>>,
}

#[derive(Debug)]
enum Engine {
    Fast(Box<Regex>),
    /// Look-around and atomic groups, which the fast engine does not have.
    Fancy(Box<FancyRegex>),
}

#[derive(Debug, Default)]
pub struct Fingerprints {
    pub probes: Vec<Probe>,
}

/// nmap's rules (empty when nmap is not installed) and our own.
pub fn nmap() -> &'static Fingerprints {
    static DB: OnceLock<Fingerprints> = OnceLock::new();
    DB.get_or_init(|| {
        let mut places: Vec<PathBuf> = std::env::var_os("NMAPDIR").map(PathBuf::from).into_iter().collect();
        places.extend(
            ["/usr/share/nmap", "/usr/local/share/nmap", "/opt/homebrew/share/nmap"].map(PathBuf::from),
        );
        places
            .iter()
            .find_map(|dir| std::fs::read(dir.join("nmap-service-probes")).ok())
            .map(|raw| Fingerprints::parse(&raw))
            .unwrap_or_default()
    })
}

pub fn builtin() -> &'static Fingerprints {
    static DB: OnceLock<Fingerprints> = OnceLock::new();
    DB.get_or_init(|| Fingerprints::parse(include_bytes!("builtin.txt")))
}

/// Identify an answer to the probe called `probe` ("NULL" for a greeting nobody asked for).
pub fn identify(probe: &str, proto: Proto, reply: &[u8]) -> Option<Hit> {
    if reply.is_empty() {
        return None;
    }
    let first = nmap().identify(probe, proto, reply);
    if first.as_ref().is_some_and(|h| !h.soft && !h.product.is_empty()) {
        return first;
    }
    // The one that says more: a product, then its version, then being sure of the service.
    let says = |hit: &Hit| (!hit.product.is_empty(), !hit.version.is_empty(), !hit.soft);
    match (first, builtin().identify(probe, proto, reply)) {
        (Some(a), Some(b)) => Some(if says(&b) > says(&a) { b } else { a }),
        (a, b) => a.or(b),
    }
}

impl Fingerprints {
    pub fn parse(raw: &[u8]) -> Fingerprints {
        // One character per byte. Leaked on purpose: it is read once and used until the end.
        let text: &'static str = Box::leak(latin1(raw).into_boxed_str());
        let mut probes: Vec<Probe> = Vec::new();
        for line in text.lines() {
            let Some((word, rest)) = line.split_once(' ') else { continue };
            match (word, probes.last_mut()) {
                ("Probe", _) => probes.extend(parse_probe(rest)),
                ("match" | "softmatch", Some(p)) => p.rules.extend(parse_rule(rest, word == "softmatch")),
                ("ports", Some(p)) => p.ports = parse_ports(rest),
                ("sslports", Some(p)) => p.tls_ports = parse_ports(rest),
                ("rarity", Some(p)) => p.rarity = rest.trim().parse().unwrap_or(5),
                ("fallback", Some(p)) => p.fallback = rest.split(',').map(str::trim).collect(),
                _ => {}
            }
        }
        Fingerprints { probes }
    }

    pub fn probe(&self, name: &str, proto: Proto) -> Option<&Probe> {
        self.probes.iter().find(|p| p.name == name && p.proto == proto)
    }

    /// First rule that names the product or is exact, else the first one that knows the service.
    fn identify(&self, probe: &str, proto: Proto, reply: &[u8]) -> Option<Hit> {
        /// Ordinary answers take a few milliseconds. Crafted ones could keep every rule busy.
        const LONGEST: Duration = Duration::from_secs(1);
        let start = Instant::now();
        let asked = self.probe(probe, proto);
        let mut names: Vec<&str> = vec![probe];
        names.extend(asked.iter().flat_map(|p| p.fallback.iter().copied()));
        if proto == Proto::Tcp && !names.contains(&"NULL") {
            names.push("NULL");
        }
        let reply = Reply::new(&reply[..reply.len().min(64 * 1024)]);
        let mut soft: Option<Hit> = None;
        // The rules for DNS are listed with the question over UDP, and the one over TCP points there.
        let named = |name: &str| {
            self.probe(name, proto).or_else(|| self.probes.iter().find(|p| p.name == name && name != "NULL"))
        };
        for probe in names.iter().filter_map(|name| named(name)) {
            for rule in &probe.rules {
                if start.elapsed() > LONGEST {
                    return soft;
                }
                if soft.as_ref().is_some_and(|s| rule.soft || s.service != rule.service) {
                    continue;
                }
                match rule.apply(&reply) {
                    Some(hit) if !hit.soft || !hit.product.is_empty() => return Some(hit),
                    Some(hit) => soft = Some(hit),
                    None => {}
                }
            }
        }
        soft
    }
}

/// An answer, in the forms the two engines and the text search need.
struct Reply<'a> {
    bytes: &'a [u8],
    lower: OnceLock<Vec<u8>>,
    latin1: OnceLock<String>,
}

impl<'a> Reply<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reply { bytes, lower: OnceLock::new(), latin1: OnceLock::new() }
    }

    fn contains(&self, needle: &[u8], ignore_case: bool) -> bool {
        let hay =
            if ignore_case { self.lower.get_or_init(|| self.bytes.to_ascii_lowercase()) } else { self.bytes };
        needle.is_empty() || memchr::memmem::find(hay, needle).is_some()
    }

    fn latin1(&self) -> &str {
        self.latin1.get_or_init(|| latin1(self.bytes))
    }
}

impl Rule {
    fn apply(&self, reply: &Reply) -> Option<Hit> {
        if !reply.contains(&self.needle, self.ignore_case) {
            return None;
        }
        let engine = self.engine.get_or_init(|| Engine::build(self.pattern, self.ignore_case, self.dot_all));
        let groups: Vec<Cow<[u8]>> = match engine.as_ref()? {
            Engine::Fast(re) => {
                let caps = re.captures(reply.bytes)?;
                caps.iter().map(|g| Cow::Borrowed(g.map_or(&b""[..], |g| g.as_bytes()))).collect()
            }
            Engine::Fancy(re) => {
                let caps = re.captures(reply.latin1()).ok()??;
                let bytes = |s: &str| s.chars().map(|c| c as u32 as u8).collect::<Vec<u8>>();
                caps.iter().map(|g| Cow::Owned(g.map_or(vec![], |g| bytes(g.as_str())))).collect()
            }
        };
        let mut hit = Hit { service: self.service.into(), soft: self.soft, ..Default::default() };
        for (key, template) in Fields(self.fields) {
            let text = crate::net::printable(&fill(template, &groups), 120);
            match key {
                // Like nmap: a longer one is a list of everything it could be, or half a page.
                "p" if text.chars().count() >= 80 => {}
                "p" => hit.product = text,
                "v" => hit.version = text,
                "i" => hit.info = text,
                "h" => hit.hostname = text,
                "o" => hit.os = text,
                "d" => hit.device = text,
                _ => {}
            }
        }
        Some(hit)
    }
}

impl Engine {
    /// How many wrong turns the fancy engine may take. Ordinary answers need a few hundred, and a
    /// crafted one could otherwise keep it busy for a minute.
    const PATIENCE: usize = 20_000;

    fn build(pattern: &str, ignore_case: bool, dot_all: bool) -> Option<Engine> {
        let (pattern, fancy) = translate(pattern);
        if fancy {
            let flags =
                [(ignore_case, 'i'), (dot_all, 's')].iter().filter(|f| f.0).map(|f| f.1).collect::<String>();
            let pattern = if flags.is_empty() { pattern } else { format!("(?{flags}){pattern}") };
            let engine = FancyBuilder::new(&pattern).backtrack_limit(Self::PATIENCE).build();
            return engine.ok().map(|r| Engine::Fancy(Box::new(r)));
        }
        RegexBuilder::new(&pattern)
            .unicode(false)
            .case_insensitive(ignore_case)
            .dot_matches_new_line(dot_all)
            .size_limit(50 << 20)
            .build()
            .ok()
            .map(|r| Engine::Fast(Box::new(r)))
    }
}

/// `TCP GetRequest q|GET / HTTP/1.0\r\n\r\n|`
fn parse_probe(line: &'static str) -> Option<Probe> {
    let mut words = line.splitn(3, ' ');
    let proto = if words.next()? == "UDP" { Proto::Udp } else { Proto::Tcp };
    let name = words.next()?;
    let quoted = words.next()?.strip_prefix('q')?;
    let delimiter = quoted.chars().next()?;
    let body = quoted[delimiter.len_utf8()..].split(delimiter).next()?;
    Some(Probe {
        name,
        proto,
        payload: unescape(body),
        rarity: 5,
        ports: vec![],
        tls_ports: vec![],
        fallback: vec![],
        rules: vec![],
    })
}

/// `ftp m/^220 (\S+)/s p/ProFTPD/ v/$1/`
fn parse_rule(line: &'static str, soft: bool) -> Option<Rule> {
    let (service, rest) = line.split_once(' ')?;
    let quoted = rest.trim_start().strip_prefix('m')?;
    let delimiter = quoted.chars().next()?;
    let (pattern, rest) = quoted[delimiter.len_utf8()..].split_once(delimiter)?;
    let flags_end = rest.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(rest.len());
    let (flags, fields) = rest.split_at(flags_end);
    let ignore_case = flags.contains('i');
    let mut needle = needle(pattern);
    if ignore_case {
        needle.make_ascii_lowercase();
    }
    Some(Rule {
        service,
        soft,
        pattern,
        ignore_case,
        dot_all: flags.contains('s'),
        fields,
        needle,
        engine: OnceLock::new(),
    })
}

fn parse_ports(list: &str) -> Vec<(u16, u16)> {
    list.split(',')
        .filter_map(|part| {
            let (a, b) = part.trim().split_once('-').unwrap_or((part.trim(), part.trim()));
            Some((a.parse().ok()?, b.parse().ok()?))
        })
        .collect()
}

/// C-style escapes in a probe's payload.
fn unescape(text: &str) -> Vec<u8> {
    let bytes: Vec<u8> = text.chars().map(|c| c as u32 as u8).collect();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 == bytes.len() {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 2;
        match bytes[i - 1] {
            b'0' => out.push(0),
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(11),
            b'x' => {
                let hex = bytes.get(i..i + 2).and_then(|h| std::str::from_utf8(h).ok());
                out.extend(hex.and_then(|h| u8::from_str_radix(h, 16).ok()));
                i += 2;
            }
            other => out.push(other),
        }
    }
    out
}

/// One element of a pattern, as far as the text search cares.
enum Piece {
    /// Always this exact byte.
    Byte(u8),
    /// Something variable.
    Other,
}

/// Walks a pattern from left to right, translating it on the way.
struct Walker<'a> {
    chars: &'a [char],
    at: usize,
    out: String,
    fancy: bool,
}

impl Walker<'_> {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.at + ahead).copied()
    }

    /// Up to `max` digits in `radix`, as a byte.
    fn number(&mut self, radix: u32, max: usize) -> u8 {
        let mut value = 0u32;
        for _ in 0..max {
            let Some(d) = self.peek(0).and_then(|c| c.to_digit(radix)) else { break };
            value = value * radix + d;
            self.at += 1;
        }
        value as u8
    }

    fn byte(&mut self, b: u8) -> Piece {
        if b.is_ascii_alphanumeric() || b == b' ' {
            self.out.push(b as char);
        } else {
            self.out.push_str(&format!("\\x{b:02x}"));
        }
        Piece::Byte(b)
    }

    /// After a backslash.
    fn escape(&mut self, in_class: bool) -> Piece {
        let Some(c) = self.peek(0) else { return self.byte(b'\\') };
        self.at += 1;
        match c {
            'x' => {
                let b = self.number(16, 2);
                self.byte(b)
            }
            '0' => {
                let b = self.number(8, 2);
                self.byte(b)
            }
            '1'..='9' if in_class => {
                self.at -= 1;
                let b = self.number(8, 3);
                self.byte(b)
            }
            '1'..='9' => {
                self.fancy = true;
                self.out.push('\\');
                self.out.push(c);
                Piece::Other
            }
            'n' => self.byte(b'\n'),
            'r' => self.byte(b'\r'),
            't' => self.byte(b'\t'),
            'f' => self.byte(12),
            'a' => self.byte(7),
            'e' => self.byte(27),
            'Z' => {
                self.out.push_str("(?:\\n?\\z)");
                Piece::Other
            }
            // Spelled out, because the fancy engine would also accept letters like é.
            'd' | 'w' | 's' | 'D' | 'W' | 'S' => {
                self.out.push_str(match c {
                    'd' => "[0-9]",
                    'w' => "[0-9A-Za-z_]",
                    's' => r"[\t-\r ]",
                    'D' => "[^0-9]",
                    'W' => "[^0-9A-Za-z_]",
                    _ => r"[^\t-\r ]",
                });
                Piece::Other
            }
            'b' | 'B' | 'A' | 'z' => {
                self.out.push('\\');
                self.out.push(c);
                Piece::Other
            }
            _ => self.byte(c as u32 as u8),
        }
    }

    /// After an opening bracket, up to and including the closing one.
    fn class(&mut self) {
        self.out.push('[');
        if self.peek(0) == Some('^') {
            self.out.push('^');
            self.at += 1;
        }
        let mut first = true;
        // Whether the previous element can start a range such as a-z.
        let mut can_range = false;
        while let Some(c) = self.peek(0) {
            self.at += 1;
            match c {
                ']' if !first => {
                    self.out.push(']');
                    return;
                }
                '[' if self.peek(0) == Some(':') => {
                    let end = self.chars[self.at..].iter().position(|c| *c == ']').unwrap_or(0);
                    self.out.push('[');
                    self.out.extend(&self.chars[self.at..=self.at + end]);
                    self.at += end + 1;
                    can_range = false;
                }
                '-' => {
                    let next = self.peek(0);
                    let after = self.peek(1);
                    let next_is_set = next == Some('\\') && after.is_some_and(|c| "dwsDWS".contains(c));
                    if can_range && next.is_some_and(|c| c != ']') && !next_is_set {
                        self.out.push('-');
                        // The end of a range cannot start another one.
                        let escaped = next == Some('\\');
                        self.at += 1;
                        if escaped {
                            self.escape(true);
                        } else {
                            self.byte(next.unwrap_or('-') as u32 as u8);
                        }
                        can_range = false;
                    } else {
                        self.out.push_str("\\-");
                        can_range = false;
                    }
                }
                '\\' => can_range = matches!(self.escape(true), Piece::Byte(_)),
                _ => {
                    self.byte(c as u32 as u8);
                    can_range = true;
                }
            }
            first = false;
        }
        self.out.push(']');
    }

    /// Length of a counted repetition such as {2,5} starting at the current brace.
    fn repetition(&self) -> Option<usize> {
        let close = self.chars[self.at..].iter().take(12).position(|c| *c == '}')?;
        let inside: String = self.chars[self.at + 1..self.at + close].iter().collect();
        let (min, max) = inside.split_once(',').unwrap_or((&inside, ""));
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        (!min.is_empty() && digits(min) && digits(max)).then_some(close + 1)
    }
}

/// Rewrite nmap's Perl-style pattern for Rust's engines. The flag says it needs the fancy one.
fn translate(pattern: &str) -> (String, bool) {
    let (out, fancy, _) = walk(pattern);
    (out, fancy)
}

/// The longest text that every match must contain.
fn needle(pattern: &str) -> Vec<u8> {
    walk(pattern).2
}

fn walk(pattern: &str) -> (String, bool, Vec<u8>) {
    let chars: Vec<char> = pattern.chars().collect();
    let mut w = Walker { chars: &chars, at: 0, out: String::with_capacity(pattern.len() + 16), fancy: false };
    let mut depth = 0usize;
    let mut run: Vec<u8> = Vec::new();
    let mut best: Vec<u8> = Vec::new();
    let mut alternatives = false;
    while let Some(c) = w.peek(0) {
        w.at += 1;
        let piece = match c {
            '\\' => w.escape(false),
            '[' => {
                w.class();
                Piece::Other
            }
            '(' => {
                depth += 1;
                w.out.push('(');
                if w.peek(0) == Some('?') && matches!(w.peek(1), Some('=' | '!' | '<' | '>')) {
                    w.fancy = true;
                }
                Piece::Other
            }
            ')' => {
                depth = depth.saturating_sub(1);
                w.out.push(')');
                Piece::Other
            }
            '|' => {
                alternatives |= depth == 0;
                w.out.push('|');
                Piece::Other
            }
            '$' => {
                w.out.push_str("(?:\\n?\\z)");
                Piece::Other
            }
            '.' | '^' => {
                w.out.push(c);
                Piece::Other
            }
            '?' | '*' | '+' => {
                w.out.push(c);
                Piece::Other
            }
            '{' => {
                w.at -= 1;
                match w.repetition() {
                    Some(len) => {
                        w.out.extend(&chars[w.at..w.at + len]);
                        w.at += len;
                        Piece::Other
                    }
                    None => {
                        w.at += 1;
                        w.byte(b'{')
                    }
                }
            }
            // Group syntax such as "(?:" and "(?<=" passes through unchanged.
            ':' | '=' | '!' | '<' | '>'
                if chars[..w.at - 1].ends_with(&['(', '?'])
                    || chars[..w.at - 1].ends_with(&['(', '?', '<']) =>
            {
                w.out.push(c);
                Piece::Other
            }
            _ => w.byte(c as u32 as u8),
        };
        // A quantifier decides whether the byte before it has to be there.
        let (optional, repeated) = match w.peek(0) {
            Some('?' | '*') => (true, true),
            Some('{') if w.repetition().is_some() => (true, true),
            Some('+') => (false, true),
            _ => (false, false),
        };
        if repeated && w.peek(1) == Some('+') && w.peek(0) != Some('{') {
            w.fancy = true;
        }
        match piece {
            Piece::Byte(b) if depth == 0 && !optional => run.push(b),
            _ => keep_longest(&mut run, &mut best),
        }
        if repeated {
            keep_longest(&mut run, &mut best);
        }
    }
    keep_longest(&mut run, &mut best);
    if alternatives {
        best.clear();
    }
    (w.out, w.fancy, best)
}

fn keep_longest(run: &mut Vec<u8>, best: &mut Vec<u8>) {
    if run.len() > best.len() {
        std::mem::swap(run, best);
    }
    run.clear();
}

/// Iterates over `p/vsftpd/ v/$1/ cpe:/a:vsftpd:vsftpd:$1/`.
struct Fields(&'static str);

impl Iterator for Fields {
    type Item = (&'static str, &'static str);

    fn next(&mut self) -> Option<Self::Item> {
        let text = self.0.trim_start();
        let (key, rest) = match text.strip_prefix("cpe:") {
            Some(rest) => ("cpe", rest),
            None => text.split_at_checked(1)?,
        };
        let delimiter = rest.chars().next()?;
        let (value, rest) = rest[delimiter.len_utf8()..].split_once(delimiter)?;
        // CPE entries may be followed by a flag.
        self.0 = rest.trim_start_matches(|c: char| c == 'a' && key == "cpe");
        Some((key, value))
    }
}

/// Replace `$1`, `$P(1)`, `$SUBST(1,"_",".")` and `$I(1,">")` with what the pattern captured.
fn fill(template: &str, groups: &[Cow<[u8]>]) -> Vec<u8> {
    let group = |n: &str| {
        let n: usize = n.trim_end_matches(',').parse().unwrap_or(usize::MAX);
        groups.get(n).map(|g| g.as_ref()).unwrap_or_default()
    };
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(at) = rest.find('$') {
        push_latin1(&mut out, &rest[..at]);
        rest = &rest[at + 1..];
        let call = rest.find('(').zip(rest.find(')')).filter(|(a, b)| a < b);
        if let Some(digit) = rest.chars().next().filter(char::is_ascii_digit) {
            out.extend_from_slice(group(&digit.to_string()));
            rest = &rest[1..];
        } else if let Some((open, close)) = call {
            // Between the quotes: `1,` and `_` and `,` and `.`
            let args: Vec<&str> = rest[open + 1..close].split('"').collect();
            let quoted = |i: usize| latin1(&unescape(args.get(i).unwrap_or(&"")));
            let value = group(args[0]);
            match &rest[..open] {
                "P" => out.extend(value.iter().filter(|b| (0x20..0x7f).contains(*b))),
                "SUBST" => {
                    push_latin1(&mut out, &latin1(value).replace(&quoted(1), &quoted(3)));
                }
                "I" => {
                    let number = |a: u64, b: &u8| a << 8 | u64::from(*b);
                    let value = &value[..value.len().min(8)];
                    let n = if quoted(1) == "<" {
                        value.iter().rev().fold(0, number)
                    } else {
                        value.iter().fold(0, number)
                    };
                    out.extend(n.to_string().bytes());
                }
                _ => {}
            }
            rest = &rest[close + 1..];
        }
    }
    push_latin1(&mut out, rest);
    out
}

/// One character per byte.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| *b as char).collect()
}

fn push_latin1(out: &mut Vec<u8>, text: &str) {
    out.extend(text.chars().map(|c| c as u32 as u8));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(rules: &str) -> Fingerprints {
        let text = format!("Probe TCP NULL q||\n{rules}\n");
        Fingerprints::parse(&text.chars().map(|c| c as u8).collect::<Vec<u8>>())
    }

    fn one(rules: &str, reply: &[u8]) -> Option<Hit> {
        db(rules).identify("NULL", Proto::Tcp, reply)
    }

    #[test]
    fn reads_products_versions_and_helpers() {
        let hit = one(
            r#"match ssh m/^SSH-([\d.]+)-OpenSSH[_-]([\w.]+)\s*(\S*)\r?\n/i p/OpenSSH/ v/$2/ i|protocol $1; $3| o/Linux/ cpe:/a:openbsd:openssh:$2/a"#,
            b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4\r\n",
        )
        .unwrap();
        assert_eq!((hit.product.as_str(), hit.version.as_str()), ("OpenSSH", "8.2p1"));
        assert_eq!((hit.info.as_str(), hit.os.as_str()), ("protocol 2.0; Ubuntu-4", "Linux"));

        let hit = one(
            r#"match x m|^(\w+) (.*) (..)$|s p/$SUBST(1,"_",".")/ v/$P(2)/ i/$I(3,">") $I(3,"<")/"#,
            b"a_b_c 1\x00.\x002 \x01\x02\n",
        );
        let hit = hit.unwrap();
        assert_eq!(
            (hit.product.as_str(), hit.version.as_str(), hit.info.as_str()),
            ("a.b.c", "1.2", "258 513")
        );

        let hit = one(
            r#"match x m|^([\d,]+)(.*)$|s v/$SUBST(1,",",".")/ i/$SUBST(2,"\n\tMember",", ")/"#,
            b"1,2,3\n\tMember a\n\tMember b",
        );
        let hit = hit.unwrap();
        assert_eq!((hit.version.as_str(), hit.info.as_str()), ("1.2.3", ", a, b"));
    }

    #[test]
    fn hard_rules_beat_soft_ones_of_the_same_service() {
        let rules = "softmatch ftp m/^220/\nmatch smtp m/^220 mail/ p/Mail/\nmatch ftp m/^220 mail (\\d)/ p/Ftp/ v/$1/";
        let hit = one(rules, b"220 mail 7").unwrap();
        assert_eq!((hit.product.as_str(), hit.soft), ("Ftp", false));
        let hit = one(rules, b"220 other").unwrap();
        assert_eq!((hit.service.as_str(), hit.soft), ("ftp", true));
        assert_eq!(one(rules, b"nope"), None);
        // But one that names the product has the last word, as in nmap.
        let rules = "softmatch mq m/^mq.*Version/ p/MQ/\nmatch mq m/^mq/ p/MQ/ v/5.16.3 or earlier/";
        assert_eq!(one(rules, b"mq, Version: 5.18").unwrap().version, "");
    }

    #[test]
    fn a_crafted_reply_is_given_up_soon() {
        // Every way to split the digits makes the engine look for the end once more.
        let reply = format!("x{}", "1".repeat(20_000));
        let start = Instant::now();
        assert_eq!(one(r"match x m|^(?>x)1+?1+?(?>.*?END)|s", reply.as_bytes()), None);
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    }

    #[test]
    fn a_list_of_products_is_not_a_product() {
        let hit = one(&format!("match http m/^HTTP/ p/{}/", "Router, ".repeat(11)), b"HTTP/1.1 404").unwrap();
        assert_eq!((hit.service.as_str(), hit.product.as_str()), ("http", ""));
    }

    #[test]
    fn our_own_rules_tell_versions_from_words() {
        let read = |greeting: &str| {
            let reply: Vec<u8> = greeting.chars().map(|c| c as u8).collect();
            let hit = builtin().identify("NULL", Proto::Tcp, &reply).unwrap_or_default();
            format!("{} {} {}", hit.service, hit.product, hit.version).trim_end().to_string()
        };
        assert_eq!(
            read("220 ProFTPD 1.3.5e Server (ProFTPD Default Installation) [::1]\r\n"),
            "ftp ProFTPD 1.3.5e"
        );
        assert_eq!(read("220 ProFTPD Server (ProFTPD Default Installation) [::1]\r\n"), "ftp ProFTPD");
        assert_eq!(read("220-FileZilla Server 1.8.0\r\n"), "ftp FileZilla ftpd 1.8.0");
        assert_eq!(read("220 FileZilla Server ready\r\n"), "ftp FileZilla ftpd");
        assert_eq!(read("220 a.htb ESMTP Exim ready\r\n"), "smtp Exim smtpd");
        assert_eq!(read("* OK a.htb Cyrus IMAP server ready\r\n"), "imap Cyrus imapd");
        assert_eq!(read("SSH-2.0-AWS_SFTP_1.1\r\n"), "ssh AWS_SFTP_1.1");
        assert_eq!(read("SSH-2.0-files.a.htb\r\n"), "ssh", "the name of the machine");
        let broker = "\0\0\x01\x50\x01ActiveMQ\0\0\0\x0c\x01\0\0\x01\x3e\0\0\0\x02\0\x0cMaxFrameSize\x06\0\0\0\0\x06\x40\0\0\0\x0fProviderVersion\t\0\x065.18.3";
        assert_eq!(read(broker), "apachemq ActiveMQ OpenWire transport 5.18.3");

        let debugger = |reply: &[u8]| builtin().identify("AskGDB", Proto::Tcp, reply).unwrap().service;
        assert_eq!(debugger(b"+$PacketSize=2001f;QPassSignals+;QProgramSignals+#16"), "gdbserver");
        assert_eq!(debugger(b"+$PacketSize=20020;qXfer:features:read+;vContSupported+#c5"), "gdb", "QEMU");
    }

    #[test]
    fn perl_only_syntax_is_understood() {
        let yes = |pattern: &str, reply: &[u8]| {
            assert!(one(&format!("match x m|{pattern}|s"), reply).is_some(), "{pattern}");
        };
        let no = |pattern: &str, reply: &[u8]| {
            assert!(one(&format!("match x m|{pattern}|s"), reply).is_none(), "{pattern}");
        };
        yes(r#"^\0\x01\\\<\"\/$"#, b"\0\x01\\<\"/\n");
        yes(r"^{a{2}{$", b"{aa{");
        yes(r"^[][\w-.]+$", b"][a-.");
        yes(r"^[^\0-\x1f]+$", b"ab~\xff");
        yes(r"^[+-\w]$", b"-");
        yes(r"^(?!\r\n)(?>a*)b", b"aab");
        no(r"^(?!aa)a*b", b"aab");
        yes("^\\xff\\xfe\u{e9}", b"\xff\xfe\xe9");
        yes(r"^(a)\1$", b"aa");
        no(r"^a.c$", b"a\nb");
        yes(r"[[:alpha:]]-\d", b"q-1");
    }

    #[test]
    fn needles_are_never_wrong() {
        let check = |p: &str, n: &str| assert_eq!(String::from_utf8_lossy(&needle(p)), n, "{p}");
        check(r"^220 \(vsFTPd ([\d.]+)\)", "220 (vsFTPd ");
        check(r"^ab?cdef+g", "cdef");
        check(r"^abc{0,2}d", "ab");
        check(r"^(?:HTTP/1\.1) \d\d\d OK", " OK");
        check(r"^foo|barbaz", "");
        check(r"^\0\0SMB*x", "\0\0SM");
    }

    #[test]
    fn payload_escapes() {
        assert_eq!(unescape(r"GET / HTTP/1.0\r\n\0\xff\\"), b"GET / HTTP/1.0\r\n\0\xff\\");
    }

    /// Every rule nmap ships must compile, and compile to something that keeps its own needle.
    #[test]
    fn all_installed_rules_compile() {
        let db = nmap();
        if db.probes.is_empty() {
            return;
        }
        let rules: Vec<&Rule> = db.probes.iter().flat_map(|p| &p.rules).collect();
        assert!(rules.len() > 10_000, "{}", rules.len());
        let bad = std::thread::scope(|s| {
            let jobs: Vec<_> = rules
                .chunks(rules.len() / 8 + 1)
                .map(|chunk| {
                    s.spawn(move || {
                        let broken =
                            |r: &&&Rule| Engine::build(r.pattern, r.ignore_case, r.dot_all).is_none();
                        chunk.iter().filter(broken).map(|r| r.pattern).collect::<Vec<_>>()
                    })
                })
                .collect();
            jobs.into_iter().flat_map(|j| j.join().unwrap()).collect::<Vec<_>>()
        });
        assert!(bad.is_empty(), "{} rules fail, first: {:?}", bad.len(), &bad[..bad.len().min(5)]);
    }
}
