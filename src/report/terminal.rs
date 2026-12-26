//! The results as a person reads them, in the terminal or in a text file.

use super::style::{self, BAD, BOLD, COMMAND, DIM, HOT, PORT, VERSION, fit, len, pad, paint, wrap};
use crate::advice::next_steps;
use crate::exploit::commands::Toolbox;
use crate::exploit::rank::WORTH_SHOWING;
use crate::exploit::search::cve_number;
use crate::model::{Host, Lead, LeadKind, Port, Proto, shell_quote};

/// How much to show, and how wide.
pub struct View<'a> {
    pub width: usize,
    /// Show everything, including long shots.
    pub all: bool,
    pub tools: &'a Toolbox,
}

const PWN: [&str; 6] = [
    "██████╗ ██╗    ██╗███╗   ██╗",
    "██╔══██╗██║    ██║████╗  ██║",
    "██████╔╝██║ █╗ ██║██╔██╗ ██║",
    "██╔═══╝ ██║███╗██║██║╚██╗██║",
    "██║     ╚███╔███╔╝██║ ╚████║",
    "╚═╝      ╚══╝╚══╝ ╚═╝  ╚═══╝",
];
const RADAR: [&str; 6] = [
    "██████╗  █████╗ ██████╗  █████╗ ██████╗ ",
    "██╔══██╗██╔══██╗██╔══██╗██╔══██╗██╔══██╗",
    "██████╔╝███████║██║  ██║███████║██████╔╝",
    "██╔══██╗██╔══██║██║  ██║██╔══██║██╔══██╗",
    "██║  ██║██║  ██║██████╔╝██║  ██║██║  ██║",
    "╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝",
];

/// Black and white: solid blocks bright, shadow edges grey.
pub fn banner(width: usize) -> String {
    let rows: Vec<String> = if width >= 74 {
        PWN.iter().zip(RADAR).map(|(a, b)| format!("{a} {b}")).collect()
    } else {
        PWN.iter().map(|r| r.to_string()).chain(RADAR.iter().map(|r| r.to_string())).collect()
    };
    let mut out = String::from("\n");
    for row in rows {
        let mut line = String::from("  ");
        let mut chars = row.trim_end().chars().peekable();
        while let Some(first) = chars.next() {
            let solid = first == '█';
            let mut run = String::from(first);
            while let Some(c) = chars.next_if(|c| (*c == '█') == solid) {
                run.push(c);
            }
            line.push_str(&paint(if solid { "1;97" } else { DIM }, &run));
        }
        out.push_str(&line);
        out.push('\n');
    }
    let version = concat!("v", env!("CARGO_PKG_VERSION"));
    out.push_str(&format!(
        "\n  {}   {}\n",
        paint(BOLD, "every open port, what runs on it, and the best way in"),
        paint(DIM, version)
    ));
    out.push_str(&format!(
        "  {}\n",
        paint(DIM, "recon only, it never fires. scan only what you are allowed to.")
    ));
    out
}

/// Colour of a score: red means do this now, yellow means worth a try.
fn badge(score: u8) -> String {
    let text = format!(" {score:>3} ");
    match score {
        80.. => paint("1;97;41", &text),
        60..=79 => paint("1;30;43", &text),
        _ => paint("1;30;47", &text),
    }
}

fn heading(title: &str, extra: &str, width: usize) -> String {
    let extra = fit(extra, width.saturating_sub(title.len() + 6));
    let extra = if extra.is_empty() { extra } else { format!("  {}", paint(DIM, &extra)) };
    format!("\n  {}{extra}\n\n", paint(BOLD, title))
}

fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Everything about one machine, or about one product the user asked for.
pub fn host(host: &Host, view: &View) -> String {
    let mut out = String::new();
    if host.is_lookup() {
        ways_in(&mut out, host, view);
        later(&mut out, host, view);
        return out;
    }
    title(&mut out, host, view);
    ports(&mut out, host, view);
    // The commands after this may use the names, so the names have to work first.
    names(&mut out, host, &std::fs::read_to_string("/etc/hosts").unwrap_or_default(), view);
    let above = out.lines().count();
    ways_in(&mut out, host, view);
    next(&mut out, host, view);
    later(&mut out, host, view);
    if out.lines().count() - above > SCREEN {
        best_again(&mut out, host, view);
    }
    out
}

/// So many lines are surely still on the screen when the scan ends.
const SCREEN: usize = 30;

/// The end of a long report is what people see first, so it says once more where to start.
fn best_again(out: &mut String, host: &Host, view: &View) {
    let best = choose(host, false, view).0.first().copied().filter(|lead| lead.score >= GOOD);
    let Some(lead) = best.filter(|_| !host.is_lookup()) else { return };
    out.push_str(&heading("BEST WAY IN", "number 1 from above", view.width));
    for line in wrap(&format!("{}{}.", lead.title, on_port(lead)), view.width.saturating_sub(4)) {
        out.push_str(&format!("  {}\n", paint(BOLD, &line)));
    }
    for command in lead.commands.iter().take(1) {
        command_line(out, "  ", &command.run, &command.why, view.width.saturating_sub(4));
    }
}

/// A lead with so many points is worth your time.
const GOOD: u8 = 60;

fn on_port(lead: &Lead) -> String {
    if lead.port == 0 { String::new() } else { format!(" on port {}", lead.port) }
}

fn title(out: &mut String, host: &Host, view: &View) {
    let mut facts: Vec<String> = Vec::new();
    facts.extend(host.os.clone());
    if let Some(ms) = host.latency_ms {
        facts.push(if ms < 1.0 { "under 1 ms away".into() } else { format!("{ms:.0} ms away") });
    }
    let width = view.width.saturating_sub(4);
    let facts = fit(&facts.join(" · "), width.saturating_sub(len(&host.addr) + 2));
    let room = width.saturating_sub(len(&facts));
    let mut left = paint("1;97", &host.addr);
    if let Some(name) = host.names.first() {
        left.push_str(&format!("  {}", fit(name, room.saturating_sub(len(&host.addr) + 4))));
    }
    out.push_str(&format!("\n  {}\n", format!("{}{facts}", pad(&left, room)).trim_end()));
    out.push_str(&format!("  {}\n", paint(DIM, &"─".repeat(width))));
}

pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", thousands(n), if n == 1 { one } else { many })
}

/// A sentence between two results, about the scan as a whole.
pub fn aside(text: &str, view: &View) -> String {
    let lines = wrap(text, view.width.saturating_sub(4));
    format!("\n{}", lines.iter().map(|line| format!("  {}\n", paint(DIM, line))).collect::<String>())
}

/// "30 open ports out of 65,535, plus 4 over UDP. A firewall hides the rest."
pub fn port_count(host: &Host) -> String {
    let tcp = host.ports.iter().filter(|p| p.proto == Proto::Tcp).count();
    let udp = host.ports.len() - tcp;
    let found = if tcp == 0 { "No open ports".into() } else { plural(tcp, "open port", "open ports") };
    let mut line = format!("{found} out of {}", thousands(host.scanned));
    if udp > 0 {
        line.push_str(&format!(", plus {udp} over UDP"));
    }
    if host.silent > host.scanned / 2 && host.silent < host.scanned {
        line.push_str(if tcp == 0 {
            ". A firewall hides most of them"
        } else {
            ". A firewall hides the rest"
        });
    } else if host.ports.is_empty() && host.silent == 0 {
        line.push_str(". The machine is up, but refuses every connection");
    }
    line + "."
}

fn ports(out: &mut String, host: &Host, view: &View) {
    if host.scanned > 0 {
        out.push_str(&format!("  {}\n", paint(DIM, &port_count(host))));
    }
    for remark in &host.remarks {
        for line in wrap(remark, view.width.saturating_sub(4)) {
            out.push_str(&format!("  {}\n", paint(HOT, &line)));
        }
    }
    if host.ports.is_empty() {
        return;
    }
    // The same thing on several ports, such as Samba, Windows RPC or plain silence, is told once.
    let mut groups: Vec<Vec<&Port>> = Vec::new();
    for port in &host.ports {
        match groups.iter_mut().find(|group| is_twin(group[0], port)) {
            Some(group) => group.push(port),
            None => groups.push(vec![port]),
        }
    }
    let service_width = groups.iter().map(|g| service(g[0]).len()).max().unwrap_or(0).clamp(7, 26);
    let port_width = groups.iter().map(|g| numbers(g).0.len() + 2).max().unwrap_or(0).max(9);
    let indent = 2 + port_width + service_width + 2;
    let room = view.width.saturating_sub(indent + 2).max(24);
    out.push_str(&format!(
        "\n  {}{}{}\n",
        paint(DIM, &pad("PORT", port_width)),
        paint(DIM, &pad("SERVICE", service_width + 2)),
        paint(DIM, "WHAT RUNS THERE")
    ));
    for group in groups {
        let (port, (number, also)) = (group[0], numbers(&group));
        let mut lines = software(port, room);
        lines.extend(notes(port, room, view.all));
        lines.extend(wrap(&also, room).iter().map(|line| paint(DIM, line)));
        if lines.is_empty() {
            lines.push(String::new());
        }
        for (i, line) in lines.iter().enumerate() {
            let left = if i == 0 {
                format!(
                    "  {}{}",
                    pad(&paint(PORT, &number), port_width),
                    pad(&service(port), service_width + 2)
                )
            } else {
                " ".repeat(indent)
            };
            out.push_str(format!("{left}{line}").trim_end());
            out.push('\n');
        }
    }
}

/// Nothing tells these two apart but their number.
fn is_twin(a: &Port, b: &Port) -> bool {
    (a.proto, a.tls, &a.service, &a.banner) == (b.proto, b.tls, &b.service, &b.banner)
        && a.notes == b.notes
        && a.software
            .iter()
            .map(|s| (&s.product, &s.version))
            .eq(b.software.iter().map(|s| (&s.product, &s.version)))
}

/// What to write in the first column for ports that are the same, and what does not fit there.
fn numbers(group: &[&Port]) -> (String, String) {
    let number = |port: &&Port| match port.proto {
        Proto::Tcp => port.number.to_string(),
        Proto::Udp => format!("{}/udp", port.number),
    };
    let mut all: Vec<String> = group.iter().map(number).collect();
    if all.len() == 2 {
        return (all.join(", "), String::new());
    }
    let first = all.remove(0);
    (first, if all.is_empty() { String::new() } else { format!("also on {}", all.join(", ")) })
}

fn service(port: &Port) -> String {
    let name = if port.service.is_empty() { "unknown" } else { &port.service };
    match (port.tls, name) {
        (true, "http") => "https".into(),
        (true, name) => format!("{name}+tls"),
        (false, name) => name.into(),
    }
}

/// "vsftpd 2.3.4", with the version standing out, several products separated by commas.
fn software(port: &Port, room: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for sw in &port.software {
        let version = fit(&sw.version, room.saturating_sub(len(&sw.product) + 1).max(8));
        let text = match version.as_str() {
            "" => sw.product.clone(),
            v => format!("{} {}", sw.product, paint(VERSION, v)),
        };
        if current.is_empty() {
            current = text;
        } else if len(&current) + 2 + len(&text) <= room {
            current = format!("{current}, {text}");
        } else {
            lines.push(std::mem::replace(&mut current, text));
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() && !port.banner.is_empty() {
        lines.push(paint(DIM, &fit(&format!("says \"{}\"", port.banner), room)));
    }
    lines
}

/// The facts next to a port, highlighted ones first.
fn notes(port: &Port, room: usize, all: bool) -> Vec<String> {
    const SHOWN: usize = 6;
    let mut lines = Vec::new();
    let (hot, plain): (Vec<_>, Vec<_>) = port.notes.iter().partition(|n| n.hot);
    let total = port.notes.len();
    let shown = if all { total } else { SHOWN };
    for note in hot.into_iter().chain(plain).take(shown) {
        let label = if note.label.is_empty() { String::new() } else { format!("{}: ", note.label) };
        let rows = wrap(&format!("{label}{}", note.text), room);
        // A highlighted fact is worth its space, whatever the width.
        let limit = if all || note.hot { usize::MAX } else { 2 };
        for (i, row) in rows.iter().take(limit).enumerate() {
            let more = i + 1 == limit && rows.len() > limit;
            let row = if more { fit(&format!("{row} …"), room) } else { row.clone() };
            lines.push(if note.hot {
                paint(HOT, &row)
            } else if i == 0 && !label.is_empty() && row.starts_with(label.trim_end()) {
                let (head, tail) = row.split_at(label.trim_end().len());
                format!("{}{tail}", paint(DIM, head))
            } else {
                row
            });
        }
    }
    if total > shown {
        lines.push(paint(DIM, &format!("and {} more details with --all", total - shown)));
    }
    lines
}

/// One sentence that says where to start.
fn verdict(top: &Lead) -> String {
    let port = on_port(top);
    match top.score {
        80.. => format!("Start here: {}{port}.", top.title),
        GOOD..=79 => format!("Worth trying first: {}{port}.", top.title),
        _ => format!("Nothing certain. The best bet is {}{port}.", top.title),
    }
}

/// What to say when there is no lead worth showing.
fn empty_handed(host: &Host, view: &View) -> String {
    let more = match choose(host, false, view).1 {
        0 => String::new(),
        n => format!(" Use --all to see {}.", plural(n, "long shot", "long shots")),
    };
    if !host.is_lookup() {
        let steps = !next_steps(host, view.tools, 1).is_empty();
        let steps = if steps { " The steps below are where to look next." } else { "" };
        return format!("No good exploit fits what runs here.{steps}{more}");
    }
    let has_version = host.ports.iter().flat_map(|p| &p.software).any(|s| !s.version.is_empty());
    if !choose(host, true, view).0.is_empty() {
        "Nothing good works over the network. For the exploits below you need a shell on the machine first."
            .into()
    } else if !more.is_empty() {
        format!("No good exploit known.{more}")
    } else if host.names.first().is_some_and(|name| cve_number(name).is_some()) {
        "No exploit for this CVE in Exploit-DB or Metasploit. There may still be one elsewhere.".into()
    } else if has_version {
        "No exploit known. Check the spelling, or leave out the version.".into()
    } else {
        "No exploit known. Check the spelling. If this is the name of a machine, use its IP address.".into()
    }
}

/// The leads of one kind that this view shows, and how many there are besides.
pub fn choose<'a>(host: &'a Host, local: bool, view: &View) -> (Vec<&'a Lead>, usize) {
    let of_kind = host.leads.iter().filter(|l| (l.kind == LeadKind::Local) == local);
    let (shown, hidden): (Vec<_>, Vec<_>) = of_kind.partition(|l| view.all || l.score >= WORTH_SHOWING);
    (shown, hidden.len())
}

pub fn ways_in(out: &mut String, host: &Host, view: &View) {
    /// So many leads get the full story. After them, the other good ones get a line each.
    const IN_FULL: usize = 8;
    if host.ports.is_empty() {
        return;
    }
    let (leads, hidden) = choose(host, false, view);
    let product = host.names.first().filter(|_| host.is_lookup());
    let order = (!leads.is_empty()).then_some("best first");
    let extra: Vec<&str> = product.map(String::as_str).into_iter().chain(order).collect();
    out.push_str(&heading("WAYS IN", &extra.join(", "), view.width));
    let mut summary = leads.first().map_or_else(|| empty_handed(host, view), |top| verdict(top));
    if product.is_some() && !leads.is_empty() {
        summary.push_str(&format!(" Write the machine's address where a command says {}.", host.addr));
    }
    for line in wrap(&summary, view.width.saturating_sub(4)) {
        out.push_str(&format!("  {line}\n"));
    }
    let (full, rest) = leads.split_at(if view.all { leads.len() } else { leads.len().min(IN_FULL) });
    for (i, lead) in full.iter().enumerate() {
        out.push('\n');
        headline(out, i + 1, lead, view);
        details(out, lead, view);
    }
    let good = rest.iter().take_while(|l| l.score >= GOOD).count();
    if good > 0 {
        out.push_str(&aside("Also good, explained with --all:", view));
        out.push('\n');
    }
    for (i, lead) in rest[..good].iter().enumerate() {
        headline(out, full.len() + i + 1, lead, view);
    }
    let weaker = rest.len() - good + hidden;
    // Without any lead, the summary has already said this.
    if weaker > 0 && !leads.is_empty() {
        let text = format!("and {} with --all", plural(weaker, "weaker match", "weaker matches"));
        out.push_str(&aside(&text, view));
    }
}

/// Columns in front of the title of a lead: its number and its score.
const HEAD: usize = 2 + 3 + 5 + 2;

/// "port 80", "ports 139, 445", or "port 80 and 7 more" when there are more than `most` others.
pub fn place(lead: &Lead, most: usize) -> String {
    let udp = if lead.proto == Proto::Udp { "/udp" } else { "" };
    match (lead.port, lead.more_ports.len()) {
        (0, _) => String::new(),
        (p, 0) => format!("port {p}{udp}"),
        (p, n) if n <= most => {
            let more: Vec<String> = lead.more_ports.iter().map(u16::to_string).collect();
            format!("ports {p}{udp}, {}", more.join(", "))
        }
        (p, n) => format!("port {p}{udp} and {n} more"),
    }
}

/// Number, score and title on the left, port on the right.
fn headline(out: &mut String, number: usize, lead: &Lead, view: &View) {
    let place = place(lead, 2);
    let room = view.width.saturating_sub(HEAD + 2 + len(&place) + 2).max(20);
    let mut titles = wrap(&lead.title, room).into_iter();
    let first = titles.next().unwrap_or_default();
    let gap = " ".repeat(room.saturating_sub(len(&first)) + 2);
    let line = format!(
        "  {}{}  {}{gap}{}",
        pad(&paint(DIM, &number.to_string()), 3),
        badge(lead.score),
        paint(BOLD, &first),
        paint(PORT, &place)
    );
    out.push_str(line.trim_end());
    out.push('\n');
    for rest in titles {
        out.push_str(&format!("{}{}\n", " ".repeat(HEAD), paint(BOLD, &rest)));
    }
}

/// What a lead gives you, why it is here, and how to use it.
fn details(out: &mut String, lead: &Lead, view: &View) {
    let indent = " ".repeat(HEAD);
    let room = view.width.saturating_sub(HEAD + 2);
    for line in wrap(&lead.what, room) {
        out.push_str(&format!("{indent}{line}\n"));
    }
    for line in wrap(&reasons(lead), room) {
        out.push_str(&format!("{indent}{}\n", paint(DIM, &line)));
    }
    let shown = if view.all { usize::MAX } else { 2 };
    for command in lead.commands.iter().take(shown) {
        command_line(out, &indent, &command.run, &command.why, room);
    }
}

/// "exact version (2.3.4) · needs a login · metasploit (excellent) · exploit-db ×2 (verified)"
fn reasons(lead: &Lead) -> String {
    let mut parts = vec![lead.why.clone()];
    if lead.needs_login {
        parts.push("needs a login".into());
    }
    parts.extend(lead.cves.first().cloned());
    for kind in ["metasploit", "exploit-db", "github"] {
        let of_kind: Vec<_> = lead.sources.iter().filter(|s| s.kind == kind).collect();
        let Some(best) = of_kind.first() else { continue };
        let count = if of_kind.len() > 1 { format!(" ×{}", of_kind.len()) } else { String::new() };
        let quality = if best.quality.is_empty() { String::new() } else { format!(" ({})", best.quality) };
        parts.push(format!("{kind}{count}{quality}"));
    }
    parts.retain(|p| !p.is_empty());
    parts.join(" · ")
}

/// A command stays on one line, however long, so that it can be copied. The terminal wraps it.
fn command_line(out: &mut String, indent: &str, run: &str, why: &str, room: usize) {
    out.push_str(&format!("{indent}{} {}", paint(DIM, "$"), paint(COMMAND, run)));
    if !why.is_empty() && len(run) + len(why) + 6 <= room {
        out.push_str(&format!("  {}\n", paint(DIM, &format!("# {why}"))));
        return;
    }
    out.push('\n');
    for line in wrap(why, room.saturating_sub(4)) {
        out.push_str(&format!("{indent}  {}\n", paint(DIM, &format!("# {line}"))));
    }
}

/// With a capital letter at the start, like a sentence.
pub fn capital(text: &str) -> String {
    text.get(..1).map_or(text.into(), |first| first.to_ascii_uppercase() + &text[1..])
}

fn next(out: &mut String, host: &Host, view: &View) {
    let steps = next_steps(host, view.tools, if view.all { usize::MAX } else { 5 });
    if steps.is_empty() {
        return;
    }
    let strong = host.leads.iter().any(|l| l.kind != LeadKind::Local && l.score >= WORTH_SHOWING);
    out.push_str(&heading("NEXT", if strong { "if those don't work" } else { "things to try" }, view.width));
    for step in steps {
        for line in wrap(&capital(&step.why), view.width.saturating_sub(4)) {
            out.push_str(&format!("  {line}\n"));
        }
        command_line(out, "  ", &step.run, "", view.width);
    }
}

fn later(out: &mut String, host: &Host, view: &View) {
    const SHOWN: usize = 3;
    let (leads, hidden) = choose(host, true, view);
    if leads.is_empty() {
        return;
    }
    out.push_str(&heading("LATER", "once you have a shell, for admin rights", view.width));
    let shown = if view.all { leads.len() } else { leads.len().min(SHOWN) };
    let (indent, room) = (" ".repeat(8), view.width.saturating_sub(10));
    for lead in &leads[..shown] {
        let fits = if host.is_lookup() { String::new() } else { format!(" (fits {})", lead.software) };
        let lines = wrap(&format!("{}{fits}", lead.title), room);
        out.push_str(&format!("  {} {}\n", badge(lead.score), lines.join(&format!("\n{indent}"))));
        if let Some(c) = lead.commands.first() {
            command_line(out, &indent, &c.run, &c.why, room);
        }
    }
    let more = leads.len() - shown + hidden;
    if more > 0 {
        out.push_str(&aside(&format!("and {more} more with --all"), view));
    }
}

/// The address that a hosts file gives for a name. The first line that has it counts.
fn address_of<'a>(name: &str, hosts_file: &'a str) -> Option<&'a str> {
    hosts_file.lines().find_map(|line| {
        let mut words = line.split('#').next()?.split_whitespace();
        let address = words.next()?;
        words.any(|word| word.eq_ignore_ascii_case(name)).then_some(address)
    })
}

/// The command that makes names of this machine work on this computer.
pub fn teach_names(host: &Host, names: &[&str]) -> String {
    let line = shell_quote(&format!("{} {}", host.addr, names.join(" ")));
    format!("echo {line} | sudo tee -a /etc/hosts")
}

/// The names worth teaching to your computer. Only websites and Windows domains care what you call them.
pub fn useful_names(host: &Host) -> Vec<&str> {
    let cares = |p: &Port| p.service == "http" || p.domain.is_some();
    let names = host.names.iter().map(String::as_str);
    // Linux makes up "localdomain" when nobody gave it a real one.
    names.filter(|name| host.ports.iter().any(cares) && !name.ends_with(".localdomain")).collect()
}

/// The names that this computer cannot find by itself.
fn names(out: &mut String, host: &Host, hosts_file: &str, view: &View) {
    const SHOWN: usize = 12;
    let known = |name: &&str| address_of(name, hosts_file) == Some(host.addr.as_str());
    let new: Vec<&str> = useful_names(host).into_iter().filter(|name| !known(name)).collect();
    if new.is_empty() {
        return;
    }
    let shown = if view.all { new.len() } else { new.len().min(SHOWN) };
    out.push_str(&heading("NAMES", "add them first, some sites need them", view.width));
    command_line(out, "  ", &teach_names(host, &new[..shown]), "", view.width);
    for (name, old) in new.iter().filter_map(|name| Some((name, address_of(name, hosts_file)?))) {
        let text = format!("Your /etc/hosts sends {name} to {old}. Delete that line first, or it wins.");
        for line in wrap(&text, view.width.saturating_sub(4)) {
            out.push_str(&format!("  {}\n", paint(HOT, &line)));
        }
    }
    if new.len() > shown {
        out.push_str(&aside(&format!("and {} more with --all", new.len() - shown), view));
    }
}

/// The last line: what was done and how long it took.
pub fn footer(searched: usize, seconds: f64, saved: Option<&str>) -> String {
    let mut line = format!("{} exploits searched, done in {}", thousands(searched), duration(seconds));
    if let Some(file) = saved {
        line.push_str(&format!(", saved to {file}"));
    }
    let warn = if searched == 0 {
        format!("\n  {}\n", paint(BAD, "No exploit database found. Run: pwnradar --update"))
    } else {
        String::new()
    };
    format!("{warn}\n  {}\n\n", paint(DIM, &format!("{line}.")))
}

/// The last line for results that were saved earlier.
pub fn reopened(age: u64, saved: Option<&str>) -> String {
    let age = match age {
        0..120 => "a moment ago".into(),
        120..7200 => format!("{} minutes ago", age / 60),
        7200..172_800 => format!("{} hours ago", age / 3600),
        _ => format!("{} days ago", age / 86_400),
    };
    let saved = saved.map_or(String::new(), |file| format!(" Saved to {file}."));
    format!("\n  {}\n\n", paint(DIM, &format!("Saved results from {age}. Nothing was scanned.{saved}")))
}

pub fn duration(seconds: f64) -> String {
    match seconds {
        s if s < 10.0 => format!("{s:.1}s"),
        s if s < 100.0 => format!("{s:.0}s"),
        s => format!("{}m {:02}s", s as u64 / 60, s as u64 % 60),
    }
}

/// One line per machine, for scans of a whole network.
pub fn overview(hosts: &[Host], view: &View) -> String {
    let mut out = heading("ALL MACHINES", "easiest first", view.width);
    let mut order: Vec<&Host> = hosts.iter().filter(|h| !h.is_lookup()).collect();
    let top =
        |h: &Host| h.leads.iter().find(|l| l.kind != LeadKind::Local && l.score >= WORTH_SHOWING).cloned();
    order.sort_by_key(|h| std::cmp::Reverse((top(h).map(|l| l.score), h.ports.len())));
    let label =
        |h: &Host| [&h.addr].into_iter().chain(h.names.first()).cloned().collect::<Vec<_>>().join("  ");
    let column = order.iter().map(|h| len(&label(h))).max().unwrap_or(0).clamp(14, view.width / 2);
    for h in order {
        let (mark, what) = match (top(h), h.ports.len()) {
            (Some(lead), _) => (badge(lead.score), lead.title),
            (None, 0) => (paint(DIM, "  -  "), "no open ports".into()),
            (None, n) => (paint(DIM, "  -  "), plural(n, "open port", "open ports")),
        };
        let left = format!("  {mark}  {}  ", pad(&paint(PORT, &fit(&label(h), column)), column));
        out.push_str(&format!("{left}{}\n", fit(&what, view.width.saturating_sub(len(&left) + 2))));
    }
    out
}

/// The same text without colors, for files.
pub fn plain(text: &str) -> String {
    style::strip(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Command, Software, SourceRef};

    fn sample() -> Host {
        let mut h = Host::new("10.10.10.3");
        (h.os, h.latency_ms, h.scanned) = (Some("Ubuntu 8.04".into()), Some(61.2), 65535);
        h.names = vec!["demo.lab".into()];
        let mut ftp = Port::new(21, Proto::Tcp);
        ftp.service = "ftp".into();
        ftp.add_software(Software::new("vsftpd", "2.3.4", "banner"));
        ftp.hot("login", "anyone can log in");
        let mut odd = Port::new(9004, Proto::Tcp);
        odd.banner = "Welcome to the vault. Access code:".into();
        odd.domain = Some("demo.lab".into());
        h.ports = vec![ftp, odd];
        h.leads = vec![Lead {
            score: 100,
            title: "vsftpd 2.3.4 backdoor".into(),
            what: "Someone hid a backdoor in this release. It opens a root shell for anyone who knocks."
                .into(),
            why: "exact version match (2.3.4)".into(),
            kind: LeadKind::Remote,
            port: 21,
            proto: Proto::Tcp,
            more_ports: vec![],
            software: "vsftpd 2.3.4".into(),
            needs_login: false,
            cves: vec!["CVE-2011-2523".into()],
            sources: vec![SourceRef {
                kind: "metasploit".into(),
                id: "exploit/unix/ftp/vsftpd_234_backdoor".into(),
                quality: "excellent".into(),
                url: String::new(),
            }],
            commands: vec![Command::new("msfconsole -q -x \"use x; run\"", "opens the shell")],
        }];
        h
    }

    #[test]
    fn everything_but_commands_fits_the_width() {
        let tools = Toolbox::default();
        for width in [50, 80, 108] {
            let mut machine = sample();
            machine.names.push("a-very-long-name-for-a-domain-controller.research.example.lab".into());
            machine.leads.extend(with_leads(12, 70, LeadKind::Remote).leads);
            machine.leads.extend(with_leads(2, 70, LeadKind::Local).leads);
            let text = plain(&host(&machine, &View { width, all: false, tools: &tools }));
            for line in text.lines().filter(|l| !l.trim_start().starts_with('$')) {
                assert!(len(line) <= width, "{width}: {} {line:?}", len(line));
            }
            for needed in ["vsftpd 2.3.4 backdoor", "Ubuntu 8.04", "exact version", "/etc/hosts", "vault"] {
                assert!(text.replace("\n", " ").contains(needed), "{needed} at {width}:\n{text}");
            }
        }
    }

    #[test]
    fn the_same_thing_on_several_ports_is_told_once() {
        let port = |number: u16, service: &str, product: &str| {
            let mut port = Port::new(number, Proto::Tcp);
            port.service = service.into();
            port.add_software(Software::new(product, "", "banner"));
            port
        };
        let mut h = Host::new("10.10.10.3");
        h.ports = [139, 445].map(|n| port(n, "smb", "Samba")).to_vec();
        h.ports.extend([49664, 49665, 49666].map(|n| port(n, "msrpc", "Microsoft Windows RPC")));
        let view = View { width: 80, all: false, tools: &Toolbox::default() };
        let text = plain(&host(&h, &view));
        assert!(text.contains("  139, 445  smb      Samba\n"), "{text}");
        assert!(text.contains("  49664     msrpc    Microsoft Windows RPC\n"), "{text}");
        assert!(text.contains("  also on 49665, 49666\n"), "{text}");
        h.ports[1].hot("shares", "backup (read)");
        assert!(plain(&host(&h, &view)).contains("  445      smb      Samba\n"));
    }

    #[test]
    fn small_helpers() {
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(
            (duration(4.25), duration(61.0), duration(125.0)),
            ("4.2s".into(), "61s".into(), "2m 05s".into())
        );
        assert_eq!(
            (capital("try it"), capital("élan"), capital("")),
            ("Try it".into(), "élan".into(), "".into())
        );
    }

    /// A machine with so many leads, all with this score.
    fn with_leads(count: usize, score: u8, kind: LeadKind) -> Host {
        let mut h = sample();
        let lead = |n| Lead { score, kind, title: format!("Bug {n}"), ..h.leads[0].clone() };
        h.leads = (1..=count).map(lead).collect();
        h
    }

    #[test]
    fn strong_leads_are_never_called_weak() {
        let view = View { width: 80, all: false, tools: &Toolbox::default() };
        let mut h = with_leads(11, 75, LeadKind::Remote);
        h.leads.extend(with_leads(2, 50, LeadKind::Remote).leads);
        h.leads.extend(with_leads(3, 10, LeadKind::Remote).leads);
        let text = plain(&host(&h, &view));
        // Eight in full, three with a line each, and the true number of the others.
        assert_eq!(text.matches("exact version match").count(), 8, "{text}");
        assert!(text.contains("\n  11   75   Bug 11 "), "{text}");
        assert!(text.contains("and 5 weaker matches with --all"), "{text}");
        let everything = plain(&host(&h, &View { all: true, ..view }));
        assert_eq!(everything.matches("exact version match").count(), 16);
        assert!(!everything.contains("--all"), "{everything}");
    }

    #[test]
    fn a_long_report_ends_with_the_best_way_in() {
        let view = View { width: 80, all: false, tools: &Toolbox::default() };
        let end = "\n  BEST WAY IN  number 1 from above\n\n  Bug 1 on port 21.\n  $ ";
        let long = plain(&host(&with_leads(9, 75, LeadKind::Remote), &view));
        assert!(long.contains("\n  Worth trying first: Bug 1 on port 21.\n"), "{long}");
        assert!(long.rsplit("\n\n  NEXT").next().unwrap().contains(end), "{long}");
        // Nothing has scrolled away here, or nothing is good enough.
        for h in [with_leads(1, 75, LeadKind::Remote), with_leads(9, 50, LeadKind::Remote)] {
            assert!(!plain(&host(&h, &view)).contains("BEST WAY IN"));
        }
    }

    #[test]
    fn names_come_before_the_commands_that_need_them() {
        let view = View { width: 80, all: false, tools: &Toolbox::default() };
        let mut h = sample();
        h.names = vec!["demo.htb".into(), "git.demo.htb".into()];
        let section = |file: &str| {
            let mut out = String::new();
            names(&mut out, &h, file, &view);
            plain(&out)
        };
        assert!(section("127.0.0.1 localhost").contains("echo '10.10.10.3 demo.htb git.demo.htb' |"));
        assert_eq!(section("10.10.10.3 git.demo.htb demo.htb # mine"), "");
        let old = section("10.10.10.3 git.demo.htb\n10.9.9.9 Demo.htb");
        assert!(old.contains("echo '10.10.10.3 demo.htb' |"), "{old}");
        assert!(old.contains("sends demo.htb to 10.9.9.9. Delete that line"), "{old}");
        let text = plain(&host(&h, &view));
        assert!(text.find("NAMES") < text.find("WAYS IN"), "{text}");
        // A name is no use for FTP, and Linux makes some up.
        h.names.push("pc.localdomain".into());
        assert_eq!(useful_names(&h), ["demo.htb", "git.demo.htb"]);
        h.ports.truncate(1);
        assert_eq!(useful_names(&h), [""; 0]);
    }

    #[test]
    fn highlighted_facts_are_never_cut() {
        let mut h = sample();
        let clock =
            "7 h ahead of yours. Kerberos logins fail above 5 min, so first run: sudo ntpdate 10.10.10.3";
        h.ports[0].hot("clock", clock);
        h.ports[0].note("motd", "blah ".repeat(60));
        let text = plain(&host(&h, &View { width: 50, all: false, tools: &Toolbox::default() }));
        let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(words.contains(clock) && words.contains("blah …"), "{text}");
    }

    #[test]
    fn the_first_line_says_what_the_ports_did() {
        let mut h = Host::new("10.10.10.3");
        h.scanned = 1000;
        assert_eq!(
            port_count(&h),
            "No open ports out of 1,000. The machine is up, but refuses every connection."
        );
        h.silent = 990;
        assert_eq!(port_count(&h), "No open ports out of 1,000. A firewall hides most of them.");
        h.silent = 1000;
        assert_eq!(port_count(&h), "No open ports out of 1,000.");
        (h.ports, h.silent) = (vec![Port::new(22, Proto::Tcp), Port::new(53, Proto::Udp)], 990);
        assert_eq!(port_count(&h), "1 open port out of 1,000, plus 1 over UDP. A firewall hides the rest.");
    }

    #[test]
    fn nothing_found_is_said_plainly() {
        let view = View { width: 90, all: false, tools: &Toolbox::default() };
        let mut host = Host::new("10.10.10.3");
        host.ports.push(Port::new(22, Proto::Tcp));
        host.ports[0].service = "ssh".into();
        assert_eq!(empty_handed(&host, &view), "No good exploit fits what runs here.");
        host.ports.push(Port::new(80, Proto::Tcp));
        host.ports[1].service = "http".into();
        assert!(empty_handed(&host, &view).ends_with("where to look next."));
        // The same for a product without a machine.
        host.ports.truncate(1);
        host.ports[0].number = 0;
        host.names = vec!["sudo".into()];
        assert!(empty_handed(&host, &view).contains("use its IP address"));
        host.ports[0].add_software(Software::new("sudo", "1.8.31", "you"));
        assert!(empty_handed(&host, &view).contains("leave out the version"));
        host.leads = with_leads(1, 92, LeadKind::Local).leads;
        assert!(empty_handed(&host, &view).contains("you need a shell on the machine first"));
    }

    #[test]
    fn the_overview_starts_with_the_easiest_machine() {
        let mut quiet = Host::new("10.10.10.9");
        quiet.scanned = 1000;
        let text =
            plain(&overview(&[quiet, sample()], &View { width: 80, all: false, tools: &Toolbox::default() }));
        assert!(text.contains("   100   10.10.10.3  demo.lab  vsftpd 2.3.4 backdoor\n"), "{text}");
        assert!(text.ends_with("    -    10.10.10.9            no open ports\n"), "{text}");
    }
}
