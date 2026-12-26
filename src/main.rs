//! The command line.

use clap::Parser;
use sploitscout::exploit::commands::Toolbox;
use sploitscout::exploit::rank::WORTH_SHOWING;
use sploitscout::model::{Host, Port, Proto, Software};
use sploitscout::progress::{Pass, Progress};
use sploitscout::recon::{Options, Recon};
use sploitscout::report::file::{Format, Report};
use sploitscout::report::style;
use sploitscout::report::terminal::{self, View, plural};
use sploitscout::scan::{ping, ports};
use sploitscout::target::{self, Machine, What};
use sploitscout::{nmapxml, update};
use std::io::{ErrorKind, IsTerminal, Write};
use std::net::IpAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const EXAMPLES: &str = "\
Examples:
  sploitscout 10.10.10.3               scan one machine
  sploitscout 10.10.10.0/24            scan a network, common ports if it's big
  sploitscout targets.txt              scan every machine in a list
  sploitscout 10.10.10.3 -o report.md  save the results as well
  sploitscout report.json --all        look at saved results again, without scanning
  sploitscout \"vsftpd 2.3.4\"           look up one product, without scanning
  sploitscout old-scan.xml             rank the results of an earlier nmap scan

Scan only machines you are allowed to test.";

/// Options of nmap that people type without thinking. They must not end up meaning something else:
/// "-sV" would look up a product called "V", and "-oX" save the results as "X".
const NMAP_OPTIONS: [&str; 22] = [
    "-A", "-F", "-O", "-Pn", "-T3", "-T4", "-T5", "-n", "-oA", "-oG", "-oN", "-oX", "-sC", "-sCV", "-sS",
    "-sT", "-sU", "-sV", "-sVC", "-sn", "-v", "-vv",
];

#[derive(Parser, Debug)]
#[command(
    name = "sploitscout",
    version,
    about = "One command: every open port, what runs on it, and the best way in.",
    after_help = EXAMPLES,
    arg_required_else_help = true
)]
struct Cli {
    /// An IP, name, network, URL, "product version" or file (see below)
    #[arg(value_name = "TARGET", required_unless_present_any = ["update", "xml", "search"])]
    targets: Vec<String>,

    /// Ports to scan, such as 80,443 or 1-1000 (default: all)
    #[arg(short, long, value_name = "PORTS")]
    ports: Option<String>,

    /// Also save the results: .json, .md or .txt
    #[arg(short, long, value_name = "FILE")]
    output: Option<String>,

    /// Print JSON instead of the report
    #[arg(long)]
    json: bool,

    /// Show every match, even the unlikely ones
    #[arg(short, long)]
    all: bool,

    /// Do not search GitHub: talk to nothing but the target
    #[arg(long)]
    offline: bool,

    /// Go slowly, for fragile machines and bad connections
    #[arg(long)]
    gentle: bool,

    /// Your own IP, for reverse shells (default: found for you)
    #[arg(long, value_name = "IP", value_parser = own_address)]
    lhost: Option<String>,

    /// Download fresh Exploit-DB and Metasploit lists
    #[arg(long, conflicts_with_all = ["targets", "xml", "search", "offline"])]
    update: bool,

    // Options of version 1 that people have in their aliases and notes.
    #[arg(long, hide = true)]
    fast: bool,
    #[arg(long, hide = true)]
    pn: bool,
    #[arg(long, hide = true)]
    no_web: bool,
    #[arg(short = 'x', long, hide = true, value_name = "FILE")]
    xml: Option<String>,
    #[arg(short = 's', long, hide = true, value_name = "PRODUCT")]
    search: Option<String>,
    #[arg(short = 'r', long, hide = true, value_name = "FILE", num_args = 0..=1, default_missing_value = "", require_equals = true)]
    report: Option<String>,
}

/// Metasploit also accepts the name of a network card here, such as tun0.
fn own_address(text: &str) -> Result<String, String> {
    let is_a_name = text.starts_with(|c: char| c.is_ascii_alphabetic()) && !text.contains(':');
    match is_a_name || text.parse::<std::net::IpAddr>().is_ok() {
        true => Ok(text.into()),
        false => Err("this is not an IP address".into()),
    }
}

/// Wrong usage, as opposed to a scan that found nothing.
const USAGE: u8 = 2;

fn fail(message: &str) -> ExitCode {
    eprintln!("sploitscout: {message}");
    ExitCode::from(USAGE)
}

fn main() -> ExitCode {
    style::init();
    if let Some(option) = std::env::args().skip(1).find(|arg| NMAP_OPTIONS.contains(&arg.as_str())) {
        return fail(&format!(
            "{option} is an option of nmap. It is not needed here: every TCP port and the common UDP services \
             are checked anyway. To save the results, add -o report.md"
        ));
    }
    let cli = Cli::parse();
    let runtime = tokio::runtime::Runtime::new().expect("cannot start any threads");
    let code = runtime.block_on(async {
        if cli.update {
            return if update::run().await { ExitCode::SUCCESS } else { ExitCode::FAILURE };
        }
        run(cli).await.unwrap_or_else(|message| fail(&message))
    });
    // Everything is printed and saved. A question to a name server that never answers, asked long ago,
    // must not keep the user waiting for the prompt.
    runtime.shutdown_background();
    code
}

/// Print something finished. A reader that has seen enough, such as `head`, is no reason to complain.
fn show(text: &str) -> std::io::Result<()> {
    let mut screen = std::io::stdout().lock();
    match screen.write_all(text.as_bytes()).and_then(|()| screen.flush()) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        done => done,
    }
}

async fn run(cli: Cli) -> Result<ExitCode, String> {
    let output = match (&cli.output, cli.report.as_deref()) {
        (Some(file), _) => Some(file.clone()),
        (None, Some("")) => {
            Some(format!("sploitscout_report_{}.txt", target::file_name(cli.targets.first())))
        }
        (None, Some(file)) => Some(file.to_string()),
        (None, None) => None,
    };
    let format = output.as_deref().map(Format::of).transpose()?;
    if let Some(file) = &output {
        check_writable(file).map_err(|e| format!("cannot write {file}: {e}"))?;
    }

    let mut wanted = Vec::new();
    wanted.extend(cli.search.iter().map(|s| What::Product(s.clone())));
    wanted.extend(cli.xml.iter().map(|f| What::NmapFile(f.clone())));
    for text in &cli.targets {
        let known = target::understand(text).map_err(|e| match wanted.last() {
            // Without the quotes, "vsftpd 2.3.4" arrives as two words.
            Some(What::Product(_)) => {
                format!("{e}. To look up a product, use quotes: sploitscout \"{}\"", cli.targets.join(" "))
            }
            _ if text.parse::<u16>().is_ok() => format!("{e}. Put commas between ports: -p 80,443"),
            _ => e,
        })?;
        wanted.extend(known);
    }

    let started = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let clock = Instant::now();
    let progress = Arc::new(if cli.json { Progress::hidden() } else { Progress::new() });
    let machines: Vec<Machine> = target::resolve(&wanted).await?;
    let lhost = cli.lhost.clone().or_else(|| machines.first().and_then(|m| target::own_address(m.ip)));
    let tools = Toolbox::detect(lhost);
    let mut session = Session {
        view: View { width: style::width(), all: cli.all, tools: &tools },
        quiet: cli.json,
        progress: progress.clone(),
        hosts: Vec::new(),
        trouble: None,
    };
    let mut options = Options {
        offline: cli.offline || cli.no_web,
        gentle: cli.gentle,
        only_these: cli.ports.is_some(),
        ..Default::default()
    };

    let lookups: Vec<Host> = wanted.iter().filter_map(product_host).collect();
    let (mut imported, mut saved) = (Vec::new(), Vec::new());
    for what in &wanted {
        match what {
            What::NmapFile(file) => imported.extend(read_nmap(file)?),
            What::Report(file) => saved.push(Report::open(file)?),
            _ => {}
        }
    }
    let nothing_new = machines.is_empty() && imported.is_empty() && lookups.is_empty();

    let big = machines.len() > 16;
    options.ports = match &cli.ports {
        Some(list) => ports::parse(list)?,
        None if big => ports::common(),
        None => ports::all(),
    };
    options.parallel = if cli.gentle { 2 } else { machines.len().clamp(1, 8) };
    let show_banner =
        !cli.json && std::io::stdout().is_terminal() && !(machines.is_empty() && imported.is_empty());
    let (when, took) = saved.first().map_or((started, None), |r| (r.started, Some(r.seconds)));
    if show_banner {
        session.print(&terminal::banner(session.view.width));
    }
    stop_on_ctrl_c(progress.clone());
    let recon = Recon::new(options, tools.clone(), progress.clone());

    let work = async {
        for host in saved.into_iter().flat_map(|report| report.hosts) {
            session.add(host);
        }
        for mut host in lookups.into_iter().chain(imported) {
            recon.rank(&mut host).await;
            session.add(host);
        }
        scan_all(&recon, machines, &wanted, &mut session).await;
    };
    progress.draw_until(work).await;

    let hosts = std::mem::take(&mut session.hosts);
    let seconds = (clock.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    let report = match took.filter(|_| nothing_new) {
        Some(took) => Report::new(when, took, hosts),
        None => Report::new(started, seconds, hosts),
    };
    if let (Some(file), Some(format)) = (&output, format) {
        let view = View { width: 100, all: cli.all, tools: &tools };
        std::fs::write(file, report.render(format, &view))
            .map_err(|e| format!("cannot write {file}: {e}"))?;
    }
    if report.hosts.iter().filter(|h| !h.is_lookup()).count() > 1 {
        session.print(&terminal::overview(&report.hosts, &session.view));
    }
    let footer = if nothing_new {
        terminal::reopened(started.saturating_sub(when), output.as_deref())
    } else {
        terminal::footer(recon.db().await.len(), report.seconds, output.as_deref())
    };
    session.print(&footer);
    let printed = match session.trouble {
        None if cli.json => show(&report.render(Format::Json, &session.view)),
        None => Ok(()),
        Some(e) => Err(e),
    };
    printed.map_err(|e| format!("cannot print the results: {e}"))?;
    Ok(if report.hosts.iter().any(found_something) { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn read_nmap(file: &str) -> Result<Vec<Host>, String> {
    let text = std::fs::read(file).map_err(|e| format!("cannot read {file}: {e}"))?;
    let hosts = nmapxml::parse(&String::from_utf8_lossy(&text)).map_err(|e| format!("{file}: {e}"))?;
    if hosts.is_empty() { Err(format!("{file} lists no open ports")) } else { Ok(hosts) }
}

/// An open port, or for a product an exploit worth showing.
fn found_something(host: &Host) -> bool {
    if host.is_lookup() {
        host.leads.iter().any(|l| l.score >= WORTH_SHOWING)
    } else {
        !host.ports.is_empty()
    }
}

/// Results so far, printed as each machine is finished.
struct Session<'a> {
    view: View<'a>,
    quiet: bool,
    progress: Arc<Progress>,
    hosts: Vec<Host>,
    /// Why the results could not be printed. The scan goes on: they may still be saved in a file.
    trouble: Option<std::io::Error>,
}

impl Session<'_> {
    fn add(&mut self, host: Host) {
        self.print(&terminal::host(&host, &self.view));
        self.hosts.push(host);
    }

    /// Print above the live line.
    fn print(&mut self, text: &str) {
        if !self.quiet {
            self.progress.clear();
            self.trouble = self.trouble.take().or(show(text).err());
        }
    }

    /// Print a sentence about the scan as a whole.
    fn remark(&mut self, text: &str) {
        self.print(&terminal::aside(text, &self.view));
    }
}

/// Most addresses of a network belong to nobody, so only those that answer are worth a scan. A machine
/// that the user named is always scanned: it may be hiding behind a firewall.
async fn skip_unused(machines: Vec<Machine>, named: &[IpAddr], session: &mut Session<'_>) -> Vec<Machine> {
    let doubtful: Vec<IpAddr> = machines.iter().map(|m| m.ip).filter(|ip| !named.contains(ip)).collect();
    if doubtful.len() < 2 {
        return machines;
    }
    session.progress.phase(format!("looking for live machines among {}", doubtful.len()));
    let up = ping::alive(&doubtful, &session.progress).await;
    match up.len() {
        _ if session.progress.stopped() => {}
        0 => session.remark(&format!(
            "None of the {} addresses answered. Is your VPN connected? A machine that hides behind a firewall is \
             only scanned if you give its own address.",
            doubtful.len()
        )),
        n => session.remark(&format!("{n} of {} addresses answered.", doubtful.len())),
    }
    machines.into_iter().filter(|m| named.contains(&m.ip) || up.contains(&m.ip)).collect()
}

async fn scan_all(recon: &Arc<Recon>, machines: Vec<Machine>, wanted: &[What], session: &mut Session<'_>) {
    let progress = recon.progress.clone();
    let is_named = |m: &&Machine| m.name.is_some() || wanted.contains(&What::Address(m.ip));
    let named: Vec<IpAddr> = machines.iter().filter(is_named).map(|m| m.ip).collect();
    let alone = machines.len() == 1;
    let machines = skip_unused(machines, &named, session).await;
    progress.add_ports(Pass::First, machines.len() * recon.options.ports.len());
    let mut queue = machines.into_iter();
    let mut jobs = tokio::task::JoinSet::new();
    let mut closed: Vec<String> = Vec::new();
    loop {
        while jobs.len() < recon.options.parallel && !progress.stopped() {
            let Some(machine) = queue.next() else { break };
            let recon = recon.clone();
            jobs.spawn(async move { (machine.ip, recon.scan(machine.ip, machine.name).await) });
        }
        match jobs.join_next().await {
            Some(Ok((ip, host))) if host.ports.is_empty() && !alone && !named.contains(&ip) => {
                closed.push(host.addr);
            }
            Some(Ok((_, host))) => session.add(host),
            Some(Err(_)) => {}
            None => break,
        }
    }
    if !closed.is_empty() {
        session.remark(&format!("Up, but without open ports: {}.", closed.join(", ")));
    }
    let left = queue.len();
    if left > 0 {
        let what = plural(left, "machine was", "machines were");
        session.remark(&format!("You stopped early, so {what} not scanned."));
    }
}

/// Better to hear that a file cannot be saved before the scan than after it.
fn check_writable(file: &str) -> std::io::Result<()> {
    let is_new = !std::path::Path::new(file).exists();
    std::fs::File::options().append(true).create(true).open(file)?;
    if is_new { std::fs::remove_file(file) } else { Ok(()) }
}

/// The first Ctrl-C ends the scan and shows what was found; the second one quits.
fn stop_on_ctrl_c(progress: Arc<Progress>) {
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            if progress.stopped() {
                progress.clear();
                std::process::exit(130);
            }
            progress.stop();
        }
    });
}

/// "vsftpd 2.3.4" as a machine with a single, imaginary port.
fn product_host(what: &What) -> Option<Host> {
    let What::Product(text) = what else { return None };
    let (product, version) = target::split_product(text);
    let mut port = Port::new(0, Proto::Tcp);
    port.add_software(Software::new(product, version, "you"));
    // Shown inside commands, where the address belongs.
    let mut host = Host::new("TARGET");
    host.names.push(text.clone());
    host.ports.push(port);
    Some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_and_new_command_lines_work() {
        for line in [
            "s 10.10.10.3",
            "s 10.10.10.3 -p 80,443 -o out.json",
            "s --fast --report= 10.10.10.3",
            "s --fast --pn --no-web 10.10.10.3 -r",
            "s -x scan.xml",
            "s -s vsftpd",
            "s --update",
        ] {
            assert!(Cli::try_parse_from(line.split(' ')).is_ok(), "{line}");
        }
        assert!(Cli::try_parse_from(["s", "--json"]).is_err());
        assert!(Cli::try_parse_from(["s", "--update", "10.10.10.3"]).is_err());
        assert!(Cli::try_parse_from(["s", "--update", "--offline"]).is_err());
        for (lhost, is_fine) in
            [("10.10.14.5", true), ("tun0", true), ("fe80::1", true), ("10.10.14.300", false), ("", false)]
        {
            assert_eq!(
                Cli::try_parse_from(["s", "10.10.10.3", "--lhost", lhost]).is_ok(),
                is_fine,
                "{lhost}"
            );
        }
    }

    #[test]
    fn checking_a_file_leaves_it_as_it_was() {
        let dir = std::env::temp_dir().join(format!("sploitscout-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("report.md");
        let path = file.to_str().unwrap();
        assert!(check_writable(path).is_ok() && !file.exists());
        std::fs::write(&file, "old").unwrap();
        assert!(check_writable(path).is_ok());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "old");
        assert!(check_writable(dir.join("missing/report.md").to_str().unwrap()).is_err());
        assert!(check_writable(dir.to_str().unwrap()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
