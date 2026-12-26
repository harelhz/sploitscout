//! Runs a whole scan: open ports, what runs on them, the names they reveal, and the ways in.

use crate::checks;
use crate::detect::{self, os};
use crate::exploit::commands::Toolbox;
use crate::exploit::github;
use crate::exploit::rank::{Online, WORTH_SHOWING, rank_host, worth_searching};
use crate::exploit::sources::Databases;
use crate::model::{Host, Lead, LeadKind, Port, SourceRef};
use crate::net::{Target, socket_budget};
use crate::progress::Progress;
use crate::scan::{ping, tcp, udp};
use crate::web;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OnceCell, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// TCP ports to try, most promising first.
    pub ports: Vec<u16>,
    /// The user picked these ports, so the questions over UDP go to no others either.
    pub only_these: bool,
    /// Never contact anything but the target.
    pub offline: bool,
    /// Slower and with fewer connections, for fragile machines and links.
    pub gentle: bool,
    /// How many machines to scan at the same time.
    pub parallel: usize,
}

/// Everything a scan shares between machines.
pub struct Recon {
    pub options: Options,
    pub tools: Toolbox,
    pub progress: Arc<Progress>,
    db: OnceCell<Arc<Databases>>,
}

/// How many hostnames to try on each web server.
const MAX_NAMES: usize = 8;
/// How many open ports to look at closely. Real machines have fewer.
const MAX_EXAMINED: usize = 150;
/// No single service may hold up the results for longer than this, nor may trying the hostnames.
const SERVICE_LIMIT: Duration = Duration::from_secs(150);
/// After Ctrl-C, give the checks that are already running this long to finish.
const LAST_ORDERS: Duration = Duration::from_secs(2);

impl Recon {
    pub fn new(options: Options, tools: Toolbox, progress: Arc<Progress>) -> Arc<Recon> {
        Arc::new(Recon { options, tools, progress, db: OnceCell::new() })
    }

    /// The exploit databases, read from disk once.
    pub async fn db(&self) -> Arc<Databases> {
        let load =
            || async { Arc::new(tokio::task::spawn_blocking(Databases::load).await.unwrap_or_default()) };
        self.db.get_or_init(load).await.clone()
    }

    /// Scan one machine from start to finish.
    pub async fn scan(self: &Arc<Self>, ip: IpAddr, name: Option<String>) -> Host {
        let mut host = Host::new(ip.to_string());
        self.progress.phase("waiting for the last answers");
        let (found, inbox) = mpsc::unbounded_channel();
        let sockets = socket_budget() / self.options.parallel.max(1);
        let ports = async {
            let found = found;
            tcp::scan(ip, &self.options.ports, self.options.gentle, sockets, &self.progress, &found).await
        };
        let (summary, tcp_ports, udp_ports, pong) = tokio::join!(
            ports,
            self.examine_all(ip, name.clone(), inbox),
            self.ask_udp(ip),
            ping::ping(ip, Duration::from_secs(1)),
        );
        host.ports = tcp_ports;
        host.ports.extend(udp_ports);
        host.ports.sort_by_key(|p| (p.proto, p.number));

        host.latency_ms =
            pong.map(|p| p.rtt).or(summary.latency).map(|d| (d.as_secs_f64() * 1e5).round() / 100.0);
        host.scanned = summary.asked;
        host.silent = summary.silent;
        self.add_remarks(&mut host, &summary, pong.is_some());

        host.names.extend(name);
        self.follow_names(&mut host, ip).await;
        host.os = os::decide(&host, pong.and_then(|p| p.ttl).filter(|_| !host.ports.is_empty()));
        self.rank(&mut host).await;
        host
    }

    fn add_remarks(&self, host: &mut Host, summary: &tcp::Summary, pings: bool) {
        let nothing_open = host.ports.is_empty();
        let mut remark = |text: &str| host.remarks.push(text.to_string());
        if self.progress.stopped() {
            // Too little is known to say anything else about it.
            return remark("You stopped this scan early, so ports may be missing.");
        }
        if summary.everything_open {
            remark(&format!(
                "Nearly every port says it is open. A firewall is probably answering for this machine, so only \
                 {MAX_EXAMINED} of them are listed, and even those may not be real."
            ));
        }
        if summary.went_quiet {
            remark(
                "The machine answered at first and then went silent. It may be blocking us: try again with --gentle.",
            );
        }
        if summary.open.is_empty() && summary.closed == 0 {
            let ports = if self.options.only_these { "the TCP ports you picked" } else { "its TCP ports" };
            let life = if pings { "ping" } else { "over UDP" };
            remark(&if pings || !nothing_open {
                format!("The machine answers {life}, but none of {ports} do: a firewall is in the way.")
            } else {
                "Nothing answered at all. Is the machine up, and is your VPN connected?".into()
            });
        }
    }

    /// Look at every open port as soon as it is found.
    async fn examine_all(
        self: &Arc<Self>,
        ip: IpAddr,
        name: Option<String>,
        mut inbox: mpsc::UnboundedReceiver<tcp::Open>,
    ) -> Vec<Port> {
        let room = Arc::new(Semaphore::new(if self.options.gentle { 3 } else { 24 }));
        let mut jobs: JoinSet<Port> = JoinSet::new();
        let look = |jobs: &mut JoinSet<Port>, open: tcp::Open| {
            let mut target = Target::new(ip, open.port, patience(open.rtt));
            target.name = name.clone();
            let (room, progress) = (room.clone(), self.progress.clone());
            jobs.spawn(async move {
                let _seat = room.acquire().await;
                progress.examining(open.port);
                let port = detect::examine(&target, open.stream);
                let port = timeout(SERVICE_LIMIT, port).await;
                progress.examined(open.port);
                port.unwrap_or_else(|_| gave_up(open.port, "took too long to answer"))
            });
        };
        let mut unfinished: HashSet<u16> = HashSet::new();
        let mut maybe_printers = Vec::new();
        let mut skipped: Vec<u16> = Vec::new();
        let mut done: Vec<Port> = Vec::new();
        let mut scanning = true;
        let last_orders = async {
            self.progress.wait_stop().await;
            sleep(LAST_ORDERS).await;
        };
        tokio::pin!(last_orders);
        while scanning || !jobs.is_empty() {
            tokio::select! {
                open = inbox.recv(), if scanning => match open {
                    Some(open) if unfinished.len() + done.len() >= MAX_EXAMINED => skipped.push(open.port),
                    Some(open) => {
                        unfinished.insert(open.port);
                        if detect::PRINTERS.contains(&open.port) {
                            // Many printers serve one visitor at a time, so hang up while we wait.
                            maybe_printers.push(tcp::Open { stream: None, ..open });
                        } else {
                            look(&mut jobs, open);
                        }
                    }
                    None => {
                        scanning = false;
                        // Now it is known what else the machine has.
                        let has = |port: u16| unfinished.contains(&port) || done.iter().any(|p| p.number == port);
                        let computer = [22, 135, 3389].into_iter().any(has) && ![515, 631].into_iter().any(has);
                        for open in maybe_printers.drain(..) {
                            if computer {
                                look(&mut jobs, open);
                            } else {
                                unfinished.remove(&open.port);
                                done.push(detect::printer(open.port));
                            }
                        }
                    }
                },
                Some(port) = jobs.join_next() => {
                    // A check that crashed must not take the others down with it.
                    if let Ok(port) = port {
                        unfinished.remove(&port.number);
                        done.push(port);
                    }
                }
                _ = &mut last_orders => break,
            }
        }
        unfinished.iter().for_each(|port| self.progress.examined(*port));
        // When something is answering for the machine, a sample is enough.
        if done.len() + unfinished.len() + skipped.len() <= tcp::TOO_MANY_OPEN {
            unfinished.extend(skipped);
        }
        done.extend(unfinished.into_iter().map(|port| gave_up(port, "not examined")));
        done
    }

    async fn ask_udp(&self, ip: IpAddr) -> Vec<Port> {
        let mut jobs: JoinSet<Option<Port>> = JoinSet::new();
        let wanted = |port: &u16| !self.options.only_these || self.options.ports.contains(port);
        for port in [53, 69, 137, 161, 1434].into_iter().chain(udp::ports()).filter(wanted) {
            let target = Target::new(ip, port, Duration::from_millis(1800));
            jobs.spawn(async move {
                match port {
                    53 => checks::dns::probe(&target).await,
                    69 => checks::tftp::probe(&target).await,
                    137 => checks::netbios::probe(&target).await,
                    161 => checks::snmp::probe(&target).await,
                    1434 => checks::mssql::probe(&target).await,
                    _ => udp::probe(&target).await,
                }
            });
        }
        let mut out = Vec::new();
        while let Some(done) = jobs.join_next().await {
            out.extend(done.ok().flatten());
        }
        out
    }

    /// Services give away hostnames, hostnames lead to more web sites and DNS zones, and those
    /// give away more hostnames.
    async fn follow_names(self: &Arc<Self>, host: &mut Host, ip: IpAddr) {
        let limit = patience(Duration::from_secs_f64(host.latency_ms.unwrap_or(50.0) / 1000.0));
        let end = Instant::now() + SERVICE_LIMIT;
        let mut tried: HashSet<String> = HashSet::new();
        for _ in 0..2 {
            collect_names(host);
            let names: Vec<String> =
                host.names.iter().filter(|n| !tried.contains(*n)).take(MAX_NAMES).cloned().collect();
            if names.is_empty() || self.progress.stopped() {
                return;
            }
            tried.extend(names.iter().cloned());
            let domains = domains_of(host);
            let (found, mut inbox) = mpsc::unbounded_channel::<Port>();
            let mut jobs: JoinSet<()> = JoinSet::new();
            for port in host.ports.iter().filter(|p| p.service == "http" || p.service == "dns") {
                let (mut port, names, domains) = (port.clone(), names.clone(), domains.clone());
                let found = found.clone();
                let target = Target::new(ip, port.number, limit);
                self.progress.phase(format!("trying {} hostnames", names.len()));
                jobs.spawn(async move {
                    if port.service == "dns" {
                        checks::dns::check_domains(&target, &mut port, &domains).await;
                        found.send(port).ok();
                        return;
                    }
                    // Report after every name, so that running out of time does not cost everything.
                    for name in &names {
                        web::explore_name(&target, &mut port, name).await;
                        found.send(port.clone()).ok();
                    }
                });
            }
            drop(found);
            let ports = &mut host.ports;
            let collect = async {
                while let Some(port) = inbox.recv().await {
                    let old = ports.iter_mut().find(|p| (p.number, p.proto) == (port.number, port.proto));
                    old.into_iter().for_each(|old| old.clone_from(&port));
                }
            };
            tokio::select! {
                done = timeout_at(end, collect) => if done.is_err() {
                    host.remarks.push("A web server is so slow that not every hostname was tried.".into());
                    break;
                },
                _ = self.progress.wait_stop() => {}
            }
        }
        collect_names(host);
    }

    /// Match everything that was found against the exploit databases and GitHub.
    pub async fn rank(self: &Arc<Self>, host: &mut Host) {
        let db = self.db().await;
        self.progress.phase(format!("searching {} exploits", db.len()));
        let ranked = |host: Host, db: Arc<Databases>, online: Online, tools: Toolbox| async move {
            let mut host = host;
            tokio::task::spawn_blocking(move || {
                rank_host(&mut host, &db, &online, &tools);
                host
            })
            .await
        };
        if let Ok(h) = ranked(host.clone(), db.clone(), Online::new(), self.tools.clone()).await {
            *host = h;
        }
        if self.options.offline || self.progress.stopped() {
            return;
        }
        self.progress.phase("checking GitHub for newer exploits");
        let online = github::for_products(worth_searching(host)).await;
        if !online.is_empty()
            && let Ok(h) = ranked(host.clone(), db, online, self.tools.clone()).await
        {
            *host = h;
        }
        add_repositories(&mut host.leads).await;
    }
}

fn gave_up(number: u16, why: &str) -> Port {
    let mut port = Port::new(number, crate::model::Proto::Tcp);
    port.note("behaviour", why);
    port
}

/// How long to wait for an answer from a machine this far away.
fn patience(rtt: Duration) -> Duration {
    (rtt * 6 + Duration::from_secs(1)).clamp(Duration::from_millis(1500), Duration::from_secs(4))
}

/// Gather the names every port gave away, most often seen first.
fn collect_names(host: &mut Host) {
    let mut count: HashMap<&String, usize> = HashMap::new();
    host.ports.iter().flat_map(|p| &p.names).for_each(|name| *count.entry(name).or_default() += 1);
    // Names that were seen equally often stay in the order of the ports. No name is listed twice.
    let mut listed: HashSet<&String> = host.names.iter().collect();
    let mut new: Vec<&String> =
        host.ports.iter().flat_map(|p| &p.names).filter(|name| listed.insert(name)).collect();
    new.sort_by_key(|name| Reverse(count[name]));
    let new: Vec<String> = new.into_iter().cloned().collect();
    host.names.extend(new);
}

/// Domains worth asking a name server about: "admin.demo.lab" belongs to "demo.lab".
fn domains_of(host: &Host) -> Vec<String> {
    let mut out: Vec<String> = host.ports.iter().filter_map(|p| p.domain.clone()).collect();
    for name in &host.names {
        let labels: Vec<&str> = name.split('.').collect();
        out.push(labels[labels.len().saturating_sub(2)..].join("."));
        out.push(name.clone());
    }
    let mut unique = HashSet::new();
    out.retain(|d| d.contains('.') && unique.insert(d.to_ascii_lowercase()));
    out.truncate(5);
    out
}

/// Add the best-known public code to leads that have a CVE.
async fn add_repositories(leads: &mut [Lead]) {
    let wanted = |l: &Lead| l.score >= WORTH_SHOWING && !l.cves.is_empty() && l.kind != LeadKind::Confirmed;
    let mut cves: Vec<String> = Vec::new();
    for lead in leads.iter().filter(|l| wanted(l)) {
        if cves.len() < 8 && !cves.contains(&lead.cves[0]) {
            cves.push(lead.cves[0].clone());
        }
    }
    let found = github::for_cves(cves).await;
    for lead in leads.iter_mut().filter(|l| wanted(l)) {
        let Some(repo) = found.get(&lead.cves[0]).and_then(|r| r.first()) else { continue };
        if lead.sources.iter().any(|s| s.id == repo.full_name) {
            continue;
        }
        lead.sources.push(SourceRef {
            kind: "github".into(),
            id: repo.full_name.clone(),
            quality: repo.stars(),
            url: format!("https://github.com/{}", repo.full_name),
        });
        if lead.commands.is_empty() {
            lead.commands.push(crate::exploit::commands::github(&repo.full_name));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Proto;

    #[test]
    fn names_are_ranked_and_grouped_into_domains() {
        let mut host = Host::new("10.10.10.3");
        for names in [vec!["b.demo.lab"], vec!["a.demo.lab", "b.demo.lab"]] {
            let mut p = Port::new(80, Proto::Tcp);
            p.names = names.into_iter().map(String::from).collect();
            host.ports.push(p);
        }
        collect_names(&mut host);
        assert_eq!(host.names, ["b.demo.lab", "a.demo.lab"]);
        assert_eq!(domains_of(&host), ["demo.lab", "b.demo.lab", "a.demo.lab"]);
    }

    #[test]
    fn patience_follows_distance() {
        assert_eq!(patience(Duration::from_millis(1)), Duration::from_millis(1500));
        assert_eq!(patience(Duration::from_millis(250)), Duration::from_millis(2500));
        assert_eq!(patience(Duration::from_secs(3)), Duration::from_secs(4));
    }
}
