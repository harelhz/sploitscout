//! The port scanner. It makes ordinary TCP connections, so it needs no root.
//!
//! Speed comes from having thousands of connections in flight; accuracy comes from watching how
//! many get an answer. When answers start going missing the scan slows down, and ports that stayed
//! silent are asked again (more slowly and more patiently) until a round turns up nothing new.
//!
//! Answers also go missing because a firewall swallows the question. To tell the two apart, a few
//! ports that are known to answer are asked again and again.

use crate::progress::{Pass, Progress};
use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinSet;
use tokio::time::{sleep_until, timeout};

/// An open port.
#[derive(Debug)]
pub struct Open {
    pub port: u16,
    /// The connection, so that a greeting can be read without connecting again. `None` when the
    /// service has already hung up on us.
    pub stream: Option<TcpStream>,
    /// How long the machine took to answer.
    pub rtt: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct Summary {
    pub open: Vec<u16>,
    /// Ports that answered "nothing here".
    pub closed: usize,
    /// How many ports were tried. Fewer than wanted when the scan was cut short.
    pub asked: usize,
    /// Ports that never answered: a firewall, or no machine at all. 0 when the machine is too busy to
    /// answer for every closed port, because then silence means nothing.
    pub silent: usize,
    pub latency: Option<Duration>,
    /// So many ports are "open" that something is answering on behalf of the machine.
    pub everything_open: bool,
    /// The machine answered at first and then stopped: it may be blocking us.
    pub went_quiet: bool,
}

/// More open ports than any real machine has.
pub const TOO_MANY_OPEN: usize = 1000;
const MAX_ROUNDS: u32 = 4;

enum Reply {
    Open(Option<TcpStream>, Duration),
    Closed(Duration),
    Silent,
    /// This computer ran out of sockets: not the target's fault, try again.
    Busy,
}

async fn knock(addr: SocketAddr, limit: Duration) -> Reply {
    let start = Instant::now();
    match timeout(limit, TcpStream::connect(addr)).await {
        Err(_) => Reply::Silent,
        // Scanning this computer, a connection can end up talking to itself: that port is closed.
        Ok(Ok(stream)) if stream.local_addr().ok() == stream.peer_addr().ok() => {
            Reply::Closed(start.elapsed())
        }
        Ok(Ok(stream)) => Reply::Open(Some(stream), start.elapsed()),
        Ok(Err(e)) => match e.kind() {
            io::ErrorKind::ConnectionRefused => Reply::Closed(start.elapsed()),
            // Accepted, and thrown out before we could look: open, but not for everybody.
            io::ErrorKind::ConnectionReset => Reply::Open(None, start.elapsed()),
            io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable | io::ErrorKind::TimedOut => {
                Reply::Silent
            }
            _ if matches!(
                e.raw_os_error(),
                Some(libc::EMFILE | libc::ENFILE | libc::EADDRNOTAVAIL | libc::ENOBUFS)
            ) =>
            {
                Reply::Busy
            }
            _ => Reply::Silent,
        },
    }
}

/// Decides how fast to go and how long to wait.
///
/// Speed is judged one batch at a time: a batch is launched at one speed, and only when every
/// probe in it has been answered or given up on does the speed change. Judging earlier would
/// mean braking again and again for losses the first brake already fixed.
struct Pacer {
    /// Connections started per second.
    rate: f64,
    floor: f64,
    ceiling: f64,
    /// Smoothed round-trip time and its variation, in seconds.
    rtt: Option<(f64, f64)>,
    /// Multiplies the wait for an answer; grows with every round.
    patience: f64,
    batch: Batch,
    /// Best share of answered probes seen so far.
    best: f64,
    /// The last speed at which nothing went missing.
    good: f64,
    /// Packets have been lost before, so speed up carefully.
    braked: bool,
    /// Recent checks on ports known to answer: did they still do so?
    canaries: Vec<bool>,
    /// The ports known to answer go missing however slowly they are asked: what is lost is not our fault.
    in_vain: bool,
    /// Not one of them answers any more.
    gone: bool,
}

#[derive(Default, Clone, Copy)]
struct Batch {
    id: u32,
    sent: u32,
    done: u32,
    answered: u32,
}

impl Pacer {
    const BATCH: u32 = 400;

    fn new(gentle: bool) -> Self {
        let (rate, floor, ceiling) = if gentle { (300.0, 100.0, 600.0) } else { (3000.0, 400.0, 12_000.0) };
        Pacer {
            rate,
            floor,
            ceiling,
            rtt: None,
            patience: 1.0,
            batch: Batch::default(),
            best: 0.0,
            good: rate,
            braked: false,
            canaries: vec![],
            in_vain: false,
            gone: false,
        }
    }

    /// Choose a starting speed once the distance to the target is known.
    fn tune(&mut self, gentle: bool) {
        (self.rate, self.ceiling) = match self.rtt {
            Some(_) if gentle => (self.rate, self.ceiling),
            Some((rtt, _)) if rtt < 0.001 => (80_000.0, 1_000_000.0),
            Some((rtt, _)) if rtt < 0.010 => (15_000.0, 80_000.0),
            Some(_) => (6_000.0, 12_000.0),
            // Nobody there, or nobody who answers: there is no feedback to steer by.
            None if gentle => (self.ceiling, self.ceiling),
            None => (10_000.0, 10_000.0),
        };
        self.good = self.rate;
    }

    /// How long to wait for one answer.
    fn wait(&self) -> Duration {
        let base = match self.rtt {
            Some((rtt, var)) => (rtt + 4.0 * var + 0.1).max(rtt * 3.0).clamp(0.25, 1.5),
            None => 1.0,
        };
        Duration::from_secs_f64((base * self.patience).min(3.0))
    }

    /// Count a probe that is about to leave. Returns the batch it belongs to, if any.
    fn launch(&mut self) -> Option<u32> {
        (self.batch.sent < Self::BATCH).then(|| {
            self.batch.sent += 1;
            self.batch.id
        })
    }

    fn measure(&mut self, took: Duration) {
        let took = took.as_secs_f64();
        self.rtt = Some(match self.rtt {
            None => (took, took / 2.0),
            Some((rtt, var)) => (rtt * 0.95 + took * 0.05, var * 0.9 + (rtt - took).abs() * 0.1),
        });
    }

    /// Note the outcome of a probe launched in `batch`.
    fn result(&mut self, batch: Option<u32>, answered: bool) {
        if batch != Some(self.batch.id) {
            return;
        }
        self.batch.done += 1;
        self.batch.answered += u32::from(answered);
        if self.batch.done < Self::BATCH {
            return;
        }
        let share = f64::from(self.batch.answered) / f64::from(self.batch.done);
        self.best = self.best.max(share);
        // Only a target that answers most probes tells us anything about lost packets.
        if self.answers_most() {
            let delivered = share / self.best;
            if delivered < 0.95 {
                self.braked = true;
                self.rate *= delivered * 0.9;
            } else {
                self.good = self.rate;
                self.rate *= if self.braked { 1.08 } else { 1.5 };
            }
            self.rate = self.rate.clamp(self.floor, self.ceiling);
        }
        self.next_batch();
    }

    /// A port that is known to answer was asked again. That shows what silence means.
    fn canary(&mut self, answered: bool) {
        self.canaries.push(answered);
        let latest = &self.canaries[self.canaries.len().saturating_sub(6)..];
        let lost = latest.iter().filter(|ok| !**ok).count();
        if latest.len() == 6 && lost == 0 && self.answers_most() {
            // Nothing gets lost on the way, so a firewall hides the ports we are asking now.
            self.best = 0.0;
            self.rate = self.rate.max(self.good);
        } else if latest.len() == 6 && lost < 3 && !self.answers_most() {
            self.rate = (self.rate * if self.braked { 1.2 } else { 1.4 }).min(self.ceiling);
        } else if lost >= 3 && self.rate > self.floor {
            self.braked = true;
            self.rate = (self.rate * 0.6).max(self.floor);
        } else if self.canaries.len() >= 20 {
            // So slow, for five seconds, and still no better: it is not our speed.
            self.in_vain = true;
            self.gone = !self.canaries.contains(&true);
            self.rate = self.good;
        } else {
            return;
        }
        self.canaries.clear();
    }

    fn answers_most(&self) -> bool {
        self.best > 0.5
    }

    fn next_batch(&mut self) {
        self.batch = Batch { id: self.batch.id + 1, ..Batch::default() };
    }
}

/// Scan `ports` on one machine. Open ports are sent to `found` the moment they answer.
pub async fn scan(
    ip: IpAddr,
    ports: &[u16],
    gentle: bool,
    max_sockets: usize,
    progress: &Progress,
    found: &UnboundedSender<Open>,
) -> Summary {
    let mut s = Scanner {
        ip,
        pacer: Pacer::new(gentle),
        max_sockets,
        progress,
        pass: Pass::First,
        found,
        summary: Summary::default(),
        since_canary: 0.0,
        last_socket: Instant::now(),
        late: 0,
        closed: vec![],
        fastest: None,
        canaries: 0,
        canaries_lost: 0,
    };
    // A handful of common ports first, to learn how far away the target is.
    let (warm_up, rest) = ports.split_at(ports.len().min(48));
    let mut silent = s.round(warm_up.to_vec()).await;
    s.pacer.tune(gentle);
    silent.extend(s.round(rest.to_vec()).await);
    s.summary.asked = s.answers() + silent.len();

    for round in 2..=MAX_ROUNDS {
        // A machine that never answered anything gets a second chance only when that is quick.
        let hopeless = s.answers() == 0 && silent.len() > 5000;
        if silent.is_empty() || s.over() || hopeless {
            break;
        }
        s.pacer.patience = f64::from(round);
        s.pacer.next_batch();
        let (answers, open) = (s.answers(), s.summary.open.len());
        s.pass = Pass::Again;
        silent = s.round(silent).await;
        s.late += s.summary.open.len() - open;
        let nothing_new = s.answers() == answers && answers > 0;
        let enough = if nothing_new { 0.2 } else { 0.02 };
        if (nothing_new || silent.len() > 5000) && s.expected_missing(round) < enough {
            break;
        }
        // Something was missed at this speed: take the next round slower.
        if !s.pacer.in_vain {
            s.pacer.rate = (s.pacer.rate * 0.5).max(s.pacer.floor);
        }
    }
    let mut hidden = true;
    // Behind a firewall, one more patient look at the ports that matter most costs next to nothing.
    if silent.len() > 5000 && !s.over() {
        let common: HashSet<u16> = ports.iter().take(1000).copied().collect();
        let again = silent.into_iter().filter(|p| common.contains(p)).collect();
        s.pacer.patience = 4.0;
        s.pacer.rate = s.pacer.rate.min(2000.0);
        let closed = s.summary.closed;
        s.round(again).await;
        // What a firewall hides stays silent. When many ports answer now, it was the machine that did not
        // keep up: some systems say "closed" only 200 times a second.
        hidden = s.summary.closed - closed < 50;
    }
    s.summary.silent = if hidden { s.summary.asked - s.answers() } else { 0 };
    s.summary.latency = s.fastest;
    s.summary.open.sort_unstable();
    s.summary
}

/// Services that do not mind an extra connection now and then.
const STURDY: [u16; 12] = [443, 80, 445, 22, 3389, 8080, 135, 139, 53, 25, 21, 3306];

struct Scanner<'a> {
    ip: IpAddr,
    pacer: Pacer,
    max_sockets: usize,
    progress: &'a Progress,
    pass: Pass,
    found: &'a UnboundedSender<Open>,
    summary: Summary,
    /// Probes sent since a known port was last asked.
    since_canary: f64,
    /// When this computer last had a socket left for us.
    last_socket: Instant,
    /// Open ports that were only found by asking again.
    late: usize,
    /// Two closed ports that did answer.
    closed: Vec<u16>,
    /// The quickest answer so far. An average would include connections that had to be resent.
    fastest: Option<Duration>,
    canaries: usize,
    canaries_lost: usize,
}

type Flight = (u16, Option<u32>, Reply);

impl Scanner<'_> {
    fn answers(&self) -> usize {
        self.summary.open.len() + self.summary.closed
    }

    /// More questions would not tell us more.
    fn over(&self) -> bool {
        self.progress.stopped() || self.summary.everything_open || self.summary.went_quiet
    }

    /// How many open ports have probably been missed after asking `rounds` times, judging by how
    /// often a port that is known to be open did not answer.
    fn expected_missing(&self, rounds: u32) -> f64 {
        let open = self.summary.open.len() as f64;
        // "ufw limit ssh" hides one busy port. That says nothing about the others.
        let (asked, lost) = if self.pacer.in_vain { (0, 0) } else { (self.canaries, self.canaries_lost) };
        let missed = (self.late + lost) as f64 + 0.5;
        let loss = missed / (open + asked as f64 + 1.0);
        open * loss.min(1.0).powi(rounds as i32)
    }

    /// Ask every port once. Returns the ones that stayed silent. A scan that is stopped halfway
    /// leaves out the ports it did not get to.
    async fn round(&mut self, ports: Vec<u16>) -> Vec<u16> {
        if self.pass == Pass::Again {
            self.progress.add_ports(self.pass, ports.len());
        }
        let mut queue: VecDeque<u16> = ports.into();
        let mut flying: JoinSet<Flight> = JoinSet::new();
        let mut silent = Vec::new();
        let mut next_send = tokio::time::Instant::now();
        loop {
            if self.over() {
                self.progress.ports_done(self.pass, queue.len() + flying.len());
                break;
            }
            let now = tokio::time::Instant::now();
            // After a pause, catch up with a small burst at most.
            next_send = next_send.max(now - Duration::from_millis(8));
            while next_send <= now && flying.len() < self.max_sockets {
                let (port, batch) = match self.pick_canary() {
                    Some(canary) if !queue.is_empty() => (canary, None),
                    _ => match queue.pop_front() {
                        Some(port) => (port, self.pacer.launch()),
                        None => break,
                    },
                };
                let addr = SocketAddr::new(self.ip, port);
                let wait = self.pacer.wait();
                flying.spawn(async move { (port, batch, knock(addr, wait).await) });
                self.since_canary += 1.0;
                next_send += Duration::from_secs_f64(1.0 / self.pacer.rate);
            }
            if flying.is_empty() && queue.is_empty() {
                break;
            }
            let can_send = !queue.is_empty() && flying.len() < self.max_sockets;
            tokio::select! {
                Some(first) = flying.join_next() => {
                    let mut done = Some(first);
                    while let Some(result) = done {
                        if let Ok(flight) = result {
                            self.handle(flight, &mut queue, &mut silent);
                        }
                        done = flying.try_join_next();
                    }
                }
                _ = sleep_until(next_send), if can_send => {}
                _ = self.progress.wait_stop() => {}
            }
        }
        silent
    }

    /// Ports that have answered before. A closed port comes first: it is as good as an open one, and
    /// asking it bothers nobody.
    fn known(&self) -> Vec<u16> {
        let sturdy = STURDY.into_iter().filter(|p| self.summary.open.contains(p));
        self.closed.iter().copied().chain(sturdy).collect()
    }

    /// Four times a second at most, and only when probes go unanswered. Always the same port, for as
    /// long as it answers: another one may have a limit of its own.
    ///
    /// Probes leave in small bursts, and a full link drops the end of a burst. By counting probes
    /// instead of time, the known port gets any place in the burst and is lost as often as they are.
    fn pick_canary(&mut self) -> Option<u16> {
        let all_is_well = self.pacer.answers_most() && !self.pacer.braked;
        if all_is_well || self.pacer.in_vain || self.since_canary < self.pacer.rate / 4.0 {
            return None;
        }
        self.since_canary = 0.0;
        let known = self.known();
        known.get(self.canaries_lost % known.len().max(1)).copied()
    }

    fn handle(&mut self, (port, batch, reply): Flight, queue: &mut VecDeque<u16>, silent: &mut Vec<u16>) {
        let canary = self.summary.open.contains(&port) || self.closed.contains(&port);
        if !matches!(reply, Reply::Busy) {
            self.last_socket = Instant::now();
        } else if canary {
            return;
        }
        if canary {
            let took = match reply {
                Reply::Open(_, took) | Reply::Closed(took) => Some(took),
                _ => None,
            };
            self.fastest = self.fastest.into_iter().chain(took).min();
            self.canaries += 1;
            self.canaries_lost += usize::from(took.is_none());
            self.pacer.canary(took.is_some());
            // A single port may have a limit of its own, but not all of them.
            self.summary.went_quiet = self.pacer.gone && self.known().len() > 1;
            return;
        }
        match reply {
            // All our own connections are back after three seconds, so there is no point in waiting longer.
            Reply::Busy if self.last_socket.elapsed() < Duration::from_secs(3) => {
                self.max_sockets = (self.max_sockets * 3 / 4).max(8);
                self.pacer.next_batch();
                queue.push_back(port);
                return;
            }
            Reply::Open(stream, took) => {
                self.answered(batch, took);
                self.summary.open.push(port);
                self.progress.found_open(port);
                self.found.send(Open { port, stream, rtt: took }).ok();
                self.summary.everything_open = self.summary.open.len() > TOO_MANY_OPEN;
            }
            Reply::Closed(took) => {
                self.answered(batch, took);
                self.summary.closed += 1;
                if self.closed.len() < 2 {
                    self.closed.push(port);
                }
            }
            Reply::Silent | Reply::Busy => {
                self.pacer.result(batch, false);
                silent.push(port);
            }
        }
        self.progress.ports_done(self.pass, 1);
    }

    fn answered(&mut self, batch: Option<u32>, took: Duration) {
        self.fastest = Some(self.fastest.map_or(took, |best| best.min(took)));
        self.pacer.measure(took);
        self.pacer.result(batch, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc::unbounded_channel;

    #[tokio::test]
    async fn finds_exactly_the_open_ports() {
        let mut listeners = Vec::new();
        for _ in 0..5 {
            listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
        }
        let mut want: Vec<u16> = listeners.iter().map(|l| l.local_addr().unwrap().port()).collect();
        want.sort_unstable();
        let (tx, mut rx) = unbounded_channel();
        let progress = Progress::hidden();
        // Not the ports in between: the other tests have hundreds of servers there.
        let ports: Vec<u16> = (1..2000).chain(want.iter().copied()).collect();
        let summary = scan("127.0.0.1".parse().unwrap(), &ports, false, 512, &progress, &tx).await;
        assert!(want.iter().all(|p| summary.open.contains(p)), "{want:?} in {:?}", summary.open);
        let mut streamed = 0;
        while rx.try_recv().is_ok() {
            streamed += 1;
        }
        assert_eq!(streamed, summary.open.len());
        assert!(summary.latency.unwrap() < Duration::from_millis(50));
    }

    /// Push one full batch through the pacer with this share of answers.
    fn batch(p: &mut Pacer, answered: u32) {
        for i in 0..Pacer::BATCH {
            let id = p.launch();
            assert!(id.is_some());
            p.result(id, i < answered);
        }
    }

    #[test]
    fn settles_at_what_the_link_delivers() {
        let mut p = Pacer::new(false);
        p.measure(Duration::from_millis(60));
        p.tune(false);
        for _ in 0..6 {
            batch(&mut p, 400);
        }
        assert_eq!(p.rate, p.ceiling);
        // Half the answers go missing: roughly halve the speed, once.
        batch(&mut p, 200);
        assert!((p.ceiling * 0.4..p.ceiling * 0.5).contains(&p.rate), "{}", p.rate);
        // Results from before the brake no longer count.
        let old = Some(p.batch.id - 1);
        let rate = p.rate;
        for _ in 0..2000 {
            p.result(old, false);
        }
        assert_eq!(p.rate, rate);
        // A little random loss is normal and does not slow the scan.
        batch(&mut p, 392);
        assert!(p.rate > rate);
        assert!(p.wait() < Duration::from_millis(400));
    }

    /// Ask known ports this often, with this result.
    fn canaries(p: &mut Pacer, times: usize, answered: bool) {
        (0..times).for_each(|_| p.canary(answered));
    }

    #[test]
    fn canaries_steer_firewalled_scans() {
        let mut p = Pacer::new(false);
        p.measure(Duration::from_millis(60));
        p.tune(false);
        let start = p.rate;
        canaries(&mut p, 6, true);
        assert!(p.rate > start);
        canaries(&mut p, 6, false);
        assert!(p.rate < start);
        // Without a single answer there is nothing to steer by, so the speed stays put.
        let mut silent = Pacer::new(false);
        silent.tune(false);
        assert_eq!(silent.rate, silent.ceiling);
    }

    #[test]
    fn a_firewall_does_not_slow_the_scan_down() {
        let mut p = Pacer::new(false);
        p.measure(Duration::from_millis(60));
        p.tune(false);
        batch(&mut p, 400);
        let good = p.good;
        // From here on every port stays silent, but the known ones still answer.
        batch(&mut p, 0);
        assert_eq!(p.rate, p.floor);
        canaries(&mut p, 6, true);
        assert_eq!((p.rate, p.gone), (good, false));
        batch(&mut p, 0);
        assert_eq!(p.rate, good);
        // Now the known ones go silent as well: the machine is blocking us.
        while !p.gone {
            canaries(&mut p, 1, false);
        }
    }
}
