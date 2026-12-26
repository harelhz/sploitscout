//! The one live line under the results while a scan is running, and the Ctrl-C switch.

use crate::report::style::{BOLD, DIM, PORT, paint};
use std::collections::BTreeSet;
use std::io::{IsTerminal, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Which pass over the ports: all of them once, then the silent ones again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pass {
    First,
    Again,
}

/// Shared by every part of a scan. Cheap to update from thousands of tasks.
pub struct Progress {
    visible: bool,
    started: Instant,
    /// What is being done right now, in plain words.
    phase: Mutex<String>,
    /// Ports done and ports in total, for each pass.
    counts: [(AtomicUsize, AtomicUsize); 2],
    open: Mutex<Vec<u16>>,
    /// Ports whose service is being looked at right now.
    busy: Mutex<BTreeSet<u16>>,
    stop: AtomicBool,
    stop_signal: Notify,
}

impl Progress {
    /// Shown only when a person is watching the terminal.
    pub fn new() -> Self {
        Progress { visible: std::io::stderr().is_terminal(), ..Progress::hidden() }
    }

    pub fn hidden() -> Self {
        Progress {
            visible: false,
            started: Instant::now(),
            phase: Mutex::new(String::new()),
            counts: Default::default(),
            open: Mutex::new(vec![]),
            busy: Mutex::new(BTreeSet::new()),
            stop: AtomicBool::new(false),
            stop_signal: Notify::new(),
        }
    }

    pub fn phase(&self, text: impl Into<String>) {
        *self.phase.lock().unwrap() = text.into();
    }

    pub fn add_ports(&self, pass: Pass, n: usize) {
        self.counts[pass as usize].1.fetch_add(n, Relaxed);
    }

    /// These ports are finished, or will not be tried any more.
    pub fn ports_done(&self, pass: Pass, n: usize) {
        self.counts[pass as usize].0.fetch_add(n, Relaxed);
    }

    /// Ports done and ports in total, unless that pass is over.
    fn pending(&self, pass: Pass) -> Option<(usize, usize)> {
        let (done, total) = &self.counts[pass as usize];
        let (done, total) = (done.load(Relaxed), total.load(Relaxed));
        (done < total).then_some((done, total))
    }

    pub fn found_open(&self, port: u16) {
        self.open.lock().unwrap().push(port);
    }

    pub fn examining(&self, port: u16) {
        self.busy.lock().unwrap().insert(port);
    }

    pub fn examined(&self, port: u16) {
        self.busy.lock().unwrap().remove(&port);
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Finish early and show what has been found so far.
    pub fn stop(&self) {
        self.stop.store(true, Relaxed);
        self.stop_signal.notify_waiters();
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Relaxed)
    }

    /// Resolves when the user asks to stop.
    pub async fn wait_stop(&self) {
        let signal = self.stop_signal.notified();
        if !self.stopped() {
            signal.await;
        }
    }

    /// Remove the live line.
    pub fn clear(&self) {
        if self.visible {
            eprint!("\r\x1b[2K");
            std::io::stderr().flush().ok();
        }
    }

    /// Print finished text above the live line. The reader may have left, as in `sploitscout ... | head`.
    pub fn print(&self, text: &str) {
        self.clear();
        let mut out = std::io::stdout().lock();
        out.write_all(text.as_bytes()).and_then(|()| out.flush()).ok();
    }

    /// Redraw the live line until `done` resolves, then remove it.
    pub async fn draw_until(&self, done: impl Future<Output = ()>) {
        tokio::pin!(done);
        if !self.visible {
            return done.await;
        }
        let mut tick = tokio::time::interval(Duration::from_millis(90));
        let mut frame = 0usize;
        loop {
            tokio::select! {
                _ = &mut done => break,
                _ = tick.tick() => {
                    frame += 1;
                    let line = self.line(frame, crate::report::style::width());
                    // In a very narrow window the line is cut off (?7l). If it wrapped, every redraw would
                    // leave a line behind.
                    eprint!("\r\x1b[2K\x1b[?7l{line}\x1b[?7h");
                    std::io::stderr().flush().ok();
                }
            }
        }
        self.clear();
    }

    fn line(&self, frame: usize, width: usize) -> String {
        const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let spin = SPINNER[frame % SPINNER.len()];
        let secs = self.started.elapsed().as_secs();
        let first = self.pending(Pass::First).map(|p| ("scanning ports", p));
        let pass = first.or_else(|| self.pending(Pass::Again).map(|p| ("asking silent ports again", p)));
        let mut open = self.open.lock().unwrap().clone();
        open.sort_unstable();
        let mut out = format!("  {} ", paint(BOLD, spin));
        let mut used = 4;
        if self.stopped() {
            let text = "stopping, press Ctrl-C again to quit at once";
            used += text.len();
            out.push_str(text);
        } else if let Some((what, (done, total))) = pass {
            let bar = width.saturating_sub(what.len() + 20).min(24);
            let filled = bar * done / total;
            let percent = 100 * done / total;
            out.push_str(&format!(
                "{what} {}{} {percent:>3}%",
                paint(BOLD, &"━".repeat(filled)),
                paint(DIM, &"─".repeat(bar - filled))
            ));
            used += what.len() + 1 + bar + 5;
        } else {
            let busy: Vec<String> = self.busy.lock().unwrap().iter().map(u16::to_string).collect();
            let text = match busy.len() {
                0 => self.phase.lock().unwrap().clone(),
                1..=6 => format!("looking closely at {}", busy.join(", ")),
                n => format!("looking closely at {n} services"),
            };
            used += text.chars().count();
            out.push_str(&text);
        }
        // Whoever has waited this long may want to know that the results so far are not lost.
        let patient = secs < 30 || self.stopped() || used + 45 > width;
        let clock = if patient {
            format!("  {secs}s")
        } else {
            format!("  {secs}s, Ctrl-C shows the results so far")
        };
        out.push_str(&paint(DIM, &clock));
        used += clock.len();
        // Fill the rest of the line with the ports found so far.
        if !open.is_empty() && used + 12 < width {
            let mut list = String::new();
            for port in &open {
                let item = format!(" {port}");
                if used + 9 + list.len() + item.len() > width {
                    list.push_str(" …");
                    break;
                }
                list.push_str(&item);
            }
            out.push_str(&format!("  {}{}", paint(DIM, "open"), paint(PORT, &list)));
        }
        out
    }
}

impl Default for Progress {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stop_wakes_waiters_and_stays_set() {
        let p = std::sync::Arc::new(Progress::hidden());
        let q = p.clone();
        let waiter = tokio::spawn(async move { q.wait_stop().await });
        tokio::task::yield_now().await;
        p.stop();
        waiter.await.unwrap();
        p.wait_stop().await;
        assert!(p.stopped());
    }

    #[test]
    fn live_line_fits_the_terminal() {
        let p = Progress::hidden();
        for (pass, what) in [(Pass::First, "scanning ports"), (Pass::Again, "asking silent ports again")] {
            p.add_ports(pass, 100);
            for n in 1..=60 {
                p.found_open(n * 1000);
                p.ports_done(pass, 1);
            }
            for width in [50, 80] {
                let plain = crate::report::style::strip(&p.line(3, width));
                assert!(plain.chars().count() <= width, "{} {plain}", plain.chars().count());
                assert!(plain.contains("60%") && plain.contains(what), "{plain}");
            }
            p.ports_done(pass, 40);
        }
        let earlier = Instant::now().checked_sub(Duration::from_secs(45)).unwrap();
        let p = Progress { started: earlier, ..Progress::hidden() };
        p.add_ports(Pass::First, 100);
        for (width, hint) in [(60, false), (100, true)] {
            let plain = crate::report::style::strip(&p.line(3, width));
            assert_eq!(plain.contains("45s, Ctrl-C shows"), hint, "{plain}");
            assert!(plain.chars().count() <= width, "{plain}");
        }
    }
}
