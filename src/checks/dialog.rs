//! What the protocol checks share: a connection that gives up in time, and a reader that cannot run
//! off the end of a message.

use crate::net::{Conn, QUIET, Target, read_n, read_some, within};
use regex::Regex;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

/// No message we ask for is longer than this.
const MAX_MESSAGE: usize = 256 * 1024;

/// Run one conversation. An error just ends it, and so does a server that drips its answers for ages:
/// the port keeps what was learned until then.
pub async fn converse(target: &Target, talk: impl Future<Output = Option<()>>) {
    let limit = (target.timeout * 5).min(Duration::from_secs(10));
    timeout(limit, talk).await.ok();
}

/// The Metasploit command that loads `module` with the target filled in, then does `last`.
pub fn metasploit(module: &str, target: &Target, last: &str) -> String {
    format!("msfconsole -q -x \"use {module}; set RHOSTS {}; set RPORT {}; {last}\"", target.ip, target.port)
}

/// The nmap command that asks this port with one script. The plus makes nmap do so on any port.
pub fn nmap(target: &Target, script: &str) -> String {
    let six = if target.ip.is_ipv6() { "-6 " } else { "" };
    format!("nmap {six}-Pn -p {} --script +{script} {}", target.port, target.ip)
}

/// The Linux release a package was built for: "8.0.36-0ubuntu0.22.04.1" gives "Ubuntu 22.04".
pub fn distro(version: &str) -> Option<String> {
    static UBUNTU: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?:ubuntu0\.|ubu|pgdg)(\d\d)\.?(\d\d)").unwrap());
    static DEBIAN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:deb|pgdg)(\d+?)(?:u|0\+|\b)").unwrap());
    if let Some(m) = UBUNTU.captures(version) {
        return Some(format!("Ubuntu {}.{}", &m[1], &m[2]));
    }
    DEBIAN.captures(version).map(|m| format!("Debian {}", &m[1]))
}

/// An open connection to a service.
pub struct Wire {
    conn: Conn,
    limit: Duration,
}

impl Wire {
    pub async fn open(target: &Target, tls: bool) -> Option<Self> {
        Some(Wire::over(target.open(tls).await.ok()?, target))
    }

    /// Go on with a connection that is already open.
    pub fn over(conn: Conn, target: &Target) -> Self {
        Wire { conn, limit: target.timeout }
    }

    pub async fn send(&mut self, data: &[u8]) -> Option<()> {
        within(self.limit, self.conn.write_all(data)).await.ok()
    }

    /// Exactly `n` bytes.
    pub async fn read(&mut self, n: usize) -> Option<Vec<u8>> {
        if n > MAX_MESSAGE {
            return None;
        }
        read_n(&mut self.conn, n, self.limit).await.ok()
    }

    /// Everything until the other side hangs up or goes quiet.
    pub async fn read_all(&mut self) -> Vec<u8> {
        read_some(&mut self.conn, MAX_MESSAGE, self.limit, QUIET).await
    }
}

/// Takes values off the front of a message. Reading past the end gives `None`.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    /// Bytes up to the next zero, which is skipped.
    pub fn until_zero(&mut self) -> Option<&'a [u8]> {
        let text = self.take(memchr::memchr(0, self.0)?)?;
        self.take(1)?;
        Some(text)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub fn u16_le(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub fn u32_le(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub fn u64_le(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }
}

/// Pretend servers for the tests of the protocol checks.
#[cfg(test)]
pub mod mock {
    use super::*;
    use crate::model::{Port, Proto};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::{JoinSet, LocalSet};
    use tokio::time::Instant;

    /// Turns a request into an answer. An empty answer hangs up.
    pub type Reply = fn(&[u8]) -> Vec<u8>;

    /// A server that says `greeting` and then answers requests.
    pub async fn serve(greeting: &[u8], reply: Reply) -> Target {
        serve_cut(greeting, reply, usize::MAX).await.0
    }

    /// The same, but every connection breaks after `budget` bytes. The flag tells if one did.
    async fn serve_cut(greeting: &[u8], reply: Reply, budget: usize) -> (Target, Arc<AtomicBool>) {
        let greeting = greeting.to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let was_cut = Arc::new(AtomicBool::new(false));
        let flag = was_cut.clone();
        tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                tokio::spawn(answer(conn, greeting.clone(), reply, budget, flag.clone()));
            }
        });
        (Target::new(addr.ip(), addr.port(), Duration::from_secs(2)), was_cut)
    }

    async fn answer(
        mut conn: TcpStream,
        mut say: Vec<u8>,
        reply: Reply,
        mut budget: usize,
        cut: Arc<AtomicBool>,
    ) -> Option<()> {
        let mut buf = [0; 4096];
        loop {
            if say.len() > budget {
                cut.store(true, Ordering::SeqCst);
                say.truncate(budget);
                return conn.write_all(&say).await.ok();
            }
            budget -= say.len();
            conn.write_all(&say).await.ok()?;
            let n = conn.read(&mut buf).await.ok()?;
            say = if n > 0 { reply(&buf[..n]) } else { vec![] };
            if say.is_empty() {
                return None;
            }
        }
    }

    /// What `check` learns from a server.
    pub async fn learn(target: &Target, check: impl AsyncFn(&Target, &mut Port)) -> Port {
        let mut port = Port::new(target.port, Proto::Tcp);
        check(target, &mut port).await;
        port
    }

    /// Break a good conversation at every point, then try servers that hang up, echo, talk nonsense
    /// or stay silent. None may crash the check, and nonsense must teach it nothing.
    pub async fn torment(
        greeting: &[u8],
        reply: Reply,
        check: impl AsyncFn(&Target, &mut Port) + Copy + 'static,
    ) {
        let mut budget = 0;
        loop {
            let mut batch = JoinSet::new();
            let local = LocalSet::new();
            for _ in 0..100 {
                let greeting = greeting.to_vec();
                let run = async move {
                    let (target, was_cut) = serve_cut(&greeting, reply, budget).await;
                    learn(&target, check).await;
                    was_cut.load(Ordering::SeqCst)
                };
                batch.spawn_local_on(run, &local);
                budget += 1 + budget / 200;
            }
            if local.run_until(batch.join_all()).await.contains(&false) {
                break;
            }
        }
        // Accepts connections (the kernel does that) and never says a word.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let mut targets = vec![Target::new(addr.ip(), addr.port(), Duration::ZERO)];
        let nonsense: [(&[u8], Reply); 7] = [
            (b"", |_| vec![]),
            (b"", |request| request.to_vec()),
            (b"", |_| vec![0; 70_000]),
            (b"", |_| vec![0xff; 70_000]),
            (&[0; 5000], |_| vec![1; 5000]),
            (&[0xff; 5000], |_| b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()),
            (b"SSH-2.0-OpenSSH_9.6\r\n", |_| vec![0x7f; 300]),
        ];
        for (greeting, reply) in nonsense {
            targets.push(serve(greeting, reply).await);
        }
        for mut target in targets {
            target.timeout = Duration::from_millis(100);
            let start = Instant::now();
            let port = learn(&target, &check).await;
            assert_eq!(port, Port::new(target.port, Proto::Tcp), "learned something from nonsense");
            assert!(start.elapsed() < Duration::from_secs(5), "took {:?}", start.elapsed());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_stops_at_the_end() {
        let mut r = Reader(b"\x01\x00\x02ab\0\x01\x00\x00\x00\x00\x00\x00\x07x");
        assert_eq!((r.u8(), r.u16(), r.until_zero()), (Some(1), Some(2), Some(&b"ab"[..])));
        assert_eq!((r.u32_le(), r.u32(), r.u16_le()), (Some(1), Some(7), None));
        assert_eq!((r.until_zero(), r.take(2), r.take(1), r.u8()), (None, None, Some(&b"x"[..]), None));
    }

    #[test]
    fn nmap_has_to_be_told_about_ipv6() {
        let run = |ip: &str| nmap(&Target::new(ip.parse().unwrap(), 5, Duration::ZERO), "x");
        assert_eq!(run("10.0.0.1"), "nmap -Pn -p 5 --script +x 10.0.0.1");
        assert_eq!(run("fe80::1"), "nmap -6 -Pn -p 5 --script +x fe80::1");
    }

    #[test]
    fn package_versions_name_their_system() {
        let cases = [
            ("5.7.33-0ubuntu0.16.04.1", Some("Ubuntu 16.04")),
            ("10.6.12-MariaDB-1:10.6.12+maria~ubu2204", Some("Ubuntu 22.04")),
            ("16.2 (Ubuntu 16.2-1.pgdg22.04+1)", Some("Ubuntu 22.04")),
            ("10.3.23-MariaDB-0+deb10u1", Some("Debian 10")),
            ("15.6 (Debian 15.6-1.pgdg120+2)", Some("Debian 12")),
            ("9.6.12 (Debian 9.6.12-1.pgdg90+1)", Some("Debian 9")),
            ("5.0.51a-3ubuntu5", None),
            ("8.0.36", None),
        ];
        for (version, system) in cases {
            assert_eq!(distro(version).as_deref(), system, "{version}");
        }
    }

    #[tokio::test]
    async fn dripping_servers_do_not_hold_us_up() {
        let mut target = mock::serve(b"", |_| vec![b'x']).await;
        target.timeout = Duration::from_millis(50);
        let start = tokio::time::Instant::now();
        converse(&target, async {
            let mut wire = Wire::open(&target, false).await?;
            loop {
                wire.send(b"more").await?;
                wire.read(1).await?;
            }
        })
        .await;
        let took = start.elapsed();
        assert!(took >= target.timeout * 5 && took < Duration::from_secs(3), "{took:?}");
    }
}
