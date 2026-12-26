//! Sockets: TCP, UDP and a TLS client that also talks to very old servers.

use openssl::nid::Nid;
use openssl::ssl::{Ssl, SslContext, SslMethod, SslOptions, SslVerifyMode, SslVersion};
use openssl::x509::X509;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_openssl::SslStream;

/// One port on one machine: everything a check needs to talk to it.
#[derive(Debug, Clone)]
pub struct Target {
    pub ip: IpAddr,
    pub port: u16,
    /// Hostname to use for TLS SNI and the HTTP `Host` header, when one is known.
    pub name: Option<String>,
    /// How long to wait for any single answer. Already scaled to the network's latency.
    pub timeout: Duration,
}

impl Target {
    pub fn new(ip: IpAddr, port: u16, timeout: Duration) -> Self {
        Target { ip, port, name: None, timeout }
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }

    /// The same machine on another port.
    pub fn on_port(&self, port: u16) -> Self {
        Target { port, ..self.clone() }
    }

    /// The IP as it is written in URLs and commands (IPv6 gets brackets).
    pub fn url_host(&self) -> String {
        match self.ip {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        }
    }

    pub async fn connect(&self) -> io::Result<TcpStream> {
        let stream = within(self.timeout, TcpStream::connect(self.addr())).await?;
        stream.set_nodelay(true).ok();
        Ok(stream)
    }

    /// Connect in the clear or over TLS.
    pub async fn open(&self, tls: bool) -> io::Result<Conn> {
        if tls { Ok(self.connect_tls().await?.0) } else { Ok(Conn::Plain(self.connect().await?)) }
    }

    /// TLS handshake that accepts any certificate, protocol version and cipher.
    pub async fn connect_tls(&self) -> io::Result<(Conn, TlsInfo)> {
        match self.handshake(permissive_context()).await {
            Ok(ok) => Ok(ok),
            // Some ancient servers hang up on a modern greeting, so greet them like it's 1999.
            Err(e) if e.kind() != io::ErrorKind::TimedOut => self.handshake(ancient_context()).await,
            Err(e) => Err(e),
        }
    }

    async fn handshake(&self, ctx: &SslContext) -> io::Result<(Conn, TlsInfo)> {
        self.secure(self.connect().await?, ctx).await
    }

    /// Switch a connection that began in the clear to TLS. Accepts any certificate as well.
    pub async fn start_tls(&self, tcp: TcpStream) -> io::Result<(Conn, TlsInfo)> {
        self.secure(tcp, permissive_context()).await
    }

    async fn secure(&self, tcp: TcpStream, ctx: &SslContext) -> io::Result<(Conn, TlsInfo)> {
        let mut ssl = Ssl::new(ctx)?;
        if let Some(name) = &self.name {
            ssl.set_hostname(name)?;
        }
        let mut stream = SslStream::new(ssl, tcp)?;
        within(self.timeout * 2, async { Pin::new(&mut stream).connect().await.map_err(io::Error::other) })
            .await?;
        let info = TlsInfo::from_ssl(stream.ssl());
        Ok((Conn::Tls(Box::new(stream)), info))
    }

    /// Send `data` on a fresh plain connection and return whatever comes back.
    pub async fn ask(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        let mut conn = self.connect().await?;
        within(self.timeout, conn.write_all(data)).await?;
        Ok(read_some(&mut conn, 64 * 1024, self.timeout, QUIET).await)
    }

    /// Send one UDP datagram (twice if the first gets no answer) and return the reply.
    pub async fn ask_udp(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        let local: SocketAddr = match self.ip {
            IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            IpAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let sock = UdpSocket::bind(local).await?;
        sock.connect(self.addr()).await?;
        let mut buf = vec![0u8; 65535];
        for attempt in 0..2 {
            sock.send(data).await?;
            match within(self.timeout, sock.recv(&mut buf)).await {
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut && attempt == 0 => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

/// Raise the limit on open files as far as we may, and leave a quarter of it to the rest of the program.
/// This many connections can be open at the same time.
pub fn socket_budget() -> usize {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: both calls only touch the valid struct they are given.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max.min(65_536);
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit);
            libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit);
        }
    }
    (limit.rlim_cur as usize * 3 / 4).clamp(16, 20_000)
}

/// Silence that means "the service has finished talking".
pub const QUIET: Duration = Duration::from_millis(250);

/// Run an I/O future with a time limit.
pub async fn within<T>(limit: Duration, fut: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(limit, fut).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// A service that never stops talking gets this long, and what it said until then is its answer.
const LONGEST_ANSWER: Duration = Duration::from_secs(3);

/// Read until the peer closes, goes quiet, or `max` bytes arrive. Errors just end the read.
///
/// `first` is how long to wait for the first byte, `quiet` how long a pause ends the answer.
pub async fn read_some<R: AsyncRead + Unpin>(
    conn: &mut R,
    max: usize,
    first: Duration,
    quiet: Duration,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut wait = first;
    let end = Instant::now() + first + LONGEST_ANSWER;
    while out.len() < max {
        match timeout_at(end.min(Instant::now() + wait), conn.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => break,
        }
        wait = quiet;
    }
    out.truncate(max);
    out
}

/// Read exactly `n` bytes within `limit`.
pub async fn read_n<R: AsyncRead + Unpin>(conn: &mut R, n: usize, limit: Duration) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    within(limit, conn.read_exact(&mut buf)).await?;
    Ok(buf)
}

/// A plain or TLS connection behind one type.
pub enum Conn {
    Plain(TcpStream),
    Tls(Box<SslStream<TcpStream>>),
}

impl AsyncRead for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_flush(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// No honest certificate has more names than this. A hostile one can hold twenty thousand.
const MOST_NAMES: usize = 1000;

/// What the TLS handshake revealed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsInfo {
    /// "TLSv1.3"
    pub version: String,
    /// Certificate common name, even when it is not a hostname.
    pub subject: String,
    pub issuer: String,
    /// DNS names from the certificate, common name included.
    pub names: Vec<String>,
}

impl TlsInfo {
    fn from_ssl(ssl: &openssl::ssl::SslRef) -> Self {
        let mut info = TlsInfo { version: ssl.version_str().into(), ..Default::default() };
        if let Some(cert) = ssl.peer_certificate() {
            info.read_certificate(&cert);
        }
        info
    }

    fn read_certificate(&mut self, cert: &X509) {
        let text = |name: &openssl::x509::X509NameRef, nid| {
            name.entries_by_nid(nid).next().and_then(|e| e.data().to_string().ok()).unwrap_or_default()
        };
        self.subject = text(cert.subject_name(), Nid::COMMONNAME);
        self.issuer = text(cert.issuer_name(), Nid::COMMONNAME);
        if self.issuer.is_empty() {
            self.issuer = text(cert.issuer_name(), Nid::ORGANIZATIONNAME);
        }
        let mut names = vec![self.subject.clone()];
        if let Some(alt) = cert.subject_alt_names() {
            names.extend(alt.iter().filter_map(|n| n.dnsname().map(str::to_string)));
        }
        let mut seen = HashSet::new();
        let new =
            names.iter().filter_map(|n| crate::model::clean_hostname(n)).filter(|n| seen.insert(n.clone()));
        self.names = new.take(MOST_NAMES).collect();
    }
}

/// `SSL_OP_LEGACY_SERVER_CONNECT` | `SSL_OP_IGNORE_UNEXPECTED_EOF`: not named by the crate.
const FORGIVING: SslOptions = SslOptions::from_bits_retain(0x4 | 0x80);

fn permissive(max: Option<SslVersion>) -> SslContext {
    let mut b = SslContext::builder(SslMethod::tls_client()).expect("TLS setup");
    b.set_verify(SslVerifyMode::NONE);
    b.set_cipher_list("ALL:@SECLEVEL=0").expect("cipher list");
    b.set_min_proto_version(Some(SslVersion::TLS1)).expect("TLS 1.0");
    b.set_max_proto_version(max).expect("TLS version");
    b.set_options(FORGIVING);
    b.build()
}

fn permissive_context() -> &'static SslContext {
    static CTX: OnceLock<SslContext> = OnceLock::new();
    CTX.get_or_init(|| permissive(None))
}

fn ancient_context() -> &'static SslContext {
    static CTX: OnceLock<SslContext> = OnceLock::new();
    CTX.get_or_init(|| permissive(Some(SslVersion::TLS1)))
}

/// TLS that *does* verify certificates, for the public internet (GitHub, database updates).
pub async fn connect_verified(host: &str, port: u16, limit: Duration) -> io::Result<Conn> {
    use openssl::ssl::SslConnector;
    static CTX: OnceLock<Option<SslConnector>> = OnceLock::new();
    let connector = CTX
        .get_or_init(|| {
            let mut b = SslConnector::builder(SslMethod::tls_client()).ok()?;
            let from_env = std::env::var("SSL_CERT_FILE").ok();
            const BUNDLES: [&str; 5] = [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/ssl/cert.pem",
                "/opt/homebrew/etc/ca-certificates/cert.pem",
            ];
            let bundle = from_env
                .into_iter()
                .chain(BUNDLES.iter().map(|s| s.to_string()))
                .find(|p| std::path::Path::new(p).is_file())?;
            b.set_ca_file(bundle).ok()?;
            Some(b.build())
        })
        .as_ref()
        .ok_or_else(|| io::Error::other("no CA certificates found on this system"))?;
    let tcp = within(limit, TcpStream::connect((host, port))).await?;
    tcp.set_nodelay(true).ok();
    let ssl = connector.configure()?.into_ssl(host)?;
    let mut stream = SslStream::new(ssl, tcp)?;
    within(limit, async { Pin::new(&mut stream).connect().await.map_err(io::Error::other) }).await?;
    Ok(Conn::Tls(Box::new(stream)))
}

/// Characters that are invisible themselves, but turn the text around them backwards or hide a part of it.
pub fn is_trick(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{61c}' | '\u{feff}' | '\u{200b}'..='\u{200f}')
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
}

/// Turn raw bytes into short printable text: control characters become spaces.
pub fn printable(data: &[u8], max: usize) -> String {
    let text: String = String::from_utf8_lossy(data)
        .chars()
        .map(|c| if c.is_control() || is_trick(c) || c == '\u{fffd}' { ' ' } else { c })
        .collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    clip(&text, max)
}

/// Shorten to `max` characters, marking the cut with "…".
pub fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let cut: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{}…", cut.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_text_is_safe_for_a_terminal() {
        assert_eq!(printable(b"\x1b[31mhi\r\n\x00there\xff", 40), "[31mhi there");
        assert_eq!(printable("a\u{202e}exe.txt\u{200b}b".as_bytes(), 40), "a exe.txt b");
        assert_eq!(clip("abcdef", 4), "abc…");
    }

    #[tokio::test]
    async fn read_some_stops_when_the_peer_goes_quiet() {
        let (mut a, mut b) = tokio::io::duplex(64);
        b.write_all(b"220 hi\r\n").await.unwrap();
        let got = read_some(&mut a, 1024, Duration::from_secs(1), Duration::from_millis(20)).await;
        assert_eq!(got, b"220 hi\r\n");
    }

    #[tokio::test]
    async fn read_some_does_not_listen_for_ever() {
        let (mut a, mut b) = tokio::io::duplex(64);
        tokio::spawn(async move {
            while b.write_all(b".").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let answer = read_some(&mut a, 1024, Duration::from_millis(100), QUIET);
        assert!((10..100).contains(&timeout(LONGEST_ANSWER * 2, answer).await.unwrap().len()));
    }
}
