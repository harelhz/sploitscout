//! Working out what runs on an open port.
//!
//! Most services give themselves away in one exchange: they greet you, they answer a web request,
//! or they speak TLS. Those are tried first, in the order that fits the port number. Only a service
//! that stays silent gets the rarer questions from nmap's collection.

pub mod fingerprints;
pub mod os;

use crate::checks;
use crate::model::{Command, Issue, Port, Proto, Software};
use crate::net::{Conn, QUIET, Target, TlsInfo, printable, read_some, within};
use crate::web;
use fingerprints::{Hit, Probe, identify};
use std::io;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::task::JoinSet;

/// How a service on this port usually starts a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    /// It greets first.
    Greets,
    /// It waits for a web request.
    Web,
    /// It waits for a TLS handshake.
    Tls,
    /// It speaks this protocol, which has a check of its own.
    Speaks(&'static str),
    Unknown,
}

fn style(port: u16) -> Style {
    use Style::*;
    match port {
        21
        | 22
        | 23
        | 25
        | 110
        | 119
        | 143
        | 220
        | 587
        | 1524
        | 2121
        | 2222
        | 2323
        | 3306
        | 6660..=6669
        | 7000 => Greets,
        443
        | 465
        | 636
        | 853
        | 990
        | 992..=995
        | 2376
        | 3269
        | 4443
        | 5061
        | 5671
        | 5986
        | 6443
        | 6697
        | 8443
        | 8883
        | 8834
        | 9443
        | 10250
        | 10443 => Tls,
        80..=82
        | 280
        | 591
        | 631
        | 3000..=3002
        | 3128
        | 4000
        | 4040
        | 4848
        | 5000
        | 5001
        | 5357
        | 5601
        | 5800
        | 5984
        | 5985
        | 7001
        | 7070
        | 7474
        | 7680
        | 8000..=8008
        | 8010..=8099
        | 8100
        | 8161
        | 8180
        | 8181
        | 8200
        | 8280
        | 8500
        | 8530
        | 8600
        | 8761
        | 8800
        | 8880..=8889
        | 8983
        | 9000
        | 9080
        | 9090
        | 9091
        | 9200
        | 10000
        | 15672
        | 16010
        | 18080
        | 47001
        | 50000
        | 50070 => Web,
        53 => Speaks("dns"),
        79 => Speaks("finger"),
        88 => Speaks("kerberos"),
        111 | 2049 | 20048 => Speaks("rpcbind"),
        135 => Speaks("msrpc"),
        139 | 445 => Speaks("smb"),
        389 | 3268 => Speaks("ldap"),
        873 => Speaks("rsync"),
        1099 => Speaks("rmi"),
        1433 => Speaks("mssql"),
        1883 => Speaks("mqtt"),
        2181 => Speaks("zookeeper"),
        3389 => Speaks("rdp"),
        4369 => Speaks("epmd"),
        5005 => Speaks("jdwp"),
        5432 => Speaks("postgresql"),
        5555 => Speaks("adb"),
        5672 => Speaks("amqp"),
        5900..=5903 => Speaks("vnc"),
        6000..=6010 => Speaks("x11"),
        6379 => Speaks("redis"),
        8009 => Speaks("ajp"),
        11211 => Speaks("memcached"),
        27017 | 27018 => Speaks("mongodb"),
        _ => Unknown,
    }
}

/// nmap's service names, and the shorter ones people use.
const FRIENDLY: [(&str, &str); 26] = [
    ("microsoft-ds", "smb"),
    ("netbios-ssn", "smb"),
    ("domain", "dns"),
    ("ms-sql-s", "mssql"),
    ("ms-wbt-server", "rdp"),
    ("ajp13", "ajp"),
    ("java-rmi", "rmi"),
    ("rmiregistry", "rmi"),
    ("kerberos-sec", "kerberos"),
    ("X11", "x11"),
    ("vnc-http", "http"),
    ("http-proxy", "http"),
    ("https", "http"),
    ("ipp", "http"),
    ("upnp", "http"),
    ("soap", "http"),
    ("caldav", "http"),
    ("websocket", "http"),
    ("mongod", "mongodb"),
    ("imap4", "imap"),
    ("distccd", "distcc"),
    ("oracle-tns", "oracle"),
    ("nagios-nrpe", "nrpe"),
    ("couchbase-tap", "couchbase"),
    ("shell", "rsh"),
    ("login", "rlogin"),
];

/// The name people use for a service nmap knows by another one.
pub fn friendly(nmap: &str) -> &str {
    let name = nmap.trim_start_matches("ssl/");
    FRIENDLY.iter().find(|(n, _)| *n == name).map_or(name, |(_, f)| f)
}

/// Names for ports that kept quiet, shown with a question mark.
const USUAL: [(u16, &str); 24] = [
    (88, "kerberos"),
    (113, "ident"),
    (135, "msrpc"),
    (179, "bgp"),
    (464, "kpasswd"),
    (512, "rexec"),
    (513, "rlogin"),
    (514, "rsh"),
    (515, "printer"),
    (548, "afp"),
    (554, "rtsp"),
    (593, "msrpc"),
    (902, "vmware"),
    (1521, "oracle"),
    (1723, "pptp"),
    (2049, "nfs"),
    (3260, "iscsi"),
    (3632, "distcc"),
    (5060, "sip"),
    (5222, "xmpp"),
    (9100, "printer"),
    (9389, "adws"),
    (50000, "db2"),
    (61616, "activemq"),
];

/// Whatever arrives at these ports of a printer comes out on paper, so they are only asked when the
/// machine is something else.
pub const PRINTERS: std::ops::RangeInclusive<u16> = 9100..=9107;

/// A port that was left alone.
pub fn printer(number: u16) -> Port {
    let mut port = Port::new(number, Proto::Tcp);
    port.service = "printer?".into();
    port.note("behaviour", "left alone, because a printer prints whatever is sent here");
    port
}

/// What the first conversation revealed.
#[derive(Default)]
struct Seen {
    tls: Option<TlsInfo>,
    reply: Vec<u8>,
    hit: Option<Hit>,
    /// Hung up without a word.
    slammed: bool,
    /// Hung up before we had asked anything.
    refused: bool,
}

/// Identify one open TCP port and look at it closely.
///
/// `stream` is the scanner's connection, if it is still open: a greeting may already be waiting.
pub async fn examine(target: &Target, stream: Option<TcpStream>) -> Port {
    let mut port = Port::new(target.port, Proto::Tcp);
    let style = style(target.port);
    if let Style::Speaks(service) = style {
        // Let the port's usual protocol have the first try.
        drop(stream);
        port.service = service.into();
        let before = port.clone();
        look_closer(target, &mut port).await;
        if port != before {
            finish(&mut port);
            return port;
        }
        port.service.clear();
        converse(target, None, Style::Unknown, &mut port).await;
    } else {
        converse(target, stream, style, &mut port).await;
    }
    finish(&mut port);
    port
}

async fn converse(target: &Target, stream: Option<TcpStream>, style: Style, port: &mut Port) {
    let seen = first_contact(target, stream, style).await;
    let (slammed, refused) = (seen.slammed, seen.refused);
    learn(port, seen);
    if port.service.is_empty() {
        let usual = USUAL.iter().find(|(p, _)| *p == port.number);
        port.service = usual.map(|(_, s)| format!("{s}?")).unwrap_or_default();
        if port.tls && slammed {
            port.note("behaviour", "speaks TLS but hangs up on us, so it may want a client certificate");
        } else if refused {
            port.note("behaviour", "hangs up at once, so it may only accept certain addresses");
        } else if slammed {
            port.note("behaviour", "hangs up on our questions, so it expects something else");
        } else if port.banner.is_empty() && port.notes.iter().all(|n| n.label != "behaviour") {
            port.note("behaviour", "accepts connections but never says anything");
        }
    } else {
        look_closer(target, port).await;
        // A check that asked for the name knows better: "Redis 4.0.9", not "Redis key-value store".
        let asked = |s: &Software| s.source != "banner";
        if port.service != "http" && port.software.iter().any(asked) {
            port.software.retain(asked);
        }
    }
}

/// Copy what the first conversation revealed onto the port.
fn learn(port: &mut Port, seen: Seen) {
    if let Some(tls) = &seen.tls {
        port.tls = true;
        tls.names.iter().for_each(|n| port.add_name(n));
        if tls.issuer != tls.subject && tls.issuer.to_ascii_uppercase().ends_with("-CA") {
            port.note("signed by", printable(tls.issuer.as_bytes(), 60));
        }
    }
    let words = is_text(&seen.reply).then(|| printable(&seen.reply, 100));
    let Some(hit) = seen.hit else {
        match words {
            Some(words) => port.banner = words,
            None => port.note("behaviour", "answers with binary data that nothing here recognises"),
        }
        return;
    };
    port.service = friendly(&hit.service).to_string();
    let product = match hit.product.as_str() {
        // That system is long gone. Today this greeting means the telnetd of Debian and Arch.
        "Openwall GNU/*/Linux telnetd" => "GNU Inetutils telnetd",
        // This is the protocol. Many programs speak it.
        "VNC" => "",
        product => product,
    };
    // A shell is no product with holes to look up. It is the hole.
    if product.is_empty() || port.service == "bindshell" {
        port.banner = words.unwrap_or_default();
    } else {
        // For SSH and web servers the useful half of the version is in the extra text.
        let mut version = hit.version.trim().to_string();
        if product == "OpenLDAP" {
            version.clear(); // nmap's guesses are from 2005, and the versions of today answer the same
        }
        if let Some(extra) =
            hit.info.strip_prefix('(').filter(|_| port.service == "http" && !version.is_empty())
        {
            version = format!("{version} ({}", printable(extra.as_bytes(), 60));
        }
        port.add_software(Software::new(product, version, "banner"));
    }
    // Elsewhere this word is about a missing password.
    let by_address = matches!(port.service.as_str(), "nntp" | "hylafax" | "printer");
    if by_address && hit.info.to_ascii_lowercase().contains("unauthorized") {
        port.note("access", "refuses connections from our address");
    }
    if !hit.device.is_empty() && !matches!(hit.device.as_str(), "general purpose" | "webcam") {
        port.note("device", &hit.device);
    }
    port.add_name(&hit.hostname);
    if !hit.os.is_empty() {
        port.os = Some(hit.os);
    }
    if port.service == "bindshell" {
        open_shell(port, &seen.reply);
    }
}

/// Mostly readable characters? An empty answer counts, so that it stays an empty banner.
fn is_text(reply: &[u8]) -> bool {
    let sample = &reply[..reply.len().min(400)];
    let readable = sample.iter().filter(|b| matches!(b, b' '..=b'~' | b'\r' | b'\n' | b'\t')).count();
    readable * 10 >= sample.len() * 8
}

fn finish(port: &mut Port) {
    if port.service == "http" {
        // "HTTP/1.1 200 OK" is no news next to anything else.
        port.banner = if port.notes.is_empty() {
            port.banner.split(" Date:").next().unwrap_or_default().chars().take(40).collect()
        } else {
            String::new()
        };
    }
    let known = port.os.as_deref().is_some_and(|o| o.bytes().any(|b| b.is_ascii_digit()));
    if !known && let Some(os) = port.software.iter().find_map(|s| os::from_software(&s.product, &s.version)) {
        port.os = Some(os);
    }
    let httpapi = port.software.iter().any(|s| s.product.contains("HTTPAPI"));
    if port.service == "http" && httpapi && matches!(port.number, 5985 | 5986 | 47001) {
        port.service = "winrm".into();
    }
}

/// Ask questions until something answers.
async fn first_contact(target: &Target, stream: Option<TcpStream>, style: Style) -> Seen {
    let listen = match style {
        Style::Web => Duration::ZERO,
        // Mail and FTP servers may look up our name before they say hello.
        Style::Greets => target.timeout * 4,
        _ => target.timeout.min(Duration::from_millis(1300)),
    };
    // Some servers look after one visitor at a time, so an idle connection would hold up the next one.
    let stream = stream.filter(|_| style != Style::Tls);
    if style == Style::Tls {
        let mut inside = Seen::default();
        if over_tls(target, &mut inside).await {
            return inside;
        }
    }
    // Greeting first, then a web request on the same connection. If that takes long, see at the same
    // time whether it is waiting for a TLS handshake or for one of the rarer questions.
    let (mut plain, mut inside, mut rare) = (Seen::default(), Seen::default(), Seen::default());
    let mut asked_all = false;
    let spoke = {
        let first = in_the_clear(target, stream, listen, &mut plain);
        tokio::pin!(first);
        let patience = listen + target.timeout / 2;
        match tokio::time::timeout(patience, &mut first).await {
            Ok(spoke) => spoke,
            Err(_) if style == Style::Tls => first.await,
            Err(_) => {
                let (tls, others) = (over_tls(target, &mut inside), ask_around(target, &mut rare));
                tokio::pin!(tls, others);
                let mut waiting = [true; 3];
                asked_all = true;
                // The first answer ends it.
                loop {
                    let (who, answered) = tokio::select! {
                        yes = &mut first, if waiting[0] => (0, yes),
                        yes = &mut tls, if waiting[1] => (1, yes),
                        yes = &mut others, if waiting[2] => (2, yes),
                        else => break false,
                    };
                    waiting[who] = false;
                    if answered {
                        break who == 0;
                    }
                }
            }
        }
    };
    if spoke && !wants_tls(&plain.reply) {
        return plain;
    }
    if inside.tls.is_none() && style != Style::Tls && (spoke || plain.slammed) {
        over_tls(target, &mut inside).await;
    }
    if inside.tls.is_some() {
        return inside;
    }
    if !asked_all && plain.reply.is_empty() {
        ask_around(target, &mut plain).await;
    }
    if rare.reply.is_empty() { plain } else { rare }
}

const GET: &[u8] = b"GET / HTTP/1.0\r\n\r\n";
/// The question of `builtin.txt` for GDB servers.
const DEBUGGER: &str = "AskGDB";

/// Listen for a greeting, then send a web request. True when the service said something.
async fn in_the_clear(target: &Target, stream: Option<TcpStream>, listen: Duration, seen: &mut Seen) -> bool {
    let stream = match stream {
        Some(s) => s,
        None => match target.connect().await {
            Ok(s) => s,
            Err(_) => return false,
        },
    };
    let mut conn = Conn::Plain(stream);
    if talk(target, &mut conn, listen, seen).await {
        return true;
    }
    // It may have hung up on our long silence rather than on the question.
    if seen.slammed
        && let Ok(stream) = target.connect().await
    {
        return talk(target, &mut Conn::Plain(stream), Duration::ZERO, seen).await;
    }
    false
}

async fn talk(target: &Target, conn: &mut Conn, listen: Duration, seen: &mut Seen) -> bool {
    if !listen.is_zero() {
        let start = tokio::time::Instant::now();
        seen.reply = read_some(conn, 16 * 1024, listen, QUIET).await;
        if !seen.reply.is_empty() {
            seen.hit = identify("NULL", Proto::Tcp, &seen.reply);
            seen.slammed = false;
            return true;
        }
        if start.elapsed() < listen {
            (seen.slammed, seen.refused) = (true, true);
            return false;
        }
    }
    if within(target.timeout, conn.write_all(GET)).await.is_err() {
        seen.slammed = true;
        return false;
    }
    let start = tokio::time::Instant::now();
    seen.reply = read_some(conn, 64 * 1024, target.timeout * 2, QUIET * 2).await;
    seen.slammed = seen.reply.is_empty() && start.elapsed() < target.timeout * 2;
    seen.hit = identify("GetRequest", Proto::Tcp, &seen.reply);
    if seen.reply.is_empty() && !seen.slammed && matches!(conn, Conn::Plain(_)) {
        ask_debugger(target, conn, seen).await;
    }
    !seen.reply.is_empty()
}

/// A debugger talks to one visitor at a time and skips what it does not understand, so it is asked in
/// the same conversation.
async fn ask_debugger(target: &Target, conn: &mut Conn, seen: &mut Seen) {
    let Some(probe) = fingerprints::builtin().probe(DEBUGGER, Proto::Tcp) else { return };
    if within(target.timeout, conn.write_all(&probe.payload)).await.is_ok() {
        let reply = read_some(conn, 16 * 1024, target.timeout, QUIET).await;
        seen.hit = identify(DEBUGGER, Proto::Tcp, &reply);
        seen.reply = reply;
    }
}

/// Shake hands over TLS and repeat the first questions inside. True when it speaks TLS.
async fn over_tls(target: &Target, seen: &mut Seen) -> bool {
    let Ok((mut conn, info)) = target.connect_tls().await else { return false };
    seen.tls = Some(info);
    let greets = matches!(target.port, 465 | 990 | 992..=995 | 6697);
    let listen = if greets { target.timeout * 3 } else { Duration::from_millis(1) };
    if !talk(target, &mut conn, listen, seen).await
        && let Some(service) = usual_inside_tls(target.port)
    {
        seen.hit = Some(Hit { service: service.into(), soft: true, ..Default::default() });
    }
    true
}

/// Protocols that say nothing to a web request, but are certain enough by port once TLS works.
fn usual_inside_tls(port: u16) -> Option<&'static str> {
    Some(match port {
        636 | 3269 => "ldap",
        8883 => "mqtt",
        5671 => "amqp",
        6697 => "irc",
        853 => "dns",
        _ => return None,
    })
}

/// Did it answer a plain request with a TLS alert, or ask for HTTPS?
fn wants_tls(reply: &[u8]) -> bool {
    let start = String::from_utf8_lossy(&reply[..reply.len().min(2000)]).to_ascii_lowercase();
    matches!(reply, [0x15 | 0x16, 3, ..])
        || start.contains("plain http request was sent to https port")
        || start.contains("speaking plain http to an ssl-enabled")
        || start.contains("client sent an http request to an https server")
        || start.contains("this combination of host and port requires tls")
}

/// The rarer questions, a few at a time, for services that stay silent. True when an answer was
/// recognised.
async fn ask_around(target: &Target, seen: &mut Seen) -> bool {
    const SKIP: [&str; 6] =
        ["NULL", "GetRequest", "HTTPOptions", "FourOhFourRequest", "RTSPRequest", DEBUGGER];
    let db = [fingerprints::builtin(), fingerprints::nmap()];
    // Without nmap there are only a few questions, so every port gets them all.
    let rarest = if db[1].probes.is_empty() { 9 } else { 7 };
    let mut questions: Vec<&'static Probe> = db
        .into_iter()
        .flat_map(|db| &db.probes)
        .filter(|p| p.proto == Proto::Tcp && !SKIP.contains(&p.name) && !p.name.ends_with("SessionReq"))
        .filter(|p| p.expects(target.port, false) || p.rarity <= rarest)
        .collect();
    questions.sort_by_key(|p| (!p.expects(target.port, false), p.rarity));
    let mut queue = questions.into_iter();
    let mut asking: JoinSet<(&'static str, io::Result<Vec<u8>>)> = JoinSet::new();
    loop {
        while asking.len() < 13 {
            let Some(probe) = queue.next() else { break };
            let target = target.clone();
            asking.spawn(async move { (probe.name, target.ask(&probe.payload).await) });
        }
        let Some(done) = asking.join_next().await else { return false };
        let Ok((name, Ok(reply))) = done else { continue };
        if reply.is_empty() {
            continue;
        }
        seen.slammed = false;
        let hit = identify(name, Proto::Tcp, &reply);
        let better = hit.is_some() || seen.reply.is_empty();
        if better {
            seen.reply = reply;
        }
        if hit.is_some() {
            seen.hit = hit;
            return true;
        }
    }
}

/// A command line that anyone can use is somebody's back door.
fn open_shell(port: &mut Port, reply: &[u8]) {
    let said = printable(reply, 60);
    let root = said.contains("root@") || said.ends_with('#');
    let proof = if said.contains("sploit") {
        // The answer to our question "echo sploit$((4200+17))".
        port.banner.clear();
        "It says nothing by itself, but it worked out a small sum that we typed.".to_string()
    } else {
        format!("It greeted us with \"{said}\".")
    };
    port.hot("login", "none, commands run right away");
    port.issue(Issue {
        id: "open-shell".into(),
        title: if root { "Root shell without a password" } else { "Command shell without a password" }.into(),
        what: format!("This port hands a command line to anyone who connects. {proof}"),
        score: 100,
        commands: vec![],
    });
}

fn qemu_monitor(target: &Target, port: &mut Port) {
    let nc = format!("nc {} {}", target.ip, target.port);
    let for_programs = port.software.iter().any(|s| s.product.contains("QMP"));
    let migrate = "migrate \"exec:id > /tmp/proof\"";
    let how = if for_programs {
        let line = format!("{{\"command-line\":{}}}", serde_json::Value::from(migrate));
        format!(
            "connects. First type {{\"execute\":\"qmp_capabilities\"}} and then \
             {{\"execute\":\"human-monitor-command\",\"arguments\":{line}}}"
        )
    } else {
        format!("opens the console. A command is run with: {migrate}")
    };
    port.issue(Issue {
        id: "qemu-monitor".into(),
        title: "Control console of a virtual machine (QEMU)".into(),
        what: "Anyone can control this virtual machine, without a password. The console can also run any \
               command on the computer that hosts it."
            .into(),
        score: 95,
        commands: vec![Command::new(nc, how)],
    });
}

/// Run the check that belongs to the service.
async fn look_closer(target: &Target, port: &mut Port) {
    match port.service.as_str() {
        "http" => web::explore(target, port).await,
        "ftp" => checks::ftp::check(target, port).await,
        "adb" => checks::adb::check(target, port).await,
        "telnet" => checks::telnet::check(target, port).await,
        "smtp" => checks::smtp::check(target, port).await,
        "dns" => checks::dns::check(target, port).await,
        "finger" => checks::finger::check(target, port).await,
        "kerberos" => checks::kerberos::check(target, port).await,
        "rpcbind" => checks::nfs::check(target, port).await,
        "msrpc" => checks::msrpc::check(target, port).await,
        "smb" => checks::smb::check(target, port).await,
        "ldap" => checks::ldap::check(target, port).await,
        "rsync" => checks::rsync::check(target, port).await,
        "rmi" => checks::rmi::check(target, port).await,
        "mssql" => checks::mssql::check(target, port).await,
        "mqtt" => checks::mqtt::check(target, port).await,
        "zookeeper" => checks::zookeeper::check(target, port).await,
        "mysql" => checks::mysql::check(target, port).await,
        "rdp" => checks::rdp::check(target, port).await,
        "epmd" => checks::epmd::check(target, port).await,
        "jdwp" => checks::jdwp::check(target, port).await,
        "postgresql" => checks::postgres::check(target, port).await,
        "amqp" => checks::amqp::check(target, port).await,
        "vnc" => checks::vnc::check(target, port).await,
        "x11" => checks::x11::check(target, port).await,
        "redis" => checks::redis::check(target, port).await,
        "irc" => checks::irc::check(target, port).await,
        "ajp" => checks::ajp::check(target, port).await,
        "memcached" => checks::memcached::check(target, port).await,
        "mongodb" => checks::mongodb::check(target, port).await,
        "drb" => checks::drb::check(target, port).await,
        "qemu-monitor" => qemu_monitor(target, port),
        "bindshell" => {
            let run = format!("nc {} {}", target.ip, target.port);
            if let Some(issue) = port.issues.iter_mut().find(|i| i.id == "open-shell") {
                issue
                    .commands
                    .push(Command::new(run, "connects to the shell. If you see no prompt, just type: id"));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// A server that greets with `hello` and answers anything with `answer`.
    async fn server(hello: &'static [u8], answer: &'static [u8]) -> Target {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    s.write_all(hello).await.ok();
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || answer.is_empty() || s.write_all(answer).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Target::new(addr.ip(), addr.port(), Duration::from_millis(400))
    }

    #[tokio::test]
    async fn greetings_are_recognised() {
        let t = server(b"SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n", b"").await;
        let port = examine(&t, None).await;
        assert_eq!((port.service.as_str(), port.os.as_deref()), ("ssh", Some("Debian 9")));
        assert!(port.software[0].version.starts_with("7.4p1 Debian"), "{:?}", port.software);
    }

    #[tokio::test]
    async fn a_waiting_shell_is_the_top_finding() {
        let t = server(b"root@metasploitable:/# ", b"").await;
        let port = examine(&t, None).await;
        assert_eq!(port.issues[0].score, 100);
        assert!(port.issues[0].commands[0].run.starts_with("nc 127.0.0.1 "));
    }

    #[tokio::test]
    async fn unknown_text_becomes_the_banner() {
        let t = server(b"Welcome to the vault. Access code:", b"").await;
        let port = examine(&t, None).await;
        assert_eq!((port.service.as_str(), port.banner.as_str()), ("", "Welcome to the vault. Access code:"));
    }

    #[tokio::test]
    async fn a_check_knows_the_name_better_than_a_rule() {
        let t = server(b"", b"-ERR unknown command 'GET'\r\nredis_version:4.0.9\r\n").await;
        let names: Vec<String> = examine(&t, None).await.software.iter().map(|s| s.label()).collect();
        assert_eq!(names, ["Redis 4.0.9"]);
    }

    #[tokio::test]
    async fn a_server_that_hangs_up_is_explained() {
        let answers_nothing = server(b"", b"").await;
        let note = examine(&answers_nothing, None).await.notes.remove(0).text;
        assert!(note.starts_with("hangs up on our questions"), "{note}");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        let closed = Target::new(addr.ip(), addr.port(), Duration::from_millis(400));
        let note = examine(&closed, None).await.notes.remove(0).text;
        assert!(note.starts_with("hangs up at once"), "{note}");
    }

    #[tokio::test]
    async fn a_server_for_one_visitor_at_a_time_can_speak_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let first_word = tokio::spawn(async move {
            loop {
                let mut visitor = listener.accept().await.unwrap().0;
                if let Ok(byte) = visitor.read_u8().await {
                    return byte;
                }
            }
        });
        let idle = TcpStream::connect(addr).await.unwrap();
        let t = Target::new(addr.ip(), addr.port(), Duration::from_millis(400));
        first_contact(&t, Some(idle), Style::Tls).await;
        assert_eq!(first_word.await.unwrap(), 0x16, "the start of a TLS handshake");
    }

    #[test]
    fn a_missing_password_is_not_about_our_address() {
        let notes = |service: &str| {
            let hit = Hit { service: service.into(), info: "Unauthorized".into(), ..Default::default() };
            let mut port = Port::new(1, Proto::Tcp);
            learn(&mut port, Seen { hit: Some(hit), ..Default::default() });
            port.notes.len()
        };
        assert_eq!((notes("http"), notes("nntp")), (0, 1));
    }

    #[test]
    fn plain_answers_that_mean_https() {
        assert!(wants_tls(b"\x15\x03\x01\x00\x02\x02\x46"));
        assert!(wants_tls(b"HTTP/1.1 400 Bad Request\r\n\r\nThe plain HTTP request was sent to HTTPS port"));
        assert!(!wants_tls(b"HTTP/1.1 200 OK\r\n\r\nhello"));
    }
}
