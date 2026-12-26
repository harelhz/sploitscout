//! The fake machine of examples/lab.rs has to look real, and to survive whatever a scanner sends it.

#[path = "../examples/lab.rs"]
mod lab;

use memchr::memmem;
use sploitscout::net::{self, Target};
use sploitscout::web::http;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(5);

/// What to say to each TCP service, and a piece of what it answers.
const TCP: [(u16, &[u8], &[u8]); 26] = [
    (
        21,
        b"USER anonymous\r\nPASS me@\r\nCWD pub\r\nPWD\r\nSTOR x\r\n",
        b"220 (vsFTPd 2.3.4)\r\n331 Please specify the password.\r\n230 Login successful.\r\n\
          250 Directory successfully changed.\r\n257 \"/pub\"\r\n550 Permission denied.\r\n",
    ),
    (22, b"SSH-2.0-test\r\n", b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\n\0\0"),
    (23, b"\xff\xfc\x18\xff\xfc\x20\xff\xfc\x23\xff\xfc\x27\xff\xfc\x1f", b"metasploitable login: "),
    (25, b"VRFY root\r\nVRFY nosuchuser\r\n", b"252 2.0.0 root\r\n550 5.1.1 <nosuchuser>"),
    // Hand over the zone demo.lab, please.
    (53, b"\0\x1a\x12\x34\0\0\0\x01\0\0\0\0\0\0\x04demo\x03lab\0\0\xfc\0\x01", b"\x05admin\x04demo\x03lab"),
    (80, b"GET / HTTP/1.0\r\n\r\n", b"Server: Apache/2.4.49\r\nX-Powered-By: PHP/5.2.4\r\n"),
    // Which programs do you know? 100005 is mountd.
    (
        111,
        b"\x80\0\0\x28\0\0\0\x07\0\0\0\0\0\0\0\x02\0\x01\x86\xa0\0\0\0\x02\0\0\0\x04\
          \0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        b"\0\x01\x86\xa5",
    ),
    (139, SMB_LOGIN, b"Unix\0Samba 3.0.20-Debian\0WORKGROUP\0"),
    (445, SMB_LOGIN, b"Unix\0Samba 3.0.20-Debian\0WORKGROUP\0"),
    (873, b"@RSYNCD: 31.0\n#list\n", b"@RSYNCD: 29\nbackup         \t"),
    (1099, b"JRMI\0\x02\x4b", b"\x4e\0\x09127.0.0.1\0\0"),
    (1524, b"", b"root@metasploitable:/# "),
    (2121, b"USER anonymous\r\n", b"220 ProFTPD 1.3.1 Server (Debian) [::ffff:127.0.0.1]\r\n331 "),
    (3306, b"\x03\0\0\x01abc", b"\x0a5.0.51a-3ubuntu5\0"),
    (3632, b"DIST00000001ARGC00000001ARGV00000002ccDOTI00000003int", b"GCC: (GNU) 4.2.4"),
    (
        5432,
        b"\0\0\0\x08\0\x09\0\0",
        b"frontend protocol 9.0: server supports 1.0 to 3.0\0Fpostmaster.c\0L1497\0",
    ),
    (5900, b"RFB 003.003\n", b"RFB 003.003\n\0\0\0\x02"),
    (6379, b"*1\r\n$4\r\nINFO\r\nSET a b\r\n", b"redis_version:4.0.9\r\n"),
    (
        6667,
        b"NICK me\r\nUSER a b c :d\r\nPONG :8C1FBD27\r\n",
        b" 004 me irc.Metasploitable.LAN Unreal3.2.8.1 ",
    ),
    (8009, b"\x12\x34\0\x01\x0a", b"AB\0\x01\x09"),
    (8080, b"GET /nothing HTTP/1.0\r\n\r\n", b"<h3>Apache Tomcat/9.0.30</h3>"),
    (8081, b"GET /nothing HTTP/1.0\r\n\r\n", b"HTTP/1.1 200 OK\r\n"),
    (9003, b"", b""),
    (9004, b"1234\n", b"Welcome to the vault. Access code: Wrong code.\n"),
    // What do you share?
    (
        20048,
        b"\x80\0\0\x28\0\0\0\x07\0\0\0\0\0\0\0\x02\0\x01\x86\xa5\0\0\0\x03\0\0\0\x05\
          \0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        b"\0\0\0\x05/home\0\0\0",
    ),
    (31337, b"GET / HTTP/1.0\r\n\r\n", b"Server: Werkzeug/0.14.1 Python/2.7.15\r\n"),
];

/// Services that first want a TLS handshake (443, 9443) or never say anything (9001, 9002).
const NO_ANSWER: [u16; 4] = [443, 9001, 9002, 9443];

/// An SMB1 greeting, then a login without a name. Each is a length, a header of 32 bytes, and the contents.
const SMB_LOGIN: &[u8] = b"\0\0\0/\xffSMBr\0\0\0\0\x18\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\
    \0\x0c\0\x02NT LM 0.12\0\
    \0\0\0?\xffSMBs\0\0\0\0\x18\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\
    \x0d\xff\0\0\0\0@\x02\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x02\0\0\0";

/// The same for UDP.
const UDP: [(u16, &[u8], &[u8]); 6] = [
    (53, b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07version\x04bind\0\0\x10\0\x03", b"\0\x06\x059.4.2"),
    (69, b"\0\x01startup-config\0octet\0", b"\0\x05\0\x01File not found\0"),
    (
        111,
        b"\0\0\0\x07\0\0\0\0\0\0\0\x02\0\x01\x86\xa0\0\0\0\x02\0\0\0\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        b"\0\x01\x86\xa5",
    ),
    (137, b"\0\x07\0\0\0\x01\0\0\0\0\0\0\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\0\0\x21\0\x01", b"METASPLOITABLE"),
    (161, b"0&\x02\x01\x00\x04\x06public\xa0\x19\x02\x01\x07\x02\x01\0\x02\x01\0\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\0\x05\0", b"Linux metasploitable 2.6.24"),
    (
        20048,
        b"\0\0\0\x07\0\0\0\0\0\0\0\x02\0\x01\x86\xa5\0\0\0\x03\0\0\0\x05\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        b"\0\0\0\x05/home\0\0\0",
    ),
];

async fn start() -> lab::Lab {
    lab::start(LOCAL, |_| 0).await.unwrap()
}

fn target(lab: &lab::Lab, standard: u16, proto: &str) -> Target {
    let service = lab.services.iter().find(|s| s.0 == standard && s.2 == proto).unwrap();
    Target::new(LOCAL, service.1, WAIT)
}

/// Ask every service its question and compare the answers.
async fn check_all(lab: &lab::Lab) {
    let mut jobs = JoinSet::new();
    for (port, question, wanted) in TCP {
        let target = target(lab, port, "tcp");
        jobs.spawn(async move {
            let mut conn = target.connect().await.unwrap();
            conn.write_all(question).await.unwrap();
            let mut got = vec![];
            while got.is_empty() || memmem::find(&got, wanted).is_none() {
                let more = timeout(WAIT, conn.read_buf(&mut got)).await;
                let answer = net::printable(&got, 2000);
                assert!(matches!(more, Ok(Ok(1..))), "port {port} said only {answer:?}");
            }
        });
    }
    for (port, question, wanted) in UDP {
        let target = target(lab, port, "udp");
        jobs.spawn(async move {
            let got = target.ask_udp(question).await.unwrap();
            assert!(
                memmem::find(&got, wanted).is_some(),
                "port {port}/udp: {:?}",
                net::printable(&got, 2000)
            );
        });
    }
    while let Some(job) = jobs.join_next().await {
        job.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_like_the_real_services() {
    let lab = start().await;
    for (port, _, proto, name) in &lab.services {
        let known = match *proto {
            "tcp" => NO_ANSWER.contains(port) || TCP.iter().any(|t| t.0 == *port),
            _ => UDP.iter().any(|t| t.0 == *port),
        };
        assert!(known, "no test for {port}/{proto} ({name})");
    }
    check_all(&lab).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn web_servers() {
    let lab = start().await;
    for (port, host, path, status, wanted) in [
        (80, "demo.lab", "/", 200, "<title>Acme Widgets</title>"),
        (80, "demo.lab", "/robots.txt", 200, "Disallow: /backup/"),
        (80, "demo.lab", "/.git/HEAD", 200, "ref: refs/heads/master"),
        (80, "demo.lab", "/login.php", 200, "type=\"password\""),
        (80, "demo.lab", "/nothing", 404, "was not found on this server"),
        (80, "demo.lab", "/blog/", 200, "content=\"WordPress 4.7.0\""),
        (80, "demo.lab", "/blog/nothing", 404, "<title>Page not found"),
        (80, "demo.lab", "/blog/wp-content/plugins/mail-masta/readme.txt", 200, "Stable tag: 1.0"),
        (80, "admin.demo.lab", "/", 200, "PMA_VERSION:\"4.8.1\""),
        (443, "demo.lab", "/login", 200, "\"version\":\"8.3.0\""),
        (443, "demo.lab", "/api/health", 200, "\"version\": \"8.3.0\""),
        (8080, "demo.lab", "/", 200, "<title>Apache Tomcat/9.0.30</title>"),
        (8080, "demo.lab", "/manager/html", 401, "tomcat-users.xml"),
        (8081, "demo.lab", "/nothing", 200, "<title>Acme Portal</title>"),
        (31337, "demo.lab", "/", 200, "<title>Dev server</title>"),
    ] {
        let page =
            http::Request::get(path).host(host).send(&target(&lab, port, "tcp"), port == 443).await.unwrap();
        assert_eq!(page.status, status, "{port} {host}{path}");
        assert!(page.text().contains(wanted), "{port} {host}{path}: {}", page.text());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn odd_services() {
    let lab = start().await;
    let (_, tls) = target(&lab, 443, "tcp").connect_tls().await.unwrap();
    assert_eq!(tls.names, ["demo.lab", "intranet.demo.lab"]);

    let (mut mute, _) = target(&lab, 9443, "tcp").connect_tls().await.unwrap();
    mute.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    let mut silent = target(&lab, 9001, "tcp").connect().await.unwrap();
    let mut buf = [0; 100];
    let patience = Duration::from_millis(300);
    assert!(timeout(patience, mute.read(&mut buf)).await.is_err(), "9443 has to stay silent");
    assert!(timeout(patience, silent.read(&mut buf)).await.is_err(), "9001 has to stay silent");

    // The alias www.demo.lab has to lead to an address.
    let www = b"\x12\x34\0\0\0\x01\0\0\0\0\0\0\x03www\x04demo\x03lab\0\0\x01\0\x01";
    assert!(target(&lab, 53, "udp").ask_udp(www).await.unwrap().ends_with(b"\0\x04\x7f\0\0\x01"));

    let mut closed = target(&lab, 9002, "tcp").connect().await.unwrap();
    assert_eq!(timeout(WAIT, closed.read(&mut buf)).await.unwrap().unwrap(), 0);
    // This old Samba hangs up on a greeting in SMB2.
    let mut samba = target(&lab, 445, "tcp").connect().await.unwrap();
    samba.write_all(&[b"\0\0\0\x40\xfeSMB\x40", &[0; 59][..]].concat()).await.unwrap();
    assert_eq!(timeout(WAIT, samba.read(&mut buf)).await.unwrap().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn ftp_files_can_be_fetched() {
    let lab = start().await;
    let mut ftp = BufReader::new(target(&lab, 21, "tcp").connect().await.unwrap());
    ftp.write_all(b"USER ftp\r\nPASS x\r\n").await.unwrap();
    for (command, wanted) in [("LIST", "backup.zip"), ("RETR notes.txt", "http://admin.demo.lab/")] {
        ftp.write_all(format!("EPSV\r\n{command}\r\n").as_bytes()).await.unwrap();
        let mut line = String::new();
        let port = loop {
            line.clear();
            assert_ne!(timeout(WAIT, ftp.read_line(&mut line)).await.unwrap().unwrap(), 0);
            if let Some((_, port)) = line.split_once("(|||") {
                break port.trim_end_matches("|).\r\n").parse().unwrap();
            }
        };
        let mut data = String::new();
        let mut door = TcpStream::connect((LOCAL, port)).await.unwrap();
        timeout(WAIT, door.read_to_string(&mut data)).await.unwrap().unwrap();
        assert!(data.contains(wanted), "{command}: {data}");
    }
}

/// How often the lab panicked. It must never, whatever it is sent.
static PANICS: AtomicUsize = AtomicUsize::new(0);

#[tokio::test(flavor = "multi_thread")]
async fn survives_garbage_and_a_crowd() {
    let normal = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if info.location().is_some_and(|at| at.file().contains("examples")) {
            PANICS.fetch_add(1, Ordering::Relaxed);
        }
        normal(info);
    }));
    let lab = start().await;
    let mut seed = 1974_u32;
    let mut random = move |below: usize| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 8) as usize % below
    };
    // A question with a few bytes changed, and sometimes cut short.
    let mut damaged = |question: &[u8]| {
        let mut data = if question.is_empty() { vec![0; 40] } else { question.to_vec() };
        for _ in 0..random(4) {
            let at = random(data.len());
            data[at] = [0, 0x7f, 0x80, 0xff, random(256) as u8][random(5)];
        }
        data.truncate(1 + random(data.len() * 2));
        data
    };

    for (port, question, _) in UDP {
        let target = target(&lab, port, "udp");
        let sock = tokio::net::UdpSocket::bind((LOCAL, 0)).await.unwrap();
        for _ in 0..500 {
            sock.send_to(&damaged(question), target.addr()).await.unwrap();
            sock.send_to(&[question, &damaged(question)].concat(), target.addr()).await.unwrap();
        }
    }
    // More names in one SNMP question than the answer can count.
    let header = b"\x30\x82\x04\xcc\x02\x01\0\x04\x06public\xa0\x82\x04\xbd\x02\x01\x07\x02\x01\0\x02\x01\0\x30\x82\x04\xb0";
    let names = b"\x30\x02\x06\0".repeat(300);
    target(&lab, 161, "udp").ask_udp(&[&header[..], &names].concat()).await.unwrap();

    let questions = TCP.map(|(port, question, _)| (port, question));
    let quiet = NO_ANSWER.map(|port| (port, &b""[..]));
    for _ in 0..12 {
        let mut crowd = JoinSet::new();
        for (port, question) in questions.into_iter().chain(quiet) {
            let target = target(&lab, port, "tcp");
            let data = damaged(question);
            crowd.spawn(async move {
                // Port scanners hang up at once, others wait a little for an answer. The lab may hang up too.
                let mut conn = target.connect().await.unwrap();
                drop(target.connect().await.unwrap());
                conn.write_all(&data).await.ok();
                timeout(Duration::from_millis(60), conn.read_to_end(&mut vec![])).await.ok();
            });
        }
        while let Some(job) = crowd.join_next().await {
            job.unwrap();
        }
    }
    check_all(&lab).await;
    assert_eq!(PANICS.load(Ordering::Relaxed), 0);
}
