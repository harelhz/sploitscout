//! A fake vulnerable machine on localhost, so anybody can try sploitscout without a target.
//!
//! `cargo run --example lab` imitates more than thirty old services, closely enough that a scanner names the
//! same products and versions as on the real thing. It is all theatre: every answer is canned, nothing it
//! receives is ever executed or stored, and nobody can log in, except to look at the anonymous FTP files.
//!
//! Tests include this file as a module (`#[path]`) and call [`start`].

#![allow(dead_code)] // A test that includes this file has no use for `main`.

use memchr::memmem;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{Ssl, SslContext, SslMethod, SslVersion};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509Name};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_openssl::SslStream;

/// A fake vulnerable machine to try sploitscout on
#[derive(clap::Parser)]
struct Args {
    /// Address to listen on
    #[arg(long, value_name = "IP", default_value = "127.0.0.1")]
    bind: IpAddr,
    /// Added to every standard port, so that starting it needs no root rights
    #[arg(long, value_name = "N", default_value_t = 20000, value_parser = clap::value_parser!(u16).range(..=34198))]
    offset: u16,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Args = clap::Parser::parse();
    let mut lab = match start(args.bind, |port| port + args.offset).await {
        Ok(lab) => lab,
        Err(e) => {
            eprintln!("The lab could not start: {e}");
            eprintln!("If a port is taken or not allowed, choose others with --offset, e.g. --offset 30000");
            return ExitCode::FAILURE;
        }
    };
    lab.services.sort_by_key(|&(standard, _, proto, _)| (proto, standard));
    println!("A fake vulnerable machine is running on {}. Everything on it is pretend.\n", args.bind);
    println!("  {:<11} IMITATES", "PORT");
    for (_, port, proto, name) in &lab.services {
        println!("  {:<11} {name}", format!("{port}/{proto}"));
    }
    println!("\nTry it in another terminal:  sploitscout {}", args.bind);
    println!("Press Ctrl-C to stop.");
    tokio::signal::ctrl_c().await.ok();
    ExitCode::SUCCESS
}

/// The running machine. Every service stops when this is dropped.
pub struct Lab {
    /// (standard port, actual port, "tcp" or "udp", what it imitates)
    pub services: Vec<(u16, u16, &'static str, &'static str)>,
    listeners: JoinSet<()>,
}

/// Start every service on `ip`. `map` turns a standard port into the port to use; 0 means any free port.
pub async fn start(ip: IpAddr, map: impl Fn(u16) -> u16) -> io::Result<Lab> {
    let mut s = Starter { ip, map, lab: Lab { services: vec![], listeners: JoinSet::new() } };
    s.tcp(21, "vsftpd 2.3.4 with anonymous login", vsftpd).await?;
    s.tcp(22, "OpenSSH 4.7p1", openssh).await?;
    s.tcp(23, "telnet login of an Ubuntu 8.04 machine", telnetd).await?;
    s.tcp(25, "Postfix, tells which users exist", postfix).await?;
    s.tcp(53, "ISC BIND 9.4.2, gives away the zone demo.lab", move |c| dns_over_tcp(c, ip)).await?;
    s.udp(53, "ISC BIND 9.4.2", move |query| bind9(query, ip, false)).await?;
    s.udp(69, "TFTP server without files", tftpd).await?;
    s.tcp(80, "Apache 2.4.49, PHP 5.2.4, WordPress 4.7.0, phpMyAdmin 4.8.1", |c| http(c, apache)).await?;
    let nfs = "NFS mount daemon, shares /home with everybody";
    let ports = [s.tcp(20048, nfs, |c| rpc_over_tcp(c, mountd)).await?, s.udp(20048, nfs, mountd).await?];
    s.tcp(111, "rpcbind", move |c| rpc_over_tcp(c, move |call| portmap(call, ports))).await?;
    s.udp(111, "rpcbind", move |call| portmap(call, ports)).await?;
    s.udp(137, "NetBIOS names of a Samba server", nmbd).await?;
    s.tcp(139, "Samba 3.0.20-Debian", samba).await?;
    s.udp(161, "SNMP, readable with the community \"public\"", snmpd).await?;
    s.tcp(443, "Grafana 8.3.0 over HTTPS", async |c| http(accept_tls(c).await?, grafana).await).await?;
    s.tcp(445, "Samba 3.0.20-Debian", samba).await?;
    s.tcp(873, "rsync, one folder without a password", rsyncd).await?;
    s.tcp(1099, "Java RMI registry", rmi_registry).await?;
    s.tcp(1524, "a root shell left open (prompt only)", root_shell).await?;
    s.tcp(2121, "ProFTPD 1.3.1", proftpd).await?;
    s.tcp(3306, "MySQL 5.0.51a", mysql).await?;
    s.tcp(3632, "distccd", distccd).await?;
    s.tcp(5432, "PostgreSQL 8.3", postgres).await?;
    s.tcp(5900, "VNC with a password", vnc).await?;
    s.tcp(6379, "Redis 4.0.9 without a password", redis).await?;
    s.tcp(6667, "UnrealIRCd 3.2.8.1", unrealircd).await?;
    s.tcp(8009, "Tomcat's AJP connector", ajp).await?;
    s.tcp(8080, "Apache Tomcat 9.0.30", |c| http(c, tomcat)).await?;
    s.tcp(8081, "a web server that says yes to every path", |c| http(c, yes_to_everything)).await?;
    s.tcp(9001, "accepts and never says a word", silent).await?;
    s.tcp(9002, "hangs up at once", async |_| Ok(())).await?;
    s.tcp(9003, "endless garbage", garbage).await?;
    s.tcp(9004, "a home-made text service", vault).await?;
    s.tcp(9443, "TLS that never answers", async |c| ignore(accept_tls(c).await?).await).await?;
    s.tcp(31337, "Werkzeug 0.14.1 on Python 2.7.15", |c| http(c, werkzeug)).await?;
    Ok(s.lab)
}

struct Starter<M> {
    ip: IpAddr,
    map: M,
    lab: Lab,
}

/// A client's connection. No line or packet is read without a size limit.
type Conn = BufReader<TcpStream>;

/// The longest any connection may live.
const LIFETIME: Duration = Duration::from_secs(600);

impl<M: Fn(u16) -> u16> Starter<M> {
    /// Hand every connection on a TCP port to `serve`. Returns the actual port.
    async fn tcp<F>(
        &mut self,
        standard: u16,
        name: &'static str,
        serve: impl Fn(Conn) -> F + Send + 'static,
    ) -> io::Result<u16>
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let port = (self.map)(standard);
        let listener = TcpListener::bind((self.ip, port)).await.map_err(|e| cannot_bind(port, "tcp", e))?;
        let port = listener.local_addr()?.port();
        self.lab.services.push((standard, port, "tcp", name));
        self.lab.listeners.spawn(async move {
            let mut open = JoinSet::new(); // Dropped, and so hung up, together with the listener.
            loop {
                while open.try_join_next().is_some() {}
                match listener.accept().await {
                    Ok((conn, _)) => {
                        conn.set_nodelay(true).ok();
                        let session = serve(BufReader::new(conn));
                        open.spawn(timeout(LIFETIME, async {
                            sleep(Duration::from_millis(5)).await; // Real services take a moment to answer.
                            session.await
                        }));
                    }
                    // Most likely out of file descriptors: give some connections time to finish.
                    Err(_) => sleep(Duration::from_millis(50)).await,
                }
            }
        });
        Ok(port)
    }

    /// Answer every datagram on a UDP port with whatever `answer` makes of it.
    async fn udp(
        &mut self,
        standard: u16,
        name: &'static str,
        answer: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    ) -> io::Result<u16> {
        let port = (self.map)(standard);
        let sock = UdpSocket::bind((self.ip, port)).await.map_err(|e| cannot_bind(port, "udp", e))?;
        let port = sock.local_addr()?.port();
        self.lab.services.push((standard, port, "udp", name));
        self.lab.listeners.spawn(async move {
            let mut buf = vec![0; 4096];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, client)) => {
                        if let Some(reply) = answer(&buf[..n]) {
                            sock.send_to(&reply, client).await.ok();
                        }
                    }
                    Err(_) => sleep(Duration::from_millis(50)).await,
                }
            }
        });
        Ok(port)
    }
}

fn cannot_bind(port: u16, proto: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("cannot listen on port {port}/{proto}: {e}"))
}

// ---------------------------------------------------------------------------------------------------------
// Helpers

/// The next line without its line ending, cut at 4 KB. Fails once the client has hung up.
async fn line(c: &mut (impl AsyncBufRead + Unpin)) -> io::Result<String> {
    let mut buf = Vec::new();
    match c.take(4096).read_until(b'\n', &mut buf).await? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        _ => Ok(String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string()),
    }
}

/// The next line as an upper-case command word and the rest: "user bob" is ("USER", "bob").
async fn command(c: &mut Conn) -> io::Result<(String, String)> {
    let line = line(c).await?;
    let (verb, rest) = line.trim().split_once(' ').unwrap_or((line.trim(), ""));
    Ok((verb.to_ascii_uppercase(), rest.trim().to_string()))
}

async fn say(c: &mut (impl AsyncWrite + Unpin), text: &str) -> io::Result<()> {
    c.write_all(text.as_bytes()).await
}

/// Read and forget until the client hangs up.
async fn ignore(mut c: impl AsyncBufRead + Unpin) -> io::Result<()> {
    tokio::io::copy(&mut c, &mut tokio::io::sink()).await.map(drop)
}

// ---------------------------------------------------------------------------------------------------------
// Remote access

/// OpenSSH up to the start of the key exchange, which is all a scanner looks at.
async fn openssh(mut c: Conn) -> io::Result<()> {
    say(&mut c, "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\n").await?;
    if !line(&mut c).await?.starts_with("SSH-") {
        return say(&mut c, "Protocol mismatch.\n").await;
    }
    const CIPHERS: &str = "aes128-cbc,3des-cbc,blowfish-cbc,cast128-cbc,arcfour128,arcfour256,arcfour,aes192-cbc,\
                           aes256-cbc,rijndael-cbc@lysator.liu.se,aes128-ctr,aes192-ctr,aes256-ctr";
    const MACS: &str = "hmac-md5,hmac-sha1,umac-64@openssh.com,hmac-ripemd160,hmac-ripemd160@openssh.com,\
                        hmac-sha1-96,hmac-md5-96";
    const ZIP: &str = "none,zlib@openssh.com";
    let mut kexinit = b"\x14sixteen-byte-pie".to_vec(); // SSH_MSG_KEXINIT and its random cookie
    for names in [
        "diffie-hellman-group-exchange-sha256,diffie-hellman-group-exchange-sha1,\
         diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
        "ssh-rsa,ssh-dss",
        CIPHERS,
        CIPHERS,
        MACS,
        MACS,
        ZIP,
        ZIP,
        "",
        "",
    ] {
        kexinit.extend(ssh_string(names));
    }
    kexinit.extend([0; 5]);
    c.write_all(&ssh_packet(&kexinit)).await?;
    // The client's offer. No login can follow, so say goodbye politely.
    if !c.fill_buf().await?.is_empty() {
        let mut goodbye = b"\x01\0\0\0\x0b".to_vec(); // SSH_MSG_DISCONNECT, by application
        goodbye.extend(ssh_string("this is only a lab, nobody can log in here"));
        goodbye.extend(ssh_string(""));
        c.write_all(&ssh_packet(&goodbye)).await?;
    }
    Ok(())
}

fn ssh_string(text: &str) -> Vec<u8> {
    [&(text.len() as u32).to_be_bytes(), text.as_bytes()].concat()
}

/// Length, padding length, payload, and at least 4 bytes of padding up to a multiple of 8.
fn ssh_packet(payload: &[u8]) -> Vec<u8> {
    let padding = 11 - payload.len() % 8;
    let mut out = ((1 + payload.len() + padding) as u32).to_be_bytes().to_vec();
    out.push(padding as u8);
    out.extend(payload);
    out.extend(vec![0; padding]);
    out
}

/// Linux telnetd: shows its banner only to clients that answer the option negotiation.
async fn telnetd(mut c: Conn) -> io::Result<()> {
    // DO terminal type, terminal speed, X display, environment.
    c.write_all(b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27").await?;
    let mut waiting = vec![0x18, 0x20, 0x23, 0x27];
    while !waiting.is_empty() {
        let answered = telnet_byte(&mut c).await?.err();
        waiting.retain(|option| Some(*option) != answered);
    }
    // WILL suppress go-ahead, DO echo, DO window size, WILL status, DO flow control.
    c.write_all(b"\xff\xfb\x03\xff\xfd\x01\xff\xfd\x1f\xff\xfb\x05\xff\xfd\x21").await?;
    while telnet_byte(&mut c).await? != Err(0x1f) {}
    // DONT echo, WILL echo.
    c.write_all(b"\xff\xfe\x01\xff\xfb\x01Ubuntu 8.04\r\n").await?;
    for _ in 0..3 {
        say(&mut c, "metasploitable login: ").await?;
        telnet_line(&mut c, true).await?;
        say(&mut c, "\r\nPassword: ").await?;
        telnet_line(&mut c, false).await?;
        sleep(Duration::from_millis(500)).await;
        say(&mut c, "\r\nLogin incorrect\r\n").await?;
    }
    Ok(())
}

/// One typed character, or as an error the telnet option the client just answered.
async fn telnet_byte(c: &mut Conn) -> io::Result<Result<u8, u8>> {
    let byte = c.read_u8().await?;
    if byte != 0xff {
        return Ok(Ok(byte));
    }
    let verb = c.read_u8().await?;
    let option = c.read_u8().await?;
    if verb == 0xfa {
        // A longer answer, such as the terminal's name. It ends with ff f0.
        let mut last = option;
        while std::mem::replace(&mut last, c.read_u8().await?) != 0xff || last != 0xf0 {}
    }
    Ok(Err(option))
}

/// What is typed until Enter, at most 256 characters.
async fn telnet_line(c: &mut Conn, echo: bool) -> io::Result<()> {
    for typed in 0..256 {
        match telnet_byte(c).await? {
            // Enter is sent as "\r\n" or "\r\0". The second half is not part of the next line.
            Ok(b'\n' | 0) if typed == 0 => {}
            Ok(b'\r' | b'\n') => break,
            Ok(byte) if echo => c.write_all(&[byte]).await?,
            _ => {}
        }
    }
    Ok(())
}

/// The famous open root shell of Metasploitable, minus the shell.
async fn root_shell(mut c: Conn) -> io::Result<()> {
    say(&mut c, "root@metasploitable:/# ").await?;
    ignore(c).await
}

// ---------------------------------------------------------------------------------------------------------
// Mail and files

/// Postfix. VRFY and RCPT answer differently for users that exist.
async fn postfix(mut c: Conn) -> io::Result<()> {
    const USERS: [&str; 6] = ["root", "postmaster", "msfadmin", "postgres", "service", "www-data"];
    say(&mut c, "220 metasploitable.localdomain ESMTP Postfix (Ubuntu)\r\n").await?;
    let mut sender = false;
    loop {
        let (verb, arg) = command(&mut c).await?;
        let address = arg.rsplit(':').next().unwrap_or("").trim_matches(['<', '>', ' ']).to_string();
        let (user, domain) = address.split_once('@').unwrap_or((&address, "localhost"));
        let reply = match verb.as_str() {
            "EHLO" if arg.is_empty() => "501 Syntax: EHLO hostname".into(),
            "EHLO" => "250-metasploitable.localdomain\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n\
                       250-ETRN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 DSN"
                .into(),
            "HELO" => "250 metasploitable.localdomain".into(),
            "MAIL" => {
                sender = true;
                "250 2.1.0 Ok".into()
            }
            "RCPT" if !sender => "503 5.5.1 Error: need MAIL command".into(),
            "RCPT" if domain != "localhost" && !domain.starts_with("metasploitable") => {
                format!("554 5.7.1 <{address}>: Relay access denied")
            }
            "VRFY" | "RCPT" if !USERS.contains(&user) => format!(
                "550 5.1.1 <{address}>: Recipient address rejected: User unknown in local recipient table"
            ),
            "VRFY" => format!("252 2.0.0 {address}"),
            "RCPT" => "250 2.1.5 Ok".into(),
            "DATA" => "451 4.3.0 Error: queue file write error".into(),
            "RSET" | "NOOP" => "250 2.0.0 Ok".into(),
            "QUIT" => return say(&mut c, "221 2.0.0 Bye\r\n").await,
            "GET" | "POST" | "CONNECT" => {
                return say(&mut c, "221 2.7.0 Error: I can break rules, too. Goodbye.\r\n").await;
            }
            _ => "502 5.5.2 Error: command not recognized".into(),
        };
        say(&mut c, &(reply + "\r\n")).await?;
    }
}

/// What the anonymous FTP user finds: (folder, name, date, contents). Folders have no contents.
const FTP_FILES: [(&str, &str, &str, Option<&[u8]>); 4] = [
    (
        "/",
        "backup.zip",
        "May 20  2012",
        Some(
            b"PK\x03\x04\x14\0\0\0\0\0\x92p\xb4@1''kK\0\0\0K\0\0\0\n\0\0\0README.txtWell done! On a real machine \
              this would be the source code of the website.\nPK\x01\x02\x14\x03\x14\0\0\0\0\0\x92p\xb4@1''kK\0\0\0\
              K\0\0\0\n\0\0\0\0\0\0\0\0\0\0\0\xa4\x01\0\0\0\0README.txtPK\x05\x06\0\0\0\0\x01\0\x01\08\0\0\0s\0\0\0\0\0",
        ),
    ),
    (
        "/",
        "notes.txt",
        "May 20  2012",
        Some(
            b"Dana, the old website is in backup.zip. Please delete it when you are done.\n\
              The new admin page is http://admin.demo.lab/\n",
        ),
    ),
    ("/", "pub", "Mar 17  2010", None),
    ("/pub", "welcome.txt", "Mar 17  2010", Some(b"Files for our customers go here.\n")),
];

/// vsftpd with anonymous login. Files can be listed and downloaded, never written.
async fn vsftpd(mut c: Conn) -> io::Result<()> {
    let ip = c.get_ref().local_addr()?.ip();
    say(&mut c, "220 (vsFTPd 2.3.4)\r\n").await?;
    let (mut user, mut logged_in, mut folder) = (String::new(), false, "/".to_string());
    let mut door = None; // The port from PASV, where the client fetches the next file or listing.
    loop {
        let (verb, arg) = command(&mut c).await?;
        let mut words = arg.split(' ').filter(|word| !word.starts_with('-')); // "LIST -la pub"
        let path = ftp_path(&folder, words.next_back().unwrap_or(""));
        let file = FTP_FILES.iter().find(|f| ftp_path(f.0, f.1) == path);
        let contents = file.and_then(|f| f.3);
        let reply = match verb.as_str() {
            "USER" => {
                user = arg.to_ascii_lowercase();
                "331 Please specify the password.".into()
            }
            "PASS" if user.is_empty() => "503 Login with USER first.".into(),
            "PASS" if user == "anonymous" || user == "ftp" => {
                logged_in = true;
                "230 Login successful.".into()
            }
            "PASS" => {
                sleep(Duration::from_millis(500)).await;
                "530 Login incorrect.".into()
            }
            "QUIT" => return say(&mut c, "221 Goodbye.\r\n").await,
            "FEAT" => {
                "211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n \
                       UTF8\r\n211 End"
                    .into()
            }
            "OPTS" => "200 Always in UTF8 mode.".into(),
            _ if !logged_in => "530 Please login with USER and PASS.".into(),
            "SYST" => "215 UNIX Type: L8".into(),
            "STAT" => "211-FTP server status:\r\n     Logged in as ftp\r\n     TYPE: ASCII\r\n     \
                       vsFTPd 2.3.4 - secure, fast, stable\r\n211 End of status"
                .into(),
            "NOOP" => "200 NOOP ok.".into(),
            "TYPE" if arg.eq_ignore_ascii_case("I") => "200 Switching to Binary mode.".into(),
            "TYPE" => "200 Switching to ASCII mode.".into(),
            "PWD" => format!("257 \"{folder}\""),
            "CDUP" => {
                folder = ftp_path(&folder, "..");
                "250 Directory successfully changed.".into()
            }
            "CWD" if path == "/" || file.is_some_and(|f| f.3.is_none()) => {
                folder = path;
                "250 Directory successfully changed.".into()
            }
            "CWD" => "550 Failed to change directory.".into(),
            "PASV" | "EPSV" => {
                let listener = TcpListener::bind((ip, 0)).await?;
                let port = listener.local_addr()?.port();
                door = Some(listener);
                if verb == "EPSV" {
                    format!("229 Entering Extended Passive Mode (|||{port}|).")
                } else {
                    let ip = ip.to_string().replace('.', ",");
                    format!("227 Entering Passive Mode ({ip},{},{}).", port >> 8, port & 255)
                }
            }
            "LIST" | "NLST" => {
                let mut listing = String::new();
                for (parent, name, date, contents) in FTP_FILES {
                    if *parent == path || (contents.is_some() && ftp_path(parent, name) == path) {
                        let (mode, links, size) =
                            contents.map_or(("drwxr-xr-x", 2, 4096), |data| ("-rw-r--r--", 1, data.len()));
                        if verb == "LIST" {
                            listing += &format!("{mode}{links:>5} 0        0        {size:>8} {date} ");
                        }
                        listing += &format!("{name}\r\n");
                    }
                }
                let opening = "150 Here comes the directory listing.\r\n";
                ftp_send(&mut c, door.take(), opening, listing.as_bytes(), "226 Directory send OK.").await?
            }
            "RETR" => match contents {
                Some(data) => {
                    let size = data.len();
                    let opening =
                        format!("150 Opening BINARY mode data connection for {arg} ({size} bytes).\r\n");
                    ftp_send(&mut c, door.take(), &opening, data, "226 Transfer complete.").await?
                }
                None => "550 Failed to open file.".into(),
            },
            "SIZE" => {
                contents.map_or("550 Could not get file size.".into(), |data| format!("213 {}", data.len()))
            }
            "MDTM" if contents.is_some() => "213 20120520180436".into(),
            "MDTM" => "550 Could not get file modification time.".into(),
            // Never connect anywhere: that would let clients bounce through the lab.
            "PORT" | "EPRT" => "500 Illegal PORT command.".into(),
            "STOR" | "APPE" | "DELE" | "MKD" | "RMD" | "RNFR" | "SITE" => "550 Permission denied.".into(),
            _ => "500 Unknown command.".into(),
        };
        say(&mut c, &(reply + "\r\n")).await?;
    }
}

/// `name` as seen from `folder`, without any "." and "..".
fn ftp_path(folder: &str, name: &str) -> String {
    let full = if name.starts_with('/') { name.to_string() } else { format!("{folder}/{name}") };
    let mut parts = vec![];
    for part in full.split('/') {
        match part {
            "" | "." => {}
            ".." => drop(parts.pop()),
            _ => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Send `data` to whoever connects to `door`. Returns the reply that ends the command.
async fn ftp_send(
    c: &mut Conn,
    door: Option<TcpListener>,
    opening: &str,
    data: &[u8],
    done: &str,
) -> io::Result<String> {
    let Some(door) = door else { return Ok("425 Use PORT or PASV first.".into()) };
    let Ok(Ok((mut client, _))) = timeout(Duration::from_secs(10), door.accept()).await else {
        return Ok("425 Failed to establish connection.".into());
    };
    say(c, opening).await?;
    client.write_all(data).await?;
    client.shutdown().await?;
    Ok(done.into())
}

/// ProFTPD without an anonymous account.
async fn proftpd(mut c: Conn) -> io::Result<()> {
    let ip = c.get_ref().local_addr()?.ip();
    say(&mut c, &format!("220 ProFTPD 1.3.1 Server (Debian) [::ffff:{ip}]\r\n")).await?;
    loop {
        let (verb, arg) = command(&mut c).await?;
        let reply = match verb.as_str() {
            "USER" => format!("331 Password required for {arg}"),
            "PASS" => {
                sleep(Duration::from_millis(500)).await;
                "530 Login incorrect.".into()
            }
            "SYST" => "215 UNIX Type: L8".into(),
            "FEAT" => "211-Features:\r\n MDTM\r\n REST STREAM\r\n SIZE\r\n211 End".into(),
            "QUIT" => return say(&mut c, "221 Goodbye.\r\n").await,
            "CWD" | "LIST" | "NLST" | "PASV" | "EPSV" | "PORT" | "PWD" | "RETR" | "STOR" | "TYPE" => {
                "530 Please login with USER and PASS".into()
            }
            _ => format!("500 {verb} not understood"),
        };
        say(&mut c, &(reply + "\r\n")).await?;
    }
}

// ---------------------------------------------------------------------------------------------------------
// Web servers

/// The part of a request that the fake sites look at.
struct Request {
    /// Empty when the client did not speak HTTP at all.
    method: String,
    path: String,
    query: String,
    /// The `Host` header, port included.
    host: String,
    http11: bool,
    /// Hang up after answering.
    close: bool,
}

/// A header block and a body.
type Page = (String, String);

/// The machine's clock stands still, so the same question always gets the same answer.
const DATE: &str = "Sun, 20 May 2012 18:04:36 GMT";

/// Answer requests until the client is done. Like Apache, wait 20 seconds for the first one and 5 for the next.
async fn http(mut c: impl AsyncBufRead + AsyncWrite + Unpin, site: fn(&Request) -> Page) -> io::Result<()> {
    let mut patience = Duration::from_secs(20);
    while let Ok(request) = timeout(patience, read_request(&mut c)).await {
        patience = Duration::from_secs(5);
        let request = request?;
        let (head, body) = site(&request);
        let body = if request.method == "HEAD" { "" } else { &body };
        say(&mut c, &format!("{head}\r\n{body}")).await?;
        if request.close {
            break;
        }
    }
    c.shutdown().await
}

async fn read_request(c: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Request> {
    let mut first = line(c).await?;
    while first.is_empty() {
        first = line(c).await?;
    }
    let mut words = first.split(' ').chain(["", ""]);
    let (method, target, version) = (words.next(), words.next().unwrap_or(""), words.next().unwrap_or(""));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let http11 = version == "HTTP/1.1";
    let mut request = Request {
        method: method.unwrap_or("").into(),
        path: path.into(),
        query: query.into(),
        host: String::new(),
        http11,
        close: !http11,
    };
    if !version.starts_with("HTTP/1.") {
        request.method.clear();
        return Ok(request);
    }
    let mut body = 0;
    for _ in 0..100 {
        let header = line(c).await?;
        let Some((name, value)) = header.split_once(':') else { break };
        match name.to_ascii_lowercase().as_str() {
            "host" => request.host = value.trim().to_ascii_lowercase(),
            "connection" => request.close |= value.trim().eq_ignore_ascii_case("close"),
            "content-length" => body = value.trim().parse().unwrap_or(0),
            _ => {}
        }
    }
    // Whatever was posted is thrown away unread.
    tokio::io::copy(&mut c.take(body.min(1024 * 1024)), &mut tokio::io::sink()).await?;
    Ok(request)
}

/// Port 80: a small company site, a blog, and a second site for the name admin.demo.lab.
fn apache(r: &Request) -> Page {
    let file = |kind, body| apache_reply(r, "200 OK", kind, "", body);
    match r.method.as_str() {
        "GET" | "HEAD" | "POST" => {}
        "OPTIONS" => {
            let allow = "Allow: GET,POST,OPTIONS,HEAD\r\n";
            return apache_reply(r, "200 OK", "httpd/unix-directory", allow, "");
        }
        "" => {
            let text = "Your browser sent a request that this server could not understand.<br />";
            return apache_error(r, "400 Bad Request", text);
        }
        _ => {
            return apache_error(
                r,
                "405 Method Not Allowed",
                "The requested method is not allowed for this URL.",
            );
        }
    }
    if r.host.split(':').next() == Some("admin.demo.lab") {
        return phpmyadmin(r);
    }
    match r.path.as_str() {
        "/" | "/index.php" => php_page(
            r,
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Acme Widgets</title>\n\
             </head>\n<body>\n<h1>Acme Widgets</h1>\n<p>Handmade widgets since 1974. Read <a href=\"/blog/\">our \
             blog</a> or <a href=\"/login.php\">log in</a>.</p>\n<!-- TODO Dana: the database admin page moved to \
             http://admin.demo.lab/ - remove this before the launch -->\n</body>\n</html>\n",
        ),
        "/login.php" => {
            let failed =
                if r.method == "POST" { "<p class=\"error\">Wrong name or password.</p>\n" } else { "" };
            let form = format!(
                "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<title>Log in - Acme Widgets</title>\n</head>\n<body>\n\
                 <h1>Log in</h1>\n{failed}<form action=\"/login.php\" method=\"post\">\n\
                 <input type=\"text\" name=\"username\">\n<input type=\"password\" name=\"password\">\n\
                 <input type=\"submit\" value=\"Log in\">\n</form>\n</body>\n</html>\n"
            );
            php_page(r, &form)
        }
        "/robots.txt" => file("text/plain", "User-agent: *\nDisallow: /backup/\nDisallow: /login.php\n"),
        "/backup/" => file(
            "text/html;charset=ISO-8859-1",
            "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html>\n <head>\n  <title>Index of \
             /backup</title>\n </head>\n <body>\n<h1>Index of /backup</h1>\n<ul><li><a href=\"/\"> Parent \
             Directory</a></li>\n<li><a href=\"shop.sql\"> shop.sql</a></li>\n</ul>\n</body></html>\n",
        ),
        "/backup/shop.sql" => file(
            "application/sql",
            "-- MySQL dump 10.11\n--\n-- Host: localhost    Database: shop\n-- Server version\t5.0.51a-3ubuntu5\n\n\
             CREATE TABLE `orders` (`id` int, `customer` varchar(64), `widgets` int);\n",
        ),
        "/.git/HEAD" => file("", "ref: refs/heads/master\n"),
        "/.git/config" => file(
            "",
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n\
             [remote \"origin\"]\n\turl = http://git.demo.lab/acme/website.git\n\
             \tfetch = +refs/heads/*:refs/remotes/origin/*\n\
             [branch \"master\"]\n\tremote = origin\n\tmerge = refs/heads/master\n",
        ),
        folder @ ("/blog" | "/backup" | "/.git") => {
            let location = format!("Location: {}{folder}/\r\n", r.base());
            apache_reply(r, "301 Moved Permanently", "text/html; charset=iso-8859-1", &location, "")
        }
        "/.git/" | "/.htaccess" | "/.htpasswd" | "/server-status" => {
            apache_error(r, "403 Forbidden", "You don't have permission to access this resource.")
        }
        path => match path.strip_prefix("/blog/") {
            Some(path) => wordpress(r, path),
            None => apache_error(r, "404 Not Found", "The requested URL was not found on this server."),
        },
    }
}

impl Request {
    /// "http://10.0.0.1:20080", for redirects. Empty, so relative, when the client named no host.
    fn base(&self) -> String {
        if self.host.is_empty() { String::new() } else { format!("http://{}", self.host) }
    }
}

fn apache_reply(r: &Request, status: &str, kind: &str, extra: &str, body: &str) -> Page {
    let close = if r.close { "Connection: close\r\n" } else { "" };
    let kind = if kind.is_empty() { String::new() } else { format!("Content-Type: {kind}\r\n") };
    let length = body.len();
    let head = format!(
        "HTTP/1.1 {status}\r\nDate: {DATE}\r\nServer: Apache/2.4.49\r\n{extra}Content-Length: {length}\r\n{close}{kind}"
    );
    (head, body.into())
}

fn apache_error(r: &Request, status: &str, text: &str) -> Page {
    let name = status.split_once(' ').map_or(status, |(_, name)| name);
    let body = format!(
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>{status}</title>\n\
         </head><body>\n<h1>{name}</h1>\n<p>{text}</p>\n</body></html>\n"
    );
    apache_reply(r, status, "text/html; charset=iso-8859-1", "", &body)
}

/// A page made by PHP, which announces itself in a header.
fn php_page(r: &Request, body: &str) -> Page {
    php(r, "200 OK", "text/html; charset=UTF-8", "", body)
}

fn php(r: &Request, status: &str, kind: &str, extra: &str, body: &str) -> Page {
    apache_reply(r, status, kind, &format!("X-Powered-By: PHP/5.2.4\r\n{extra}"), body)
}

/// WordPress 4.7.0 under /blog/, with the old plugin Mail Masta 1.0.
fn wordpress(r: &Request, path: &str) -> Page {
    const JSON: &str = "application/json; charset=UTF-8";
    let html = |status, title: &str, body: &str| {
        let page = format!(
            "<!DOCTYPE html>\n<html lang=\"en-US\" class=\"no-js no-svg\">\n<head>\n<meta charset=\"UTF-8\">\n\
             <title>{title}</title>\n\
             <link rel=\"alternate\" type=\"application/rss+xml\" title=\"Acme Blog &raquo; Feed\" href=\"/blog/feed/\" />\n\
             <link rel='stylesheet' id='twentyseventeen-style-css'  \
             href='/blog/wp-content/themes/twentyseventeen/style.css?ver=4.7.0' type='text/css' media='all' />\n\
             <link rel='stylesheet' id='mm_frontend-css'  \
             href='/blog/wp-content/plugins/mail-masta/lib/css/mm_frontend.css?ver=4.7.0' type='text/css' media='all' />\n\
             <script type='text/javascript' src='/blog/wp-includes/js/jquery/jquery.js?ver=1.12.4'></script>\n\
             <link rel='https://api.w.org/' href='/blog/wp-json/' />\n\
             <link rel=\"EditURI\" type=\"application/rsd+xml\" title=\"RSD\" href=\"/blog/xmlrpc.php?rsd\" />\n\
             <meta name=\"generator\" content=\"WordPress 4.7.0\" />\n</head>\n<body class=\"blog\">\n{body}\n\
             <a href=\"https://wordpress.org/\">Proudly powered by WordPress</a>\n</body>\n</html>\n"
        );
        let link = "Link: </blog/wp-json/>; rel=\"https://api.w.org/\"\r\n";
        php(r, status, "text/html; charset=UTF-8", link, &page)
    };
    let redirect = |status, to: &str| {
        let location = format!("Location: {}/blog/{to}\r\n", r.base());
        php(r, status, "text/html; charset=UTF-8", &location, "")
    };
    match path {
        "" | "index.php" if r.query == "author=1" => redirect("301 Moved Permanently", "author/admin/"),
        "" | "index.php" => html(
            "200 OK",
            "Acme Blog &#8211; Just another WordPress site",
            "<article><h2>Hello world!</h2>\n<p>Welcome to WordPress. This is your first post.</p>\n\
             <a href=\"/blog/author/admin/\">admin</a></article>",
        ),
        "author/admin/" => html("200 OK", "admin &#8211; Acme Blog", "<h1>Author: admin</h1>"),
        "wp-admin/" => redirect("302 Found", "wp-login.php?redirect_to=%2Fblog%2Fwp-admin%2F&reauth=1"),
        "wp-login.php" => html(
            "200 OK",
            "Acme Blog &lsaquo; Log In",
            "<form name=\"loginform\" id=\"loginform\" action=\"/blog/wp-login.php\" method=\"post\">\n\
             <input type=\"text\" name=\"log\" id=\"user_login\">\n<input type=\"password\" name=\"pwd\" id=\"user_pass\">\n\
             <input type=\"submit\" name=\"wp-submit\" value=\"Log In\">\n</form>",
        ),
        "xmlrpc.php" => php(
            r,
            "405 Method Not Allowed",
            "text/plain",
            "Allow: POST\r\n",
            "XML-RPC server accepts POST requests only.",
        ),
        "feed/" => php(
            r,
            "200 OK",
            "application/rss+xml; charset=UTF-8",
            "",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><rss version=\"2.0\">\n<channel>\n\t<title>Acme Blog</title>\n\
             \t<generator>https://wordpress.org/?v=4.7.0</generator>\n</channel>\n</rss>\n",
        ),
        "wp-json/" => php(
            r,
            "200 OK",
            JSON,
            "",
            "{\"name\":\"Acme Blog\",\"description\":\"Just another WordPress site\",\"url\":\"\\/blog\",\
             \"namespaces\":[\"oembed\\/1.0\",\"wp\\/v2\"]}",
        ),
        "wp-json/wp/v2/users" | "wp-json/wp/v2/users/" => php(
            r,
            "200 OK",
            JSON,
            "",
            "[{\"id\":1,\"name\":\"admin\",\"url\":\"\",\"description\":\"\",\"link\":\"\\/blog\\/author\\/admin\\/\",\
             \"slug\":\"admin\"}]",
        ),
        "readme.html" => apache_reply(
            r,
            "200 OK",
            "text/html",
            "",
            "<!DOCTYPE html>\n<html>\n<head>\n<title>WordPress &rsaquo; ReadMe</title>\n</head>\n<body>\n\
             <h1 id=\"logo\">WordPress<br /> Version 4.7.0</h1>\n</body>\n</html>\n",
        ),
        "wp-content/plugins/mail-masta/readme.txt" => apache_reply(
            r,
            "200 OK",
            "text/plain",
            "",
            "=== Mail Masta ===\nTags: email, newsletter, campaign\nRequires at least: 3.0\nTested up to: 4.5\n\
             Stable tag: 1.0\n\nSend newsletters from your own WordPress site.\n",
        ),
        "wp-content/themes/twentyseventeen/style.css" => {
            apache_reply(r, "200 OK", "text/css", "", "/*\nTheme Name: Twenty Seventeen\nVersion: 1.0\n*/\n")
        }
        _ => html(
            "404 Not Found",
            "Page not found &#8211; Acme Blog",
            "<h1>Oops! That page can&rsquo;t be found.</h1>",
        ),
    }
}

/// The login page of phpMyAdmin 4.8.1, on its own virtual host.
fn phpmyadmin(r: &Request) -> Page {
    match r.path.as_str() {
        "/" | "/index.php" => php(
            r,
            "200 OK",
            "text/html; charset=utf-8",
            "X-Frame-Options: DENY\r\nSet-Cookie: pma_lang=en; path=/; HttpOnly\r\n",
            "<!DOCTYPE HTML>\n<html lang='en' dir='ltr'>\n<head>\n    <meta charset=\"utf-8\" />\n    \
             <meta name=\"robots\" content=\"noindex,nofollow\" />\n    \
             <link rel=\"stylesheet\" type=\"text/css\" href=\"phpmyadmin.css.php?nocache=6171264829ltr&amp;server=1\" />\n    \
             <title>phpMyAdmin</title>\n    \
             <script data-cfasync=\"false\" type=\"text/javascript\" src=\"js/vendor/jquery/jquery.min.js?v=4.8.1\"></script>\n\
             <script data-cfasync=\"false\" type=\"text/javascript\">\n// <![CDATA[\nPMA_commonParams.setAll({server:\"1\",\
             lang:\"en\",PMA_VERSION:\"4.8.1\",auth_type:\"cookie\"});\n// ]]>\n</script>\n</head>\n<body id='loginform'>\n\
             <h1>Welcome to <bdo dir=\"ltr\" lang=\"en\">phpMyAdmin</bdo></h1>\n\
             <form method=\"post\" id=\"login_form\" action=\"index.php\" name=\"login_form\">\n\
             <input type=\"text\" name=\"pma_username\" id=\"input_username\" />\n\
             <input type=\"password\" name=\"pma_password\" id=\"input_password\" />\n\
             <input value=\"Go\" type=\"submit\" id=\"input_go\" />\n</form>\n</body>\n</html>\n",
        ),
        "/README" => apache_reply(
            r,
            "200 OK",
            "",
            "",
            "phpMyAdmin - Readme\n===================\n\nVersion 4.8.1\n\nA web interface for MySQL and MariaDB.\n",
        ),
        "/robots.txt" => apache_reply(r, "200 OK", "text/plain", "", "User-agent: *\nDisallow: /\n"),
        _ => apache_error(r, "404 Not Found", "The requested URL was not found on this server."),
    }
}

/// Apache Tomcat 9.0.30: the welcome page, a locked manager, and a version on every error page.
fn tomcat(r: &Request) -> Page {
    let close = if r.close { "Connection: close\r\n" } else { "" };
    let reply = |status: u16, extra: &str, kind: &str, body: String| {
        let length = body.len();
        let head = format!(
            "HTTP/1.1 {status} \r\n{extra}Content-Type: {kind}\r\nContent-Length: {length}\r\nDate: {DATE}\r\n{close}"
        );
        (head, body)
    };
    let error = |status: u16, name: &str, message: &str, description: &str| {
        let body = format!(
            "<!doctype html><html lang=\"en\"><head><title>HTTP Status {status} \u{2013} {name}</title>\
             <style type=\"text/css\">body {{font-family:Tahoma,Arial,sans-serif;}} h1, h2, h3, b {{color:white;\
             background-color:#525D76;}} h1 {{font-size:22px;}} h2 {{font-size:16px;}} h3 {{font-size:14px;}} \
             p {{font-size:12px;}} a {{color:black;}} .line {{height:1px;background-color:#525D76;border:none;}}\
             </style></head><body><h1>HTTP Status {status} \u{2013} {name}</h1><hr class=\"line\" />\
             <p><b>Type</b> Status Report</p><p><b>Message</b> {message}</p><p><b>Description</b> {description}</p>\
             <hr class=\"line\" /><h3>Apache Tomcat/9.0.30</h3></body></html>"
        );
        let length = body.len();
        let head = format!(
            "HTTP/1.1 {status} \r\nContent-Type: text/html;charset=utf-8\r\nContent-Language: en\r\n\
             Content-Length: {length}\r\nDate: {DATE}\r\n{close}"
        );
        (head, body)
    };
    match (r.method.as_str(), r.path.as_str()) {
        ("", _) => error(400, "Bad Request", "Invalid request", "The server cannot process the request."),
        ("OPTIONS", _) => reply(200, "Allow: GET, HEAD, POST, OPTIONS\r\n", "text/html", String::new()),
        ("GET" | "HEAD" | "POST", "/" | "/index.jsp") => {
            let page = "\n\n\n<!DOCTYPE html>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"UTF-8\" />\n        \
                        <title>Apache Tomcat/9.0.30</title>\n        \
                        <link href=\"favicon.ico\" rel=\"icon\" type=\"image/x-icon\" />\n    </head>\n    <body>\n        \
                        <h1>Apache Tomcat/9.0.30</h1>\n        <h2>If you're seeing this, you've successfully installed \
                        Tomcat. Congratulations!</h2>\n        <a href=\"/manager/html\">Manager App</a>\n        \
                        <a href=\"/docs/\">Documentation</a>\n        <a href=\"/examples/\">Examples</a>\n    \
                        </body>\n</html>\n";
            // Tomcat does not know the length of this page in advance, so it is sent in chunks.
            let (chunked, body) = if r.http11 {
                ("Transfer-Encoding: chunked\r\n", format!("{:x}\r\n{page}\r\n0\r\n\r\n", page.len()))
            } else {
                ("", page.into())
            };
            let head = format!(
                "HTTP/1.1 200 \r\nContent-Type: text/html;charset=UTF-8\r\n{chunked}Date: {DATE}\r\n{close}"
            );
            (head, body)
        }
        ("GET" | "HEAD" | "POST", path) => {
            let manager = ["/manager/", "/host-manager/"].iter().position(|app| path.starts_with(app));
            match (manager, path) {
                (Some(app), _) => {
                    let realm = ["Tomcat Manager Application", "Tomcat Host Manager Application"][app];
                    let page = "<!DOCTYPE html>\n<html>\n <head>\n  <title>401 Unauthorized</title>\n </head>\n <body>\n   \
                                <h1>401 Unauthorized</h1>\n   <p>\n    You are not authorized to view this page. If you have \
                                not changed\n    any configuration files, please examine the file\n    \
                                <tt>conf/tomcat-users.xml</tt> in your installation.\n   </p>\n </body>\n</html>\n";
                    let ask = format!("Cache-Control: private\r\nWWW-Authenticate: Basic realm=\"{realm}\"\r\n");
                    reply(401, &ask, "text/html;charset=ISO-8859-1", page.into())
                }
                (None, "/docs/") => reply(
                    200,
                    "",
                    "text/html",
                    "<!DOCTYPE html><html><head><title>Apache Tomcat 9 (9.0.30) - Documentation Index</title></head></html>\n"
                        .into(),
                ),
                (None, "/examples/") => reply(
                    200,
                    "",
                    "text/html",
                    "<!DOCTYPE html><html><head><title>Apache Tomcat Examples</title></head></html>\n".into(),
                ),
                _ => {
                    let safe = path.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('/', "&#47;");
                    let description = "The origin server did not find a current representation for the target resource \
                                       or is not willing to disclose that one exists.";
                    error(404, "Not Found", &safe, description)
                }
            }
        }
        _ => {
            let description = "The method received in the request-line is known by the origin server but not supported \
                               by the target resource.";
            error(405, "Method Not Allowed", "This method is not supported by this URL", description)
        }
    }
}

/// Grafana 8.3.0: everything leads to the login page, only the health check answers strangers.
fn grafana(r: &Request) -> Page {
    let version = if r.http11 { "1.1" } else { "1.0" };
    let close = if r.http11 && r.close { "Connection: close\r\n" } else { "" };
    let reply = |status, kind, extra: &str, body: &str| {
        let head = format!(
            "HTTP/{version} {status}\r\nCache-Control: no-cache\r\nContent-Type: {kind}\r\nExpires: -1\r\n{extra}\
             X-Content-Type-Options: nosniff\r\nX-Frame-Options: deny\r\nX-Xss-Protection: 1; mode=block\r\n\
             Date: {DATE}\r\nContent-Length: {}\r\n{close}",
            body.len()
        );
        (head, body.to_string())
    };
    let json = "application/json; charset=UTF-8";
    let html = "text/html; charset=UTF-8";
    let page = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"/><meta http-equiv=\"X-UA-Compatible\" \
                content=\"IE=edge,chrome=1\"/><meta name=\"viewport\" content=\"width=device-width\"/><meta \
                name=\"theme-color\" content=\"#000\"/><title>Grafana</title><base href=\"/\"/></head>\
                <body class=\"theme-dark app-grafana\"><div id=\"reactRoot\"></div>\n<script>\n  \
                window.grafanaBootData = {\n    user: {\"isSignedIn\":false,\"orgRole\":\"\"},\n    \
                settings: {\"appSubUrl\":\"\",\"buildInfo\":{\"buildstamp\":1637859096,\"commit\":\"914fcedb72\",\
                \"edition\":\"Open Source\",\"env\":\"production\",\"version\":\"8.3.0\"}},\n    navTree: []\n  };\n\
                </script></body></html>\n";
    match r.path.as_str() {
        _ if r.method.is_empty() => {
            let head = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n";
            (head.into(), "400 Bad Request".into())
        }
        "/" => {
            let extra = "Location: /login\r\nPragma: no-cache\r\n\
                         Set-Cookie: redirect_to=%2F; Path=/; HttpOnly; SameSite=Lax\r\n";
            reply("302 Found", "text/html; charset=utf-8", extra, "<a href=\"/login\">Found</a>.\n\n")
        }
        "/login" => reply("200 OK", html, "Pragma: no-cache\r\n", page),
        "/api/health" => reply(
            "200 OK",
            json,
            "",
            "{\n  \"commit\": \"914fcedb72\",\n  \"database\": \"ok\",\n  \"version\": \"8.3.0\"\n}",
        ),
        "/robots.txt" => reply("200 OK", "text/plain; charset=utf-8", "", "User-agent: *\nDisallow: /\n"),
        path if path.starts_with("/api/") => {
            reply("401 Unauthorized", json, "", "{\"message\":\"Unauthorized\"}")
        }
        _ => reply("404 Not Found", html, "Pragma: no-cache\r\n", page),
    }
}

/// Somebody's Flask project, left running with Python's development server.
fn werkzeug(r: &Request) -> Page {
    let (status, body) = match r.path.as_str() {
        _ if r.method.is_empty() => {
            ("400 BAD REQUEST", "<title>400 Bad Request</title>\n<h1>Bad Request</h1>\n")
        }
        "/" => (
            "200 OK",
            "<!doctype html>\n<title>Dev server</title>\n<h1>It works on my machine</h1>\n<p>Do not use in production.</p>\n",
        ),
        _ => (
            "404 NOT FOUND",
            "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<title>404 Not Found</title>\n<h1>Not Found</h1>\n\
             <p>The requested URL was not found on the server.  If you entered the URL manually please check your \
             spelling and try again.</p>\n",
        ),
    };
    let head = format!(
        "HTTP/1.0 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Server: Werkzeug/0.14.1 Python/2.7.15\r\nDate: {DATE}\r\n",
        body.len()
    );
    (head, body.into())
}

/// Says 200 to every path, which fools scanners that only look at the status code.
fn yes_to_everything(r: &Request) -> Page {
    let body = "<!DOCTYPE html>\n<html>\n<head><title>Acme Portal</title></head>\n<body><div id=\"app\">Loading...</div>\
                <script src=\"/static/app.js\"></script></body>\n</html>\n";
    let close = if r.close { "Connection: close\r\n" } else { "" };
    let head = format!(
        "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nDate: {DATE}\r\nContent-Type: text/html\r\n\
         Content-Length: {}\r\n{close}",
        body.len()
    );
    (head, body.into())
}

/// A server for TLS 1.0 to 1.2 with a self-signed certificate for demo.lab and intranet.demo.lab.
static TLS: LazyLock<SslContext> = LazyLock::new(|| tls_server().expect("a new certificate"));

fn tls_server() -> Result<SslContext, ErrorStack> {
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut name = X509Name::builder()?;
    name.append_entry_by_text("O", "Acme Widgets")?;
    name.append_entry_by_text("CN", "demo.lab")?;
    let name = name.build();
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    cert.set_serial_number(&*BigNum::from_u32(1974)?.to_asn1_integer()?)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_not_before(&*Asn1Time::days_from_now(0)?)?;
    cert.set_not_after(&*Asn1Time::days_from_now(3650)?)?;
    cert.set_pubkey(&key)?;
    let names = SubjectAlternativeName::new()
        .dns("demo.lab")
        .dns("intranet.demo.lab")
        .build(&cert.x509v3_context(None, None))?;
    cert.append_extension(names)?;
    cert.sign(&key, MessageDigest::sha256())?;

    let mut tls = SslContext::builder(SslMethod::tls_server())?;
    tls.set_certificate(&cert.build())?;
    tls.set_private_key(&key)?;
    tls.set_min_proto_version(Some(SslVersion::TLS1))?;
    tls.set_max_proto_version(Some(SslVersion::TLS1_2))?;
    tls.set_cipher_list("DEFAULT:@SECLEVEL=0")?;
    Ok(tls.build())
}

async fn accept_tls(c: Conn) -> io::Result<BufReader<SslStream<Conn>>> {
    let mut tls = SslStream::new(Ssl::new(&TLS)?, c)?;
    Pin::new(&mut tls).accept().await.map_err(io::Error::other)?;
    Ok(BufReader::new(tls))
}

// ---------------------------------------------------------------------------------------------------------
// DNS

/// BIND 9.4.2, in charge of the zone demo.lab, which it hands over in full to anyone who asks (AXFR).
fn bind9(query: &[u8], ip: IpAddr, tcp: bool) -> Option<Vec<u8>> {
    const NS: u16 = 2;
    const CNAME: u16 = 5;
    const SOA: u16 = 6;
    const PTR: u16 = 12;
    const MX: u16 = 15;
    const TXT: u16 = 16;
    const AXFR: u16 = 252;
    const ANY: u16 = 255;
    let (header, rest) = query.split_first_chunk::<12>()?;
    let [id1, id2, flags, ..] = *header;
    if flags & 0x80 != 0 {
        return None; // An answer, not a question.
    }
    if flags & 0x78 != 0 {
        return Some(vec![id1, id2, 0x80 | flags & 0x79, 4, 0, 0, 0, 0, 0, 0, 0, 0]); // Not implemented.
    }
    let (name, end) = read_dns_name(rest)?;
    let (&[kind1, kind2, class1, class2], after) = end.split_first_chunk::<4>()?;
    let (kind, class) = (u16::from_be_bytes([kind1, kind2]), u16::from_be_bytes([class1, class2]));
    let question = &rest[..rest.len() - after.len()];

    let soa = [
        dns_name("ns1.demo.lab"),
        dns_name("root.demo.lab"),
        [2012052001_u32, 604800, 86400, 2419200, 604800].map(u32::to_be_bytes).concat(),
    ]
    .concat();
    let (address, octets) = match ip {
        IpAddr::V4(ip) => (1, ip.octets().to_vec()),
        IpAddr::V6(ip) => (28, ip.octets().to_vec()),
    };
    let mut zone = vec![
        ("demo.lab", SOA, soa.clone()),
        ("www.demo.lab", CNAME, dns_name("demo.lab")),
        ("demo.lab", NS, dns_name("ns1.demo.lab")),
        ("demo.lab", MX, [vec![0, 10], dns_name("mail.demo.lab")].concat()),
        ("demo.lab", TXT, b"\x0ev=spf1 mx -all".to_vec()),
    ];
    for host in
        ["demo.lab", "admin.demo.lab", "git.demo.lab", "intranet.demo.lab", "mail.demo.lab", "ns1.demo.lab"]
    {
        zone.push((host, address, octets.clone()));
    }
    let record = |owner: &str, kind: u16, data: &[u8]| {
        // A name that was already in the question is written as a pointer to it.
        let owner = if owner == name { vec![0xc0, 12] } else { dns_name(owner) };
        let ttl: u32 = if class == 1 { 604800 } else { 0 };
        let length = (data.len() as u16).to_be_bytes();
        [&owner[..], &kind.to_be_bytes(), &class.to_be_bytes(), &ttl.to_be_bytes(), &length, data].concat()
    };

    const BAD_FORMAT: u8 = 1;
    const NO_SUCH_NAME: u8 = 3;
    const REFUSED: u8 = 5;
    let (mut answers, mut authority, mut code) = (vec![], vec![], 0);
    let ours = name == "demo.lab" || name.ends_with(".demo.lab");
    if class == 3 && kind == TXT && name == "version.bind" {
        answers.push(record(&name, TXT, b"\x059.4.2"));
        authority.push(record(&name, NS, &[0xc0, 12]));
    } else if class == 1 && kind == PTR && name == reverse_name(ip) {
        answers.push(record(&name, PTR, &dns_name("ns1.demo.lab")));
    } else if class != 1 || !ours {
        code = REFUSED;
    } else if kind == AXFR && name == "demo.lab" {
        if tcp {
            answers.extend(zone.iter().map(|(owner, kind, data)| record(owner, *kind, data)));
            answers.push(record("demo.lab", SOA, &soa));
        } else {
            code = BAD_FORMAT;
        }
    } else {
        for (owner, have, data) in &zone {
            // An alias comes together with what it leads to.
            let behind_alias = name == "www.demo.lab" && *owner == "demo.lab" && *have == kind;
            if behind_alias || *owner == name && ([kind, CNAME].contains(have) || kind == ANY) {
                answers.push(record(owner, *have, data));
            }
        }
        if !zone.iter().any(|(owner, ..)| *owner == name) {
            code = NO_SUCH_NAME;
        }
        if answers.is_empty() {
            authority.push(record("demo.lab", SOA, &soa));
        }
    }
    let authoritative = if code == REFUSED { 0 } else { 4 };
    let mut out = vec![id1, id2, 0x80 | authoritative | flags & 1, code, 0, 1];
    out.extend([0, answers.len() as u8, 0, authority.len() as u8, 0, 0]);
    out.extend(question);
    out.extend(answers.concat());
    out.extend(authority.concat());
    Some(out)
}

/// Over TCP every message is preceded by its length.
async fn dns_over_tcp(mut c: Conn, ip: IpAddr) -> io::Result<()> {
    loop {
        let mut query = vec![0; c.read_u16().await?.into()];
        c.read_exact(&mut query).await?;
        let Some(reply) = bind9(&query, ip, true) else { return Ok(()) };
        c.write_all(&[&(reply.len() as u16).to_be_bytes(), &reply[..]].concat()).await?;
    }
}

/// "demo.lab" is written as "\x04demo\x03lab\0".
fn dns_name(name: &str) -> Vec<u8> {
    let labels = name.split('.').map(|label| [&[label.len() as u8], label.as_bytes()].concat());
    labels.chain([vec![0]]).collect::<Vec<_>>().concat()
}

/// A name in lower case, and what follows it.
fn read_dns_name(mut data: &[u8]) -> Option<(String, &[u8])> {
    let mut labels = vec![];
    loop {
        let (&length, rest) = data.split_first()?;
        if length == 0 {
            return Some((labels.join("."), rest));
        }
        let (label, rest) = rest.split_at_checked(length.into())?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        data = rest;
    }
}

/// 127.0.0.1 is looked up as "1.0.0.127.in-addr.arpa".
fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            ip.octets().iter().rev().map(|b| format!("{b}.")).collect::<String>() + "in-addr.arpa"
        }
        IpAddr::V6(ip) => {
            let nibbles = ip.octets().into_iter().rev().map(|b| format!("{:x}.{:x}.", b & 15, b >> 4));
            nibbles.collect::<String>() + "ip6.arpa"
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Sun RPC: the port mapper and the NFS mount daemon

/// Answer one RPC call to a program that exists in the given versions. `run` gets the procedure number and
/// its arguments, and returns `None` for a procedure that does not exist.
fn rpc(
    call: &[u8],
    program: u32,
    versions: [u32; 2],
    run: impl Fn(u32, &[u32]) -> Option<Vec<u32>>,
) -> Option<Vec<u8>> {
    let words: Vec<u32> = call.as_chunks::<4>().0.iter().map(|w| u32::from_be_bytes(*w)).collect();
    // Message id, "call", RPC version 2, what to run, then credentials and a verifier of any length.
    let [id, 0, 2, wanted, version, procedure, _, credentials, rest @ ..] = &words[..] else { return None };
    let [_, verifier, rest @ ..] = rest.get(credentials.div_ceil(4) as usize..)? else { return None };
    let arguments = rest.get(verifier.div_ceil(4) as usize..)?;

    let mut reply = vec![*id, 1, 0, 0, 0]; // "Reply", accepted, with an empty verifier.
    if *wanted != program {
        reply.push(1);
    } else if !(versions[0]..=versions[1]).contains(version) {
        reply.push(2);
        reply.extend(versions);
    } else if let Some(result) = run(*procedure, arguments) {
        reply.push(0);
        reply.extend(result);
    } else {
        reply.push(3);
    }
    Some(reply.into_iter().flat_map(u32::to_be_bytes).collect())
}

/// Over TCP every message is preceded by its length, with the top bit set on the last part of it.
async fn rpc_over_tcp(mut c: Conn, answer: impl Fn(&[u8]) -> Option<Vec<u8>>) -> io::Result<()> {
    loop {
        let size = c.read_u32().await? & 0x7fff_ffff;
        if size > 4096 {
            return Ok(());
        }
        let mut call = vec![0; size as usize];
        c.read_exact(&mut call).await?;
        let Some(reply) = answer(&call) else { return Ok(()) };
        c.write_all(&[&(0x8000_0000 | reply.len() as u32).to_be_bytes(), &reply[..]].concat()).await?;
    }
}

/// portmap knows on which TCP and UDP port the other RPC services listen: here only mountd.
fn portmap(call: &[u8], mountd: [u16; 2]) -> Option<Vec<u8>> {
    let mut services = vec![[100000, 2, 6, 111], [100000, 2, 17, 111]];
    for version in 1..=3 {
        services.push([100005, version, 6, mountd[0].into()]);
        services.push([100005, version, 17, mountd[1].into()]);
    }
    rpc(call, 100000, [2, 2], |procedure, arguments| match (procedure, arguments) {
        (0, _) => Some(vec![]),
        // Which port is this program on?
        (3, [program, _, protocol, ..]) => {
            let found = services.iter().find(|[p, _, proto, _]| (p, proto) == (program, protocol));
            Some(vec![found.map_or(0, |[.., port]| *port)])
        }
        // List everything.
        (4, _) => Some(services.iter().flat_map(|s| [&[1], &s[..]].concat()).chain([0]).collect()),
        _ => None,
    })
}

/// mountd lists one shared folder, open to everybody. There is nothing behind it to mount.
fn mountd(call: &[u8]) -> Option<Vec<u8>> {
    rpc(call, 100005, [1, 3], |procedure, _| match procedure {
        0 => Some(vec![]),
        1 => Some(vec![13]), // Mount: permission denied.
        2 => Some(vec![0]),  // Who has something mounted: nobody.
        5 => Some([vec![1], xdr("/home"), vec![1], xdr("*"), vec![0, 0]].concat()),
        _ => None,
    })
}

/// A string as RPC sends it: the length, then the text in whole 4-byte words.
fn xdr(text: &str) -> Vec<u32> {
    let word = |part: &[u8]| part.iter().chain(&[0; 3]).take(4).fold(0, |word, b| word << 8 | u32::from(*b));
    [text.len() as u32].into_iter().chain(text.as_bytes().chunks(4).map(word)).collect()
}

// ---------------------------------------------------------------------------------------------------------
// Windows file sharing

/// Samba 3.0.20 on ports 139 and 445. It speaks only SMB1, so it hangs up on an SMB2 greeting.
async fn samba(mut c: Conn) -> io::Result<()> {
    loop {
        let head = c.read_u32().await?;
        let mut packet = vec![0; (head & 0x1_ffff) as usize];
        c.read_exact(&mut packet).await?;
        match head >> 24 {
            0x81 => c.write_all(b"\x82\0\0\0").await?, // Port 139 starts with a call by name. Any name will do.
            0x85 => {}                                 // Keep-alive.
            _ => {
                let Some(reply) = smb1(&packet) else { return Ok(()) };
                c.write_all(&[&(reply.len() as u32).to_be_bytes(), &reply[..]].concat()).await?;
            }
        }
    }
}

/// Answer one SMB1 message. An empty (anonymous) login works, but opens no door behind it.
fn smb1(packet: &[u8]) -> Option<Vec<u8>> {
    const ACCESS_DENIED: u32 = 0xc000_0022;
    const LOGON_FAILURE: u32 = 0xc000_006d;
    let (header, body) = packet.split_first_chunk::<32>()?;
    if !header.starts_with(b"\xffSMB") {
        return None;
    }
    let (command, flags) = (header[4], u16::from_le_bytes([header[10], header[11]]));
    let (&count, body) = body.split_first()?;
    let (asked, data) = body.split_at_checked(usize::from(count) * 2)?;
    let data = data.get(2..)?;

    let (mut status, mut words, mut reply) = (0, vec![], vec![]);
    match command {
        0x72 => (words, reply) = smb1_negotiate(data, flags & 0x0800 != 0),
        0x73 => {
            let login = match (count, asked) {
                // Since Windows 2000: messages of the NTLM protocol, wrapped in SPNEGO.
                (12, _) => spnego_login(data),
                // Before: password hashes, whose lengths are 0 or 1 for an empty login.
                (13, [.., 0 | 1, 0, 0 | 1, 0, _, _, _, _, _, _, _, _]) => Some((0, vec![])),
                _ => None,
            };
            if let Some((state, token)) = login {
                status = state;
                words = vec![0xff, 0, 0, 0, u8::from(state == 0), 0]; // No second command; logged in as guest.
                if count == 12 {
                    words.extend((token.len() as u16).to_le_bytes());
                }
                reply = token;
                let unicode = flags & 0x8000 != 0;
                if unicode && (32 + 1 + words.len() + 2 + reply.len()) % 2 == 1 {
                    reply.push(0); // UTF-16 text starts at an even position.
                }
                for text in ["Unix\0", "Samba 3.0.20-Debian\0", "WORKGROUP\0"] {
                    reply.extend(if unicode { utf16(text) } else { text.into() });
                }
            } else {
                status = LOGON_FAILURE;
            }
        }
        0x74 => words = vec![0xff, 0, 0, 0], // Goodbye.
        _ => status = ACCESS_DENIED,
    }

    let mut out = header.to_vec(); // The answer repeats the client's own numbers.
    out[5..9].copy_from_slice(&status.to_le_bytes());
    out[9] = 0x80 | header[9] & 8;
    out[10..12].copy_from_slice(&(0x4001 | flags & 0x8800).to_le_bytes());
    out[14..22].fill(0);
    if command == 0x73 {
        out[28] = 100; // The number of the new session.
    }
    out.push((words.len() / 2) as u8);
    out.extend(words);
    out.extend((reply.len() as u16).to_le_bytes());
    out.extend(reply);
    Some(out)
}

/// The server's half of the greeting: which protocol version, what it can do, and who it is.
fn smb1_negotiate(dialects: &[u8], extended: bool) -> (Vec<u8>, Vec<u8>) {
    let offers: Vec<&[u8]> = dialects.split(|b| *b == 0).collect();
    let wanted: [&[u8]; 2] = [b"\x02NT LANMAN 1.0", b"\x02NT LM 0.12"];
    let Some(choice) = wanted.iter().find_map(|name| offers.iter().position(|offer| offer == name)) else {
        return (vec![0xff, 0xff], vec![]);
    };
    let capabilities: u32 = if extended { 0x8080_f3fd } else { 0x0080_f3fd };
    let time: u64 = 129_820_106_760_000_000; // The same moment as DATE.
    let words = [
        &(choice as u16).to_le_bytes()[..],
        &[3],                     // Logins per user, with encrypted passwords.
        &50_u16.to_le_bytes(),    // Requests at once
        &1_u16.to_le_bytes(),     // Connections
        &16644_u32.to_le_bytes(), // Largest message
        &65536_u32.to_le_bytes(), // Largest raw block
        &4711_u32.to_le_bytes(),  // Session key
        &capabilities.to_le_bytes(),
        &time.to_le_bytes(),
        &240_u16.to_le_bytes(),          // Minutes behind UTC
        &[if extended { 0 } else { 8 }], // Length of the challenge
    ];
    let data = if extended {
        let mechanisms = asn1(0xa0, &[&asn1(0x30, &[NTLMSSP])]);
        let hint = asn1(0xa3, &[&asn1(0x30, &[&asn1(0xa0, &[&asn1(0x1b, &[b"NONE"])])])]);
        let offer = asn1(0xa0, &[&asn1(0x30, &[&mechanisms, &hint])]);
        [b"metasploitable\0\0".to_vec(), asn1(0x60, &[b"\x06\x06\x2b\x06\x01\x05\x05\x02", &offer])].concat()
    } else {
        [CHALLENGE.to_vec(), utf16("WORKGROUP\0")].concat()
    };
    (words.concat(), data)
}

/// The name of the NTLM login protocol (object identifier 1.3.6.1.4.1.311.2.2.10).
const NTLMSSP: &[u8] = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a";
/// Passwords are hashed together with this, in theory a random number.
const CHALLENGE: &[u8; 8] = b"8 bytes!";

/// One step of an NTLM login: the status and the answer, or `None` when it is refused.
fn spnego_login(token: &[u8]) -> Option<(u32, Vec<u8>)> {
    const MORE_PROCESSING_REQUIRED: u32 = 0xc000_0016;
    if !matches!(token, [0x60 | 0xa1, ..]) {
        return None; // Samba this old does not take NTLM without its SPNEGO wrapping.
    }
    let start = memmem::find(token, b"NTLMSSP\0")?;
    let message = &token[start + 8..];
    match message.first()? {
        1 => {
            let name = utf16("METASPLOITABLE");
            let details = [(2_u16, "METASPLOITABLE"), (1, "METASPLOITABLE"), (4, "localdomain")];
            let mut info = vec![];
            for (kind, text) in details.into_iter().chain([(3, "metasploitable.localdomain"), (0, "")]) {
                info.extend(kind.to_le_bytes());
                info.extend((text.len() as u16 * 2).to_le_bytes());
                info.extend(utf16(text));
            }
            let pointer = |data: &[u8], offset: usize| {
                let length = (data.len() as u16).to_le_bytes();
                [&length[..], &length, &(offset as u32).to_le_bytes()].concat()
            };
            let challenge = [
                &b"NTLMSSP\0\x02\0\0\0"[..],
                &pointer(&name, 48),
                &0x608a_8215_u32.to_le_bytes(),
                CHALLENGE,
                &[0; 8],
                &pointer(&info, 48 + name.len()),
                &name,
                &info,
            ]
            .concat();
            let parts = [
                asn1(0xa0, &[b"\x0a\x01\x01"]), // Not finished yet.
                asn1(0xa1, &[NTLMSSP]),
                asn1(0xa2, &[&asn1(0x04, &[&challenge])]),
            ];
            Some((MORE_PROCESSING_REQUIRED, asn1(0xa1, &[&asn1(0x30, &[&parts.concat()])])))
        }
        // The answer to the challenge. The length of the user's name must be zero.
        3 if message.get(28..30)? == [0, 0] => Some((0, b"\xa1\x07\x30\x05\xa0\x03\x0a\x01\0".to_vec())),
        _ => None,
    }
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Samba's name service, asked for all the names it goes by (NetBIOS node status).
fn nmbd(query: &[u8]) -> Option<Vec<u8>> {
    let (header, question) = query.split_first_chunk::<12>()?;
    let question = question.get(..38)?; // A name of 34 bytes, type, class.
    if header[2] & 0x80 != 0 || question[34..36] != [0, 0x21] {
        return None;
    }
    let mut names = vec![7];
    for (name, kind, group) in [
        ("METASPLOITABLE", 0x00, false),
        ("METASPLOITABLE", 0x03, false),
        ("METASPLOITABLE", 0x20, false),
        ("\x01\x02__MSBROWSE__\x02", 0x01, true),
        ("WORKGROUP", 0x00, true),
        ("WORKGROUP", 0x1d, false),
        ("WORKGROUP", 0x1e, true),
    ] {
        names.extend(format!("{name:<15}").bytes());
        names.extend([kind, if group { 0x84 } else { 0x04 }, 0]);
    }
    names.extend([0; 46]); // A MAC address, which Samba leaves empty, and statistics.
    let mut out = vec![header[0], header[1], 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    out.extend(question);
    out.extend([0, 0, 0, 0, 0, names.len() as u8]);
    out.extend(names);
    Some(out)
}

// ---------------------------------------------------------------------------------------------------------
// ASN.1, which SNMP and Windows logins are written in, and the last two UDP services

/// One element: a tag, the length, and the contents, given in parts.
fn asn1(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let contents = contents.concat();
    let length = match contents.len() {
        short @ 0..=127 => vec![short as u8],
        long => vec![0x82, (long >> 8) as u8, long as u8],
    };
    [vec![tag], length, contents].concat()
}

/// Split off the first element: its tag, its contents, and what follows it.
fn read_asn1(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[tag, first], rest) = data.split_first_chunk::<2>()?;
    let (length, rest) = match first {
        0..=127 => (first.into(), rest),
        0x81..=0x84 => {
            let (bytes, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            (bytes.iter().fold(0, |length, b| length << 8 | usize::from(*b)), rest)
        }
        _ => return None,
    };
    let (contents, rest) = rest.split_at_checked(length)?;
    Some((tag, contents, rest))
}

/// Net-SNMP with the community "public", which may read the system group and change nothing.
fn snmpd(packet: &[u8]) -> Option<Vec<u8>> {
    const GET: u8 = 0xa0;
    const GET_NEXT: u8 = 0xa1;
    const SET: u8 = 0xa3;
    const GET_BULK: u8 = 0xa5;
    // 1.3.6.1.2.1.1.1.0 is the description, then object id, uptime, contact, name and location.
    let system: [Vec<u8>; 6] = [
        asn1(0x04, &[b"Linux metasploitable 2.6.24-16-server #1 SMP Thu Apr 10 13:58:00 UTC 2008 i686"]),
        asn1(0x06, &[b"\x2b\x06\x01\x04\x01\xbf\x08\x03\x02\x0a"]),
        asn1(0x43, &[&1234567_u32.to_be_bytes()]),
        asn1(0x04, &[b"root@demo.lab"]),
        asn1(0x04, &[b"metasploitable"]),
        asn1(0x04, &[b"Server room, second shelf"]),
    ];
    let name = |i: usize| [&b"\x2b\x06\x01\x02\x01\x01"[..], &[i as u8 + 1, 0]].concat();

    let (0x30, message, _) = read_asn1(packet)? else { return None };
    let (0x02, &[version @ (0 | 1)], rest) = read_asn1(message)? else { return None };
    let (0x04, b"public", rest) = read_asn1(rest)? else { return None };
    let (kind @ (GET | GET_NEXT | SET | GET_BULK), request, _) = read_asn1(rest)? else { return None };
    let (0x02, id, rest) = read_asn1(request)? else { return None };
    let (0x02, _, rest) = read_asn1(rest)? else { return None };
    let (0x02, repeat, rest) = read_asn1(rest)? else { return None };
    let (0x30, asked, _) = read_asn1(rest)? else { return None };
    let repeat = if kind == GET_BULK { *repeat.last()?.clamp(&1, &10) } else { 1 };

    let (mut answers, mut error, mut left) = (vec![], [0, 0], asked);
    'names: for index in 1..=100 {
        let Some((0x30, one, rest)) = read_asn1(left) else { break };
        left = rest;
        let (0x06, at, _) = read_asn1(one)? else { return None };
        let mut at = at.to_vec();
        for _ in 0..repeat {
            let hit = match kind {
                GET => (0..6).find(|i| name(*i) == at),
                SET => None,
                _ => (0..6).find(|i| name(*i) > at),
            };
            if let Some(i) = hit {
                at = name(i);
                answers.push(asn1(0x30, &[&asn1(0x06, &[&at]), &system[i]]));
            } else if version == 0 || kind == SET {
                // Version 1 can only fail as a whole: "no such name". Writing always fails: "no access".
                error = [if version == 0 { 2 } else { 6 }, index];
                break 'names;
            } else {
                // "No such object", or "that was the last one".
                let nothing = if kind == GET { 0x80 } else { 0x82 };
                answers.push(asn1(0x30, &[&asn1(0x06, &[&at]), &[nothing, 0]]));
                break;
            }
        }
    }
    let answers = if error == [0, 0] { answers.concat() } else { asked.into() };
    let reply =
        [asn1(0x02, &[id]), asn1(0x02, &[&error[..1]]), asn1(0x02, &[&error[1..]]), asn1(0x30, &[&answers])];
    let parts = [asn1(0x02, &[&[version]]), asn1(0x04, &[b"public"]), asn1(0xa2, &[&reply.concat()])];
    Some(asn1(0x30, &[&parts.concat()]))
}

/// tftpd without any files. The real one answers from a new port, this one makes it easy.
fn tftpd(request: &[u8]) -> Option<Vec<u8>> {
    match request {
        [0, 1, ..] => Some(b"\0\x05\0\x01File not found\0".to_vec()),
        [0, 2, ..] => Some(b"\0\x05\0\x02Access violation\0".to_vec()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------------------
// Databases

/// MySQL 5.0.51a: introduces itself, then refuses everybody.
async fn mysql(mut c: Conn) -> io::Result<()> {
    let greeting = [
        &b"\x0a5.0.51a-3ubuntu5\0"[..],
        &[42, 0, 0, 0], // Connection number
        b"saltsalt\0",  // First half of the random number that passwords are hashed with
        &[0x2c, 0xa2, 8, 2, 0],
        &[0; 13],
        b"pepperpepper\0",
    ]
    .concat();
    c.write_all(&mysql_packet(0, &greeting)).await?;
    let [size @ .., number] = c.read_u32().await?.to_be_bytes();
    let size = u32::from_le_bytes([size[0], size[1], size[2], 0]);
    if size > 4096 {
        return Ok(());
    }
    let mut login = vec![0; size as usize];
    c.read_exact(&mut login).await?;
    // 32 bytes of settings, the name, a zero byte, the length of the hashed password.
    let mut rest = login.get(32..).unwrap_or(b"").splitn(2, |b| *b == 0);
    let user = String::from_utf8_lossy(rest.next().unwrap_or(b""));
    let password = if matches!(rest.next(), None | Some([] | [0, ..])) { "NO" } else { "YES" };
    let error =
        format!("\u{15}\u{4}#28000Access denied for user '{user}'@'localhost' (using password: {password})");
    c.write_all(&mysql_packet(number.wrapping_add(1), &[b"\xff", error.as_bytes()].concat())).await
}

fn mysql_packet(number: u8, data: &[u8]) -> Vec<u8> {
    let [a, b, ..] = data.len().to_le_bytes();
    [&[a, b, 0, number], data].concat()
}

/// PostgreSQL 8.3: asks for a password, which is always wrong. Its errors name lines of its source code.
async fn postgres(mut c: Conn) -> io::Result<()> {
    let refuse = |code: &str, text: String, place: &str| {
        let fields = format!("SFATAL\0C{code}\0M{text}\0F{place}\0\0");
        [b"E", &(fields.len() as u32 + 4).to_be_bytes()[..], fields.as_bytes()].concat()
    };
    loop {
        let size = c.read_u32().await?;
        if !(8..=10_000).contains(&size) {
            return Ok(()); // The real one also hangs up without a word.
        }
        let mut hello = vec![0; size as usize - 4];
        c.read_exact(&mut hello).await?;
        let [a, b, x, y, settings @ ..] = &hello[..] else { return Ok(()) };
        let answer = match (u16::from_be_bytes([*a, *b]), u16::from_be_bytes([*x, *y])) {
            (1234, 5679) => {
                c.write_all(b"N").await?; // "Do you speak TLS?" No. The client may go on without.
                continue;
            }
            (3, 0) => {
                let mut settings = settings.split(|b| *b == 0);
                let user = settings.find(|word| *word == b"user").and(settings.next()).unwrap_or(b"");
                let user = String::from_utf8_lossy(user);
                c.write_all(b"R\0\0\0\x0c\0\0\0\x05salt").await?; // A hashed password, please.
                c.read_exact(&mut [0; 5]).await?;
                let text = format!("password authentication failed for user \"{user}\"");
                refuse("28000", text, "auth.c\0L1003\0Rauth_failed")
            }
            (major, minor) => {
                let text =
                    format!("unsupported frontend protocol {major}.{minor}: server supports 1.0 to 3.0");
                refuse("0A000", text, "postmaster.c\0L1497\0RProcessStartupPacket")
            }
        };
        return c.write_all(&answer).await;
    }
}

/// Redis 4.0.9 without a password. It can be read, but knows no command that writes.
async fn redis(mut c: Conn) -> io::Result<()> {
    const INFO: &str = "# Server\r\nredis_version:4.0.9\r\nredis_git_sha1:00000000\r\nredis_mode:standalone\r\n\
                        os:Linux 4.15.0-20-generic x86_64\r\narch_bits:64\r\ngcc_version:7.4.0\r\nprocess_id:1092\r\n\
                        tcp_port:6379\r\nuptime_in_seconds:1432\r\nexecutable:/usr/bin/redis-server\r\n\
                        config_file:/etc/redis/redis.conf\r\n\r\n# Clients\r\nconnected_clients:1\r\n\r\n\
                        # Replication\r\nrole:master\r\nconnected_slaves:0\r\n\r\n\
                        # Keyspace\r\ndb0:keys=2,expires=0,avg_ttl=0\r\n";
    const SETTINGS: [(&str, &str); 4] = [
        ("dir", "/var/lib/redis"),
        ("dbfilename", "dump.rdb"),
        ("requirepass", ""),
        ("protected-mode", "no"),
    ];
    const DATA: [(&str, &str); 2] = [("queue:orders", "3 widgets for Sam"), ("session:dana", "logged in")];
    let keys = DATA.map(|(key, _)| key);
    loop {
        let words = redis_command(&mut c).await?;
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let [name, arguments @ ..] = &words[..] else { continue };
        let reply = match (name.to_ascii_lowercase().as_str(), arguments) {
            ("ping", []) => "+PONG\r\n".into(),
            ("select", [_]) => "+OK\r\n".into(),
            ("info", _) => redis_text(INFO),
            ("dbsize", []) => format!(":{}\r\n", DATA.len()),
            ("keys", [_]) => redis_list(&keys),
            ("scan", [_, ..]) => format!("*2\r\n{}{}", redis_text("0"), redis_list(&keys)),
            ("get", [key]) => DATA
                .iter()
                .find(|(have, _)| have == key)
                .map_or("$-1\r\n".into(), |(_, value)| redis_text(value)),
            ("get", _) => "-ERR wrong number of arguments for 'get' command\r\n".into(),
            ("config", [get, wanted]) if get.eq_ignore_ascii_case("get") => {
                let found = SETTINGS.iter().filter(|(name, _)| wanted == name || *wanted == "*");
                redis_list(&found.flat_map(|(name, value)| [*name, *value]).collect::<Vec<_>>())
            }
            ("quit", _) => return say(&mut c, "+OK\r\n").await,
            ("post" | "host:", _) => return Ok(()), // A web browser was tricked into coming here.
            _ => format!("-ERR unknown command '{name}'\r\n"),
        };
        say(&mut c, &reply).await?;
    }
}

/// A command: a list of texts with their lengths ("*1\r\n$4\r\nPING\r\n"), or simply typed on one line.
async fn redis_command(c: &mut Conn) -> io::Result<Vec<String>> {
    let first = line(c).await?;
    let Some(count) = first.strip_prefix('*') else {
        return Ok(first.split_whitespace().map(String::from).collect());
    };
    let mut words = vec![];
    for _ in 0..count.parse().unwrap_or(0).min(64) {
        let size: usize = line(c).await?.trim_start_matches('$').parse().unwrap_or(0);
        let mut word = vec![0; size.min(4096) + 2];
        c.read_exact(&mut word).await?;
        words.push(String::from_utf8_lossy(&word).trim_end_matches("\r\n").to_string());
    }
    Ok(words)
}

fn redis_text(text: &str) -> String {
    format!("${}\r\n{text}\r\n", text.len())
}

fn redis_list(items: &[&str]) -> String {
    format!("*{}\r\n", items.len()) + &items.iter().map(|text| redis_text(text)).collect::<String>()
}

// ---------------------------------------------------------------------------------------------------------
// Everything else

/// rsync 2.6.9 with one folder ("module") that needs no password. Copying from it ends in an error message.
async fn rsyncd(mut c: Conn) -> io::Result<()> {
    say(&mut c, "@RSYNCD: 29\n").await?;
    if !line(&mut c).await?.starts_with("@RSYNCD: ") {
        return say(&mut c, "@ERROR: protocol startup error\n").await;
    }
    match line(&mut c).await?.as_str() {
        "" | "#list" => say(&mut c, "backup         \tNightly copy of /home\n@RSYNCD: EXIT\n").await,
        "backup" => {
            say(&mut c, "@RSYNCD: OK\n").await?;
            while !line(&mut c).await?.is_empty() {} // The client's options.
            let text = b"This lab only imitates rsync, there is nothing to copy.\n";
            // A number for the checksums, then an error message: 8 in the top byte, and its length.
            c.write_all(
                &[&1_u32.to_le_bytes(), &(8 << 24 | text.len() as u32).to_le_bytes(), &text[..]].concat(),
            )
            .await
        }
        name => say(&mut c, &format!("@ERROR: Unknown module '{name}'\n")).await,
    }
}

/// Java RMI registry: agrees to talk and tells the client its own address, as the protocol wants.
async fn rmi_registry(mut c: Conn) -> io::Result<()> {
    let mut hello = [0; 7];
    c.read_exact(&mut hello).await?;
    if hello != *b"JRMI\0\x02\x4b" {
        return Ok(());
    }
    let client = c.get_ref().peer_addr()?;
    let ip = client.ip().to_string();
    let port = u32::from(client.port()).to_be_bytes();
    c.write_all(&[&[0x4e, 0, ip.len() as u8], ip.as_bytes(), &port].concat()).await?;
    ignore(c).await
}

/// distccd: takes a complete compile job and returns the same finished "program" every time.
async fn distccd(mut c: Conn) -> io::Result<()> {
    const PROGRAM: &str =
        "\x7fELF\x01\x01\x01\0\0GCC: (GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4)\0\0.symtab\0.text\0";
    loop {
        // Every field has a name of four letters and a number, for some the length of what follows.
        let mut field = [0; 12];
        c.read_exact(&mut field).await?;
        let field = String::from_utf8_lossy(&field);
        let Some((name, number)) = field.split_at_checked(4) else { return Ok(()) };
        let Ok(number) = u64::from_str_radix(number, 16) else { return Ok(()) };
        match name {
            "DIST" | "ARGC" => {}
            "ARGV" | "DOTI" => {
                tokio::io::copy(&mut (&mut c).take(number), &mut tokio::io::sink()).await?;
            }
            _ => return Ok(()),
        }
        if name == "DOTI" {
            let size = PROGRAM.len();
            let answer = format!("DONE00000001STAT00000000SERR00000000SOUT00000000DOTO{size:08x}{PROGRAM}");
            return say(&mut c, &answer).await;
        }
    }
}

/// VNC in its oldest dialect, with a password that nobody knows.
async fn vnc(mut c: Conn) -> io::Result<()> {
    say(&mut c, "RFB 003.003\n").await?;
    c.read_exact(&mut [0; 12]).await?;
    c.write_all(b"\0\0\0\x02sixteen-byte-pie").await?; // Password needed, to be encrypted with this.
    c.read_exact(&mut [0; 16]).await?;
    sleep(Duration::from_millis(500)).await;
    c.write_all(b"\0\0\0\x01").await // Wrong.
}

/// UnrealIRCd 3.2.8.1. It greets slowly and tells its version only to clients that return its ping.
async fn unrealircd(mut c: Conn) -> io::Result<()> {
    const ME: &str = "irc.Metasploitable.LAN";
    let client = c.get_ref().peer_addr()?.ip();
    sleep(Duration::from_millis(400)).await;
    say(&mut c, &format!(":{ME} NOTICE AUTH :*** Looking up your hostname...\r\n")).await?;
    sleep(Duration::from_millis(800)).await;
    let text = "*** Couldn't resolve your hostname; using your IP address instead";
    say(&mut c, &format!(":{ME} NOTICE AUTH :{text}\r\n")).await?;
    let (mut nick, mut user, mut pinged, mut welcome) = (String::new(), false, false, false);
    loop {
        let (verb, arg) = command(&mut c).await?;
        let word = arg.split(' ').next().unwrap_or("").trim_start_matches(':');
        let reply = match verb.as_str() {
            "NICK" => {
                nick = word.chars().take(30).collect();
                String::new()
            }
            "USER" => {
                user = true;
                String::new()
            }
            "PONG" if pinged && !welcome && word == "8C1FBD27" => {
                welcome = true;
                format!(
                    ":{ME} 001 {nick} :Welcome to the TestIRC IRC Network {nick}!{nick}@{client}\r\n\
                     :{ME} 002 {nick} :Your host is {ME}, running version Unreal3.2.8.1\r\n\
                     :{ME} 003 {nick} :This server was created Sun May 20 2012 at 14:04:37 EDT\r\n\
                     :{ME} 004 {nick} {ME} Unreal3.2.8.1 iowghraAsORTVSxNCWqBzvdHtGp \
                     lvhopsmntikrRcaqOALQbSeIKVfMCuzNTGj\r\n\
                     :{ME} 251 {nick} :There are 1 users and 0 invisible on 1 servers\r\n\
                     :{ME} 422 {nick} :MOTD File is missing\r\n"
                )
            }
            "PONG" => String::new(),
            "PING" => format!(":{ME} PONG {ME} :{word}\r\n"),
            "QUIT" => return say(&mut c, &format!("ERROR :Closing Link: {nick}[{client}] (Quit)\r\n")).await,
            "GET" | "POST" | "PUT" => {
                let reason = "HTTP command from IRC connection (ATTACK?)";
                return say(&mut c, &format!("ERROR :Closing Link: [{client}] ({reason})\r\n")).await;
            }
            "" => String::new(),
            _ if !welcome => format!(":{ME} 451 {verb} :You have not registered\r\n"),
            _ => format!(":{ME} 421 {nick} {verb} :Unknown command\r\n"),
        };
        say(&mut c, &reply).await?;
        if user && !nick.is_empty() && !pinged {
            pinged = true;
            say(&mut c, "PING :8C1FBD27\r\n").await?;
        }
    }
}

/// Tomcat's side door for web servers (AJP). Only its "are you there?" gets an answer.
async fn ajp(mut c: Conn) -> io::Result<()> {
    loop {
        let mut ping = [0; 5];
        c.read_exact(&mut ping).await?;
        if ping != *b"\x12\x34\0\x01\x0a" {
            return Ok(());
        }
        c.write_all(b"AB\0\x01\x09").await?;
    }
}

// ---------------------------------------------------------------------------------------------------------
// The awkward ones: a scanner has to survive these

async fn silent(c: Conn) -> io::Result<()> {
    ignore(c).await
}

/// Random bytes for as long as the client keeps listening.
async fn garbage(mut c: Conn) -> io::Result<()> {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    loop {
        let mut block = Vec::with_capacity(8192);
        while block.len() < 8192 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            block.extend(seed.to_le_bytes());
        }
        c.write_all(&block).await?;
        sleep(Duration::from_millis(5)).await;
    }
}

/// The kind of home-made service that only exists on one CTF machine.
async fn vault(mut c: Conn) -> io::Result<()> {
    say(&mut c, "Welcome to the vault. Access code: ").await?;
    for _ in 0..3 {
        line(&mut c).await?;
        say(&mut c, "Wrong code.\nAccess code: ").await?;
    }
    Ok(())
}
