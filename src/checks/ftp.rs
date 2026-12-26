//! FTP: tries the anonymous login and, when it works, lists the top folder. Never uploads anything.

use super::talk::{PATIENCE, Talk, some_of};
use crate::model::{Command, Issue, Port, Software};
use crate::net::{Conn, Target, printable, read_some};
use regex::Regex;
use std::sync::LazyLock;
use tokio::time::timeout;

const MAX_LISTING: usize = 64 * 1024;

pub async fn check(target: &Target, port: &mut Port) {
    let Ok(Some(mut ftp)) = timeout(PATIENCE / 2, login(target, port)).await else { return };
    let files = timeout(PATIENCE / 2, look_around(&mut ftp, target, port)).await.ok().flatten();
    if let Some(files) = &files {
        port.hot("files", some_of(&files.names, 15));
    }
    port.issue(report(target, port.tls, files.as_ref()));
}

/// Log in as "anonymous". `None` when the server does not want that.
async fn login(target: &Target, port: &mut Port) -> Option<Talk> {
    let mut ftp = Talk::open(target, port.tls).await.ok()?;
    // Servers may look up our name first, or answer slowly on purpose to stop password guessing.
    ftp.limit = PATIENCE / 2;
    ftp.reply().await.filter(|greeting| greeting.code == 220)?;
    let mut answer = ftp.ask("USER anonymous").await?;
    if matches!(answer.code, 331 | 332) {
        answer = ftp.ask("PASS anonymous@example.com").await?;
    }
    if answer.code == 530 {
        port.note("anonymous login", "not allowed");
    }
    // 202 means that no password was needed.
    if !matches!(answer.code, 230 | 202) {
        return None;
    }
    if answer.lines.len() > 1 {
        port.note("welcome message", printable(answer.text().as_bytes(), 200));
    }
    ftp.limit = target.timeout;
    Some(ftp)
}

async fn look_around(ftp: &mut Talk, target: &Target, port: &mut Port) -> Option<Listing> {
    let system = ftp.ask("SYST").await?.text();
    if system.contains("Windows") {
        port.os.get_or_insert("Windows".into());
    } else if let Some((_, kernel)) = system.split_once("Version: Linux") {
        port.os.get_or_insert(format!("Linux {}", printable(kernel.as_bytes(), 40)));
    }
    let mut files = None;
    // "-a" shows hidden files, but some servers take it for a file name.
    for command in ["LIST -a", "LIST"] {
        if let Some(raw) = transfer(ftp, target, command).await {
            let listing = Listing::parse(&raw);
            let empty = listing.names.is_empty();
            files = Some(listing);
            if !empty {
                break;
            }
        }
    }
    // vsftpd names its version here even when the greeting hides it.
    static VSFTPD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"vsFTPd (\d[\w.]*)").unwrap());
    if let Some(status) = ftp.ask("STAT").await
        && let Some(found) = VSFTPD.captures(&status.text())
    {
        port.add_software(Software::new("vsftpd", &found[1], "ftp status"));
    }
    files
}

/// Run a command whose output arrives on a second connection.
async fn transfer(ftp: &mut Talk, target: &Target, command: &str) -> Option<Vec<u8>> {
    let mut data = open_data(ftp, target).await?;
    let started = ftp.ask(command).await?;
    if started.code >= 400 {
        return None;
    }
    let raw = read_some(&mut data, MAX_LISTING, target.timeout, target.timeout).await;
    drop(data);
    let finished = started.ok() || ftp.reply().await.is_some_and(|r| r.ok());
    (finished || !raw.is_empty()).then_some(raw)
}

/// Passive mode: the server names a port and we connect to it. Behind NAT the address it names
/// is wrong, so only the port number is used.
async fn open_data(ftp: &mut Talk, target: &Target) -> Option<Conn> {
    for command in ["EPSV", "PASV"] {
        let reply = ftp.ask(command).await?;
        if reply.ok()
            && let Some(port) = data_port(&reply.text())
            && let Ok(conn) = target.on_port(port).open(false).await
        {
            return Some(conn);
        }
    }
    None
}

/// The port in "(|||50000|)" or in "(10,0,0,1,195,80)".
fn data_port(text: &str) -> Option<u16> {
    static PORT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\|\|\|(\d+)\||(?:\d+,){4}(\d+),(\d+)").unwrap());
    let found = PORT.captures(text)?;
    if let Some(port) = found.get(1) {
        return port.as_str().parse().ok().filter(|p| *p != 0);
    }
    let byte = |i| found.get(i)?.as_str().parse::<u8>().ok();
    Some(u16::from_be_bytes([byte(2)?, byte(3)?])).filter(|p| *p != 0)
}

/// The top folder. Folder names end in "/".
#[derive(Debug, Default, PartialEq, Eq)]
struct Listing {
    names: Vec<String>,
    /// Folders that everyone may write to, going by their permissions.
    writable: Vec<String>,
}

impl Listing {
    fn parse(raw: &[u8]) -> Self {
        let mut out = Listing::default();
        for (name, writable) in String::from_utf8_lossy(raw).lines().filter_map(parse_line) {
            let name = printable(name.as_bytes(), 60);
            match name.as_str() {
                "" | "../" => {}
                "./" if writable => out.writable.push("the top folder".into()),
                "./" => {}
                _ => {
                    if writable {
                        out.writable.push(name.clone());
                    }
                    out.names.push(name);
                }
            }
        }
        out
    }

    /// Files that only make sense in the folder of a web site.
    fn is_website(&self) -> bool {
        const SIGNS: [&str; 7] = [
            "index.html",
            "index.htm",
            "index.php",
            "iisstart.htm",
            "web.config",
            "wp-config.php",
            "wp-content/",
        ];
        self.names.iter().any(|n| SIGNS.contains(&n.to_ascii_lowercase().as_str()))
    }
}

/// Name, and whether it is a folder everyone may write to.
fn parse_line(line: &str) -> Option<(String, bool)> {
    // drwxr-xr-x    2 0        0            4096 Nov 12  2020 pub
    static UNIX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?x)^([-dlbcps])[-rwxsStT]{7}([-w])[-xtT]\S*\s.*?
              (?:[A-Za-z]{3}\s+\d{1,2}|\d{1,2}\s+[A-Za-z]{3}|\d{4}-\d\d-\d\d)\s+(?:\d{1,2}:\d\d|\d{4})\s(.+)$",
        )
        .unwrap()
    });
    // 03-18-17  02:06AM       <DIR>          aspnet_client
    static DOS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\d\d-\d\d-\d{2,4}\s+\d\d:\d\d(?:[AP]M)?\s+(<DIR>|[\d,.]+)\s+(.+)$").unwrap()
    });
    let line = line.trim_end();
    if let Some(m) = UNIX.captures(line) {
        let name = m[3].split(" -> ").next().unwrap_or("").to_string();
        return Some(if &m[1] == "d" { (name + "/", &m[2] == "w") } else { (name, false) });
    }
    if let Some(m) = DOS.captures(line) {
        return Some((if &m[1] == "<DIR>" { format!("{}/", &m[2]) } else { m[2].to_string() }, false));
    }
    // Some other format: the name is almost always the last word. Errors are not files.
    let is_entry = !["total ", "ls: "].iter().any(|start| line.starts_with(start))
        && !["No such file", "ermission denied"].iter().any(|words| line.contains(words));
    line.split_whitespace().last().filter(|_| is_entry).map(|name| (name.to_string(), false))
}

fn report(target: &Target, tls: bool, files: Option<&Listing>) -> Issue {
    let mut score = 75;
    let mut what = "Anyone can log in as \"anonymous\" without a password".to_string();
    match files {
        None => {
            score = 60;
            what += ". The list of files did not arrive, so look around by hand.";
        }
        Some(f) if f.names.is_empty() => {
            score = 45;
            what += ", but the top folder is empty or locked.";
        }
        Some(f) => what += &format!(" and download the files. In the top folder: {}.", some_of(&f.names, 6)),
    }
    if let Some(f) = files.filter(|f| !f.writable.is_empty()) {
        score = 82;
        what += &format!(" Everyone may write to {}, so uploading may work too.", some_of(&f.writable, 3));
    }
    if files.is_some_and(Listing::is_website) {
        score = 84;
        what +=
            " This looks like the folder of a web site: if uploads work, your page may open in the browser.";
    }
    let host = target.url_host();
    let commands = if tls {
        let run = format!(
            "wget -m --ftps-implicit --no-check-certificate ftps://anonymous:anonymous@{host}:{}/",
            target.port
        );
        vec![Command::new(run, "Download everything it shares")]
    } else {
        let port = if target.port == 21 { String::new() } else { target.port.to_string() };
        let colon = if port.is_empty() { "" } else { ":" };
        vec![
            Command::new(
                format!("wget -m ftp://anonymous:anonymous@{host}{colon}{port}/"),
                "Download everything it shares",
            ),
            Command::new(
                format!("ftp -p {} {port}", target.ip).trim_end(),
                "Look around by hand: the name is anonymous, any password works",
            ),
        ]
    };
    Issue { id: "ftp-anonymous".into(), title: "Anonymous FTP login works".into(), what, score, commands }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Proto;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn reads_unix_and_windows_listings() {
        let unix = b"total 12\r\n\
            drwxr-xr-x    3 65534    65534        4096 Nov 12  2020 .\r\n\
            drwxr-xr-x    3 65534    65534        4096 Nov 12  2020 ..\r\n\
            -rw-r--r--    1 0        0               5 Nov 12 04:02 .test.log\r\n\
            drwxrwxrwx    2 65534    65534        4096 Nov 12 04:53 ftp\r\n\
            lrwxrwxrwx    1 0        0               5 Nov 12 04:02 www -> /var/www\r\n\
            -rw-r--r--    1 0        0          251631 Nov 12 04:02 my notes.txt\r\n";
        let l = Listing::parse(unix);
        assert_eq!(l.names, [".test.log", "ftp/", "www", "my notes.txt"]);
        assert_eq!(l.writable, ["ftp/"]);
        assert!(!l.is_website());

        let dos = b"03-18-17  02:06AM       <DIR>          aspnet_client\r\n\
            03-17-17  05:37PM                  689 iisstart.htm\r\n";
        let l = Listing::parse(dos);
        assert_eq!(l.names, ["aspnet_client/", "iisstart.htm"]);
        assert!(l.is_website());

        assert_eq!(Listing::parse(b"\xff\xfe\n\r\n  \ndrwx\x1b[2J").names, ["drwx [2J"]);
        for nothing in
            ["ls: -a: No such file or directory\r\ntotal 0", "ls: .: Permission denied", "Permission denied"]
        {
            assert_eq!(Listing::parse(nothing.as_bytes()), Listing::default());
        }
        assert_eq!(Listing::parse(b"drwxrwxrwx 2 0 0 0 Nov 12 2020 .\n").writable, ["the top folder"]);
    }

    #[test]
    fn finds_the_data_port() {
        assert_eq!(data_port("Entering Extended Passive Mode (|||50000|)"), Some(50000));
        assert_eq!(data_port("Entering Passive Mode (192,168,1,2,195,80)."), Some(50000));
        assert_eq!(data_port("Entering Passive Mode 0,0,0,0,0,21"), Some(21));
        for bad in ["", "(|||0|)", "(|||99999|)", "(1,2,3,4,5)", "(1,2,3,4,999,1)", "(0,0,0,0,0,0)"] {
            assert_eq!(data_port(bad), None, "{bad}");
        }
    }

    /// A server without EPSV and "LIST -a" that names a wrong address for the data connection.
    async fn old_server() -> Target {
        let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let data = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = control.local_addr().unwrap();
        let [high, low] = data.local_addr().unwrap().port().to_be_bytes();
        tokio::spawn(async move {
            let (conn, _) = control.accept().await.unwrap();
            let mut conn = BufReader::new(conn);
            conn.write_all(b"220 hello\r\n").await.unwrap();
            let mut line = String::new();
            while conn.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                let answer = match line.trim_end() {
                    "USER anonymous" => "331 password?\r\n".to_string(),
                    "PASS anonymous@example.com" => "230-Files of Acme\r\n230 ok\r\n".to_string(),
                    "SYST" => "215 Windows_NT\r\n".to_string(),
                    "STAT" => "211-status\r\n     vsFTPd 3.0.3 - secure\r\n211 end\r\n".to_string(),
                    "PASV" => format!("227 Entering Passive Mode (10,0,0,1,{high},{low}).\r\n"),
                    "LIST" => {
                        let (mut out, _) = data.accept().await.unwrap();
                        // Left over from the failed "LIST -a".
                        drop(std::mem::replace(&mut out, data.accept().await.unwrap().0));
                        out.write_all(b"-rw-rw-rw- 1 0 0 5 Nov 12 04:02 a.txt\r\n").await.unwrap();
                        "150 here it comes\r\n226 done\r\n".to_string()
                    }
                    _ => "500 what?\r\n".to_string(),
                };
                conn.write_all(answer.as_bytes()).await.unwrap();
                line.clear();
            }
        });
        Target::new(addr.ip(), addr.port(), Duration::from_secs(1))
    }

    #[tokio::test]
    async fn logs_in_and_lists() {
        let target = old_server().await;
        let mut port = Port::new(target.port, Proto::Tcp);
        check(&target, &mut port).await;
        let issue = &port.issues[0];
        assert_eq!((issue.id.as_str(), issue.score), ("ftp-anonymous", 75));
        assert!(issue.what.contains("a.txt"), "{}", issue.what);
        assert_eq!(issue.commands[1].run, format!("ftp -p 127.0.0.1 {}", target.port));
        assert_eq!(port.os.as_deref(), Some("Windows"));
        assert_eq!(port.software[0].label(), "vsftpd 3.0.3");
        assert!(port.notes.iter().any(|n| n.text == "Files of Acme ok"));
    }

    #[tokio::test]
    async fn says_nothing_about_strangers() {
        let target = super::super::talk::tests::server_saying(b"SSH-2.0-OpenSSH_9.6\r\n").await;
        let mut port = Port::new(target.port, Proto::Tcp);
        check(&target, &mut port).await;
        assert_eq!(port, Port::new(target.port, Proto::Tcp));
    }
}
