//! rsync: lists the shared folders ("modules") and asks for each one whether it wants a password.
//!
//! The conversation stops before any file is transferred.

use super::talk::{PATIENCE, Talk, quote, some_of};
use crate::model::{Command, Issue, Port};
use crate::net::{Target, printable};
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};

/// If there are more modules than this, the rest is only named and not checked.
const MAX_MODULES: usize = 50;
/// So many are tried at the same time.
const AT_ONCE: usize = 5;
const MAX_SHOWN: usize = 10;
const MAX_LINES: usize = 500;
/// Part of the error of a server that talks to too many visitors already.
const FULL: &str = "max connections";

/// Name and comment.
type Module = (String, String);

pub async fn check(target: &Target, port: &mut Port) {
    let deadline = Instant::now() + PATIENCE;
    let Ok(Some(answer)) = timeout_at(deadline, request(target, "#list")).await else { return };
    // Some services only repeat what they hear.
    if answer.get(1).is_some_and(|line| line == "#list") {
        return;
    }
    let (modules, message) = parse_list(&answer);
    port.note("message", printable(message.as_bytes(), 200));
    if let Some(version) = version_range(&answer) {
        port.note("version", version);
    }

    let (tried, rest) = modules.split_at(modules.len().min(MAX_MODULES));
    let (mut open, mut locked, mut refused, mut unclear) = (vec![], vec![], vec![], vec![]);
    for some in tried.chunks(AT_ONCE) {
        let mut answers = timeout_at(deadline, try_all(target, some)).await.unwrap_or_default();
        answers.resize(some.len(), String::new());
        for (module, answer) in some.iter().zip(answers) {
            match answer {
                a if a.starts_with("@RSYNCD: OK") => open.push((module.0.as_str(), label(module))),
                a if a.starts_with("@RSYNCD: AUTHREQD") => locked.push(label(module)),
                a if a.starts_with("@ERROR") && !a.contains(FULL) => refused.push(label(module)),
                _ => unclear.push(label(module)),
            }
        }
    }
    unclear.extend(rest.iter().map(label));
    let labels: Vec<String> = open.iter().map(|(_, label)| label.clone()).collect();
    port.hot("open folders", some_of(&labels, MAX_SHOWN));
    port.note("folders with a password", some_of(&locked, MAX_SHOWN));
    port.note("folders closed to us", some_of(&refused, MAX_SHOWN));
    port.note("folders not checked", some_of(&unclear, MAX_SHOWN));
    if !open.is_empty() {
        let names: Vec<&str> = open.iter().map(|(name, _)| *name).collect();
        port.issue(report(target, &names, &labels));
    }
}

fn label((name, comment): &Module) -> String {
    let name = printable(name.as_bytes(), 60);
    if comment.is_empty() { name } else { format!("{name} ({})", printable(comment.as_bytes(), 60)) }
}

/// Ask for several modules at the same time.
async fn try_all(target: &Target, modules: &[Module]) -> Vec<String> {
    let mut requests = JoinSet::new();
    for (i, module) in modules.iter().cloned().enumerate() {
        let target = target.clone();
        requests.spawn(async move { (i, try_one(&target, &module).await) });
    }
    let mut answers = requests.join_all().await;
    answers.sort_by_key(|(i, _)| *i);
    let mut answers: Vec<String> = answers.into_iter().map(|(_, answer)| answer).collect();

    // Many servers only talk to four visitors at a time, and still count us 0.1 seconds after we left.
    for (module, answer) in modules.iter().zip(&mut answers) {
        for _ in 0..3 {
            if answer.contains(FULL) {
                sleep(Duration::from_millis(150)).await;
                *answer = try_one(target, module).await;
            }
        }
    }
    answers
}

/// Ask for one module. The last line of the answer says whether it is open.
async fn try_one(target: &Target, (name, _): &Module) -> String {
    request(target, name).await.and_then(|mut lines| lines.pop()).unwrap_or_default()
}

/// Ask for one module, or for the list of modules with "#list". Returns every line of the answer.
async fn request(target: &Target, module: &str) -> Option<Vec<String>> {
    let mut talk = Talk::open(target, false).await.ok()?;
    // 31 is understood by every version and does not ask us to negotiate digests.
    talk.send(&format!("@RSYNCD: 31.0\n{module}\n")).await.ok()?;
    let mut lines = vec![talk.line().await.filter(|greeting| greeting.starts_with("@RSYNCD:"))?];
    while lines.len() < MAX_LINES
        && let Some(line) = talk.line().await
    {
        const ENDS: [&str; 4] = ["@RSYNCD: OK", "@RSYNCD: AUTHREQD", "@RSYNCD: EXIT", "@ERROR"];
        let last = ENDS.iter().any(|end| line.starts_with(end));
        lines.push(line);
        if last {
            break;
        }
    }
    Some(lines)
}

/// Split the answer to "#list" into modules and the server's welcome message.
fn parse_list(answer: &[String]) -> (Vec<Module>, String) {
    let mut modules = vec![];
    let mut message = String::new();
    for line in answer.iter().filter(|l| !l.starts_with('@')) {
        match line.split_once('\t') {
            Some((name, comment)) if !name.trim().is_empty() => {
                modules.push((name.trim_end().to_string(), comment.trim().to_string()));
            }
            _ => message += &format!("{line} "),
        }
    }
    (modules, message)
}

/// The greeting only tells the protocol number, which narrows the version down.
fn version_range(answer: &[String]) -> Option<&'static str> {
    let greeting = answer.first()?.strip_prefix("@RSYNCD: ")?;
    match greeting.split(['.', ' ']).next()?.parse().ok()? {
        ..=29 => Some("older than 3.0 (protocol 29 or lower)"),
        30 => Some("3.0 (protocol 30)"),
        31 => Some("3.1 to 3.3 (protocol 31)"),
        32 => Some("3.4 (protocol 32)"),
        33 => Some("3.5 (protocol 33)"),
        _ => None,
    }
}

fn report(target: &Target, names: &[&str], labels: &[String]) -> Issue {
    let port = if target.port == 873 { String::new() } else { format!(":{}", target.port) };
    let mut commands = vec![];
    for name in names.iter().take(3) {
        if let Some(url) = quote(&format!("rsync://{}{port}/{name}/", target.url_host())) {
            commands.push(Command::new(format!("rsync -r --list-only {url}"), "See which files are in it"));
            commands.push(Command::new(format!("rsync -av {url} ./rsync-files/"), "Download them all"));
        }
    }
    Issue {
        id: "rsync-open".into(),
        title: "rsync shares files without a password".into(),
        what: format!(
            "Anyone can list and download the files in: {}. If a folder also accepts uploads, \
             you could place files on the machine.",
            some_of(labels, 5)
        ),
        score: 78,
        commands,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{learn, serve};
    use crate::checks::talk::tests::server_saying;
    use crate::model::Proto;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_string).collect()
    }

    #[test]
    fn modules_are_told_from_the_message() {
        let answer =
            lines("@RSYNCD: 31.0 md5\nWelcome\n\tkeep out\n\npub            \tFiles\nx\t\n@RSYNCD: EXIT");
        let (modules, message) = parse_list(&answer);
        assert_eq!(modules, [("pub".to_string(), "Files".to_string()), ("x".to_string(), String::new())]);
        assert_eq!(message.split_whitespace().collect::<Vec<_>>(), ["Welcome", "keep", "out"]);
        assert_eq!(version_range(&answer), Some("3.1 to 3.3 (protocol 31)"));
        assert_eq!(version_range(&lines("@RSYNCD: 29")), Some("older than 3.0 (protocol 29 or lower)"));
        for odd in ["", "@RSYNCD: x", "@RSYNCD: 99999999999999999999", "@RSYNCD:"] {
            assert_eq!(version_range(&lines(odd)), None);
        }
    }

    #[tokio::test]
    async fn finds_out_which_modules_are_open() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut asked = vec![0u8; 200];
                let n = conn.read(&mut asked).await.unwrap();
                let answer = match String::from_utf8_lossy(&asked[..n]).lines().nth(1).unwrap_or("") {
                    "#list" => "my files       \tAll of it\nstaff\t\nlocal\t\ngone\t\n@RSYNCD: EXIT\n",
                    "my files" => "@RSYNCD: OK\n",
                    "staff" => "@RSYNCD: AUTHREQD abc\n",
                    "local" => "@ERROR: access denied to local from x (1.2.3.4)\n",
                    _ => "@ERROR: chdir failed\n",
                };
                conn.write_all(format!("@RSYNCD: 30.0\nHello\n\n{answer}").as_bytes()).await.unwrap();
            }
        });
        let target = Target::new(addr.ip(), addr.port(), Duration::from_secs(1));
        let mut port = Port::new(target.port, Proto::Tcp);
        check(&target, &mut port).await;
        let notes: Vec<_> = port.notes.iter().map(|n| (n.label.as_str(), n.text.as_str())).collect();
        assert_eq!(
            notes,
            [
                ("message", "Hello"),
                ("version", "3.0 (protocol 30)"),
                ("open folders", "my files (All of it)"),
                ("folders with a password", "staff"),
                ("folders closed to us", "local, gone"),
            ]
        );
        let run = format!("rsync -r --list-only 'rsync://127.0.0.1:{}/my files/'", target.port);
        assert_eq!((port.issues[0].score, port.issues[0].commands[0].run.as_str()), (78, run.as_str()));
    }

    /// The open folder comes late in the list, one is too busy, and there are more than we try.
    #[tokio::test]
    async fn every_module_is_at_least_named() {
        let server = serve(b"", |request| {
            let asked = String::from_utf8_lossy(request).lines().nth(1).unwrap_or("").to_string();
            let answer = match asked.as_str() {
                "#list" => (1..=58).map(|i| format!("m{i}\t\n")).collect::<String>() + "@RSYNCD: EXIT",
                "m48" => "@ERROR: max connections (4) reached -- try again later".into(),
                "m49" => "@RSYNCD: OK".into(),
                _ => "@RSYNCD: AUTHREQD abc".into(),
            };
            format!("@RSYNCD: 31.0\n{answer}\n").into_bytes()
        })
        .await;
        let port = learn(&server, check).await;
        let note = |label: &str| port.notes.iter().find(|n| n.label == label).unwrap().text.clone();
        assert_eq!(note("open folders"), "m49");
        assert!(note("folders with a password").ends_with("m10 and 38 more"));
        assert_eq!(note("folders not checked"), "m48, m51, m52, m53, m54, m55, m56, m57, m58");
        assert!(port.notes.iter().all(|n| n.label != "folders closed to us"));
    }

    #[tokio::test]
    async fn ignores_other_services() {
        for data in [&b"220 ftp\r\n"[..], b"@RSYNCD: 31.0", b"\xff\x00\n\n", b""] {
            let target = server_saying(data).await;
            let mut port = Port::new(target.port, Proto::Tcp);
            check(&target, &mut port).await;
            assert!(port.issues.is_empty());
        }
        let echo = serve(b"", |request| request.to_vec()).await;
        assert_eq!(learn(&echo, check).await, Port::new(echo.port, Proto::Tcp));
    }
}
