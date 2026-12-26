//! SMTP: asks for the mail server's name and abilities, and tests whether VRFY tells real user names
//! from invented ones. Never sends mail.

use super::talk::{PATIENCE, Reply, Talk, random_name, some_of};
use crate::model::{Command, Issue, Port};
use crate::net::{Target, printable};
use tokio::time::timeout;

pub async fn check(target: &Target, port: &mut Port) {
    let _ = timeout(PATIENCE, interview(target, port)).await;
}

async fn interview(target: &Target, port: &mut Port) -> Option<()> {
    let mut smtp = Talk::open(target, port.tls).await.ok()?;
    // Mail servers look up our name first, or make senders wait on purpose.
    smtp.limit = PATIENCE / 2;
    let greeting = smtp.reply().await.filter(|g| g.code == 220)?;
    let mut hello = smtp.ask("EHLO example.com").await?;
    if hello.code != 250 {
        hello = smtp.ask("HELO example.com").await.filter(|h| h.code == 250)?;
    }
    port.add_name(first_word(&greeting));
    let name = first_word(&hello);
    // This should be the name of the server, but some only say "Hello" or "OK".
    if name.contains('.') || name == first_word(&greeting) {
        port.add_name(name);
        port.note("name", printable(name.as_bytes(), 100));
    }
    port.note("features", some_of(&features(&hello), 10));

    let invented = smtp.ask(&format!("VRFY {}", random_name())).await?;
    let real = smtp.ask("VRFY root").await?;
    if matches!(real.code, 250..=252) && matches!(invented.code, 550..=553) {
        port.issue(report(target, port.tls));
    }
    smtp.send("QUIT\r\n").await.ok()
}

fn first_word(reply: &Reply) -> &str {
    reply.lines.first().and_then(|l| l.split_whitespace().next()).unwrap_or("")
}

/// The abilities that matter to a visitor. The first line of the reply is the server's name.
fn features(hello: &Reply) -> Vec<String> {
    const INTERESTING: [&str; 5] = ["STARTTLS", "AUTH", "VRFY", "EXPN", "X-EXPS"];
    let of_interest = |l: &&String| {
        let word = l.split([' ', '=']).next().unwrap_or("");
        INTERESTING.iter().any(|i| word.eq_ignore_ascii_case(i))
    };
    hello.lines.iter().skip(1).filter(of_interest).map(|l| printable(l.as_bytes(), 60)).collect()
}

fn report(target: &Target, tls: bool) -> Issue {
    let command = if tls {
        Command::new(
            format!("openssl s_client -crlf -quiet -connect {}:{}", target.url_host(), target.port),
            "Talk to it by hand: type EHLO x, then VRFY and a name",
        )
    } else {
        let list = "/usr/share/wordlists/metasploit/unix_users.txt";
        Command::new(
            format!("smtp-user-enum -M VRFY -U {list} -t {} -p {}", target.ip, target.port),
            "Find out which common names exist",
        )
    };
    Issue {
        id: "smtp-users".into(),
        title: "The mail server tells which user names exist".into(),
        what: "It accepts \"root\" and refuses an invented name, so you can test a list of names and learn \
               which accounts are real."
            .into(),
        score: 40,
        commands: vec![command],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::talk::tests::server_saying;
    use crate::model::Proto;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    /// Check a server with these answers to EHLO, "VRFY root" and "VRFY something-else".
    async fn visit(hello: &'static str, root: &'static str, other: &'static str) -> Port {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let mut conn = BufReader::new(conn);
            conn.write_all(b"220 mx.acme.htb ESMTP Postfix (Ubuntu)\r\n").await.unwrap();
            let mut line = String::new();
            while conn.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                let answer = match line.trim_end() {
                    "EHLO example.com" => hello,
                    "VRFY root" => root,
                    l if l.starts_with("VRFY zq") => other,
                    "HELO example.com" => "250 old.acme.htb\r\n",
                    _ => "221 bye\r\n",
                };
                conn.write_all(answer.as_bytes()).await.unwrap();
                line.clear();
            }
        });
        let mut port = Port::new(addr.port(), Proto::Tcp);
        check(&Target::new(addr.ip(), addr.port(), Duration::from_secs(1)), &mut port).await;
        port
    }

    #[tokio::test]
    async fn vrfy_that_knows_its_users_is_reported() {
        let port = visit(
            "250-mail.acme.htb Hello [10.10.14.5]\r\n250-SIZE 1024\r\n250-STARTTLS\r\n250-VRFY\r\n250 AUTH=PLAIN LOGIN\r\n",
            "252 2.0.0 root\r\n",
            "550 5.1.1 <x>: Recipient address rejected: User unknown in local recipient table\r\n",
        )
        .await;
        assert_eq!(port.names, ["mx.acme.htb", "mail.acme.htb"]);
        let notes: Vec<_> = port.notes.iter().map(|n| (n.label.as_str(), n.text.as_str())).collect();
        assert_eq!(notes, [("name", "mail.acme.htb"), ("features", "STARTTLS, VRFY, AUTH=PLAIN LOGIN")]);
        assert_eq!((port.issues[0].id.as_str(), port.issues[0].score), ("smtp-users", 40));
        assert!(port.issues[0].commands[0].run.ends_with(&format!("-t 127.0.0.1 -p {}", port.number)));
    }

    #[tokio::test]
    async fn vrfy_that_says_the_same_to_everyone_is_not() {
        let same = "252 Cannot VRFY user, but will take message\r\n";
        assert_eq!(visit("250 x\r\n", same, same).await.issues, []);
        let port = visit("502 what?\r\n", "250 root\r\n", "502 no such command\r\n").await;
        assert_eq!((port.issues.len(), port.notes[0].text.as_str()), (0, "old.acme.htb"));
        let port = visit("250-Hello example.com\r\n250 AUTH PLAIN\r\n", same, same).await;
        assert_eq!((port.notes.len(), port.notes[0].label.as_str()), (1, "features"));
    }

    #[tokio::test]
    async fn ignores_other_services() {
        for data in [&b"554 go away\r\n"[..], b"\xff\xfb\x01login: ", b"220", b""] {
            let target = server_saying(data).await;
            let mut port = Port::new(target.port, Proto::Tcp);
            check(&target, &mut port).await;
            assert_eq!(port, Port::new(target.port, Proto::Tcp));
        }
    }
}
