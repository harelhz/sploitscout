//! finger (port 79): asks who is logged in, and what the server tells about "root".

use super::talk::{PATIENCE, some_of};
use crate::model::{Command, Issue, Port};
use crate::net::{Target, printable};
use regex::Regex;
use std::sync::LazyLock;
use tokio::time::timeout;

pub async fn check(target: &Target, port: &mut Port) {
    let questions = async { tokio::join!(target.ask(b"\r\n"), target.ask(b"root\r\n")) };
    let Ok((everyone, root)) = timeout(PATIENCE, questions).await else { return };
    let everyone = String::from_utf8_lossy(&everyone.unwrap_or_default()).into_owned();
    let root = String::from_utf8_lossy(&root.unwrap_or_default()).into_owned();
    if !is_finger(&everyone) && !is_finger(&root) {
        return;
    }

    let users = logged_in(&everyone);
    if users.is_empty() {
        port.note("answer", printable(everyone.as_bytes(), 200));
    } else {
        port.hot("logged in", some_of(&users, 10));
    }
    // Solaris answers with a table, and writes "???" behind a name that does not exist.
    let knows_root = root.contains("Directory:") || (!logged_in(&root).is_empty() && !root.contains("???"));
    if knows_root {
        port.note("root", printable(root.as_bytes(), 200));
    }
    if knows_root || !users.is_empty() {
        port.issue(report(target, &users));
    }
}

/// Something else may live on this port, so look for a line that only finger sends.
fn is_finger(answer: &str) -> bool {
    static TYPICAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?imx)^\s*( login\s+name | login:\ .*\sname: | username\ real\ name | line\s+user\s+host
            | finger:\  | no\ one\ logged | no\ such\ user | (must\ provide|please\ supply)\ (a\ )?username )",
        )
        .unwrap()
    });
    TYPICAL.is_match(answer)
}

/// The first column of the table below "Login   Name   Tty ...".
fn logged_in(answer: &str) -> Vec<String> {
    let table = answer.lines().skip_while(|l| !l.trim_start().starts_with("Login ")).skip(1).take(200);
    let mut users: Vec<String> = vec![];
    for name in table.filter_map(|l| l.split_whitespace().next()) {
        let is_name = name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-$".contains(&b));
        if is_name && name.len() <= 32 && !users.iter().any(|u| u == name) {
            users.push(name.to_string());
        }
    }
    users
}

fn report(target: &Target, users: &[String]) -> Issue {
    let mut what =
        "The server answers questions about users, so you can find out which names exist.".to_string();
    if !users.is_empty() {
        what += &format!(" Logged in right now: {}.", some_of(users, 5));
    }
    let ask = |name: &str| format!("echo {name} | nc -w 3 {} {}", target.ip, target.port);
    Issue {
        id: "finger-users".into(),
        title: "finger tells who has an account here".into(),
        what,
        score: 40,
        commands: vec![
            Command::new(ask("''"), "List who is logged in"),
            Command::new(ask("root"), "Ask about one user, here root"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Proto;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Check a server that gives these answers to the empty question and to "root".
    async fn visit(everyone: &'static str, root: &'static str) -> Port {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut asked = [0u8; 20];
                let n = conn.read(&mut asked).await.unwrap();
                let answer = if &asked[..n] == b"\r\n" { everyone } else { root };
                conn.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let mut port = Port::new(addr.port(), Proto::Tcp);
        check(&Target::new(addr.ip(), addr.port(), Duration::from_secs(1)), &mut port).await;
        port
    }

    #[tokio::test]
    async fn notes_who_is_logged_in() {
        let port = visit(
            "Login     Name       Tty      Idle  Login Time   Office\r\n\
             sunny     Sunny     pts/1       2  Apr 24 10:48 (10.10.14.4)\r\n\
             sunny     Sunny     pts/2          Apr 24 10:49 (10.10.14.4)\r\n\
             root      root     *tty1           Apr 24 09:00\r\n\x1b]0;x\r\n",
            "Login: root  \t\t\tName: root\r\nDirectory: /root  \tShell: /bin/bash\r\nNo Plan.\r\n",
        )
        .await;
        assert_eq!(port.notes[0].text, "sunny, root");
        assert!(port.notes[1].text.starts_with("Login: root Name: root Directory: /root"));
        assert_eq!(port.issues[0].score, 40);
        assert!(port.issues[0].what.ends_with("Logged in right now: sunny, root."));
        assert_eq!(port.issues[0].commands[1].run, format!("echo root | nc -w 3 127.0.0.1 {}", port.number));
    }

    #[tokio::test]
    async fn a_tight_lipped_server_is_no_issue() {
        let port = visit("No one logged on.\r\n", "finger: root: no such user.\r\n").await;
        assert_eq!((port.issues.len(), port.notes[0].text.as_str()), (0, "No one logged on."));
        let solaris = "Login       Name               TTY         Idle    When    Where\r\nroot                  ???\r\n";
        assert_eq!(visit("No one logged on\r\n", solaris).await.issues.len(), 0);
    }

    #[tokio::test]
    async fn solaris_answers_with_a_table() {
        let root = "Login       Name               TTY         Idle    When    Where\r\n\
                    root     Super-User            console      <Jul 31, 2020>\r\n";
        let port = visit("No one logged on\r\n", root).await;
        assert_eq!((port.issues.len(), port.notes[1].label.as_str()), (1, "root"));
    }

    #[tokio::test]
    async fn other_services_on_this_port_are_left_to_others() {
        for answer in
            ["", "root\r\n", "SSH-2.0-OpenSSH_9.6\r\n", "HTTP/1.1 400 Bad Request\r\n", "\r\nlogin: "]
        {
            let port = visit(answer, answer).await;
            assert_eq!(port, Port::new(port.number, Proto::Tcp));
        }
    }
}
