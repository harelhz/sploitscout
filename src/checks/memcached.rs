//! Memcached: version and how much it stores. It has no passwords unless someone went out of their way.
//!
//! The text commands `version` and `stats` only read counters.

use super::dialog::{Wire, converse, metasploit};
use crate::model::{Command, Issue, Port, Software};
use crate::net::{Target, printable};

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(b"version\r\nstats\r\nquit\r\n").await?;
    let answer = wire.read_all().await;
    if answer.starts_with(b"CLIENT_ERROR unauthenticated") {
        port.note("login", "a password is required");
    }
    let answer = String::from_utf8_lossy(&answer);
    // Lines like "VERSION 1.5.6 Ubuntu" and "STAT curr_items 12".
    let value = |name: &str| answer.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
    let version = value("VERSION")?;
    port.add_software(Software::new("Memcached", printable(version.as_bytes(), 40), "memcached version"));

    let items: u64 = value("STAT curr_items")?.trim().parse().ok()?;
    port.note("items", items.to_string());
    let (score, state) = match items {
        0 => (50, "It is empty right now, so look again later."),
        _ => (85, "Look for login sessions, tokens and passwords."),
    };
    port.issue(Issue {
        id: "memcached-no-password".into(),
        title: "Memcached needs no password".into(),
        what: format!(
            "Anyone can read and change what websites keep here to work faster ({items} items). {state}"
        ),
        score,
        commands: vec![
            Command::new(
                metasploit("auxiliary/gather/memcached_extractor", target, "run"),
                "reads all items, their names and their contents",
            ),
            Command::new(
                format!("echo 'lru_crawler metadump all' | nc -w 3 {} {}", target.ip, target.port),
                "lists the names of all items. Read one by typing get and its name",
            ),
        ],
    });
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{learn, serve, torment};

    fn server(request: &[u8], items: u32) -> Vec<u8> {
        assert_eq!(request, b"version\r\nstats\r\nquit\r\n");
        format!(
            "VERSION 1.5.6 Ubuntu\r\nSTAT pid 812\r\nSTAT uptime 5021\r\nSTAT time 1700000000\r\n\
             STAT version 1.5.6 Ubuntu\r\nSTAT pointer_size 64\r\nSTAT curr_items {items}\r\n\
             STAT total_items 90\r\nEND\r\n"
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn an_open_cache_is_reported() {
        let target = serve(b"", |r| server(r, 12)).await;
        let port = learn(&target, check).await;
        assert_eq!(port.software[0].label(), "Memcached 1.5.6 Ubuntu");
        assert_eq!((port.issues[0].score, port.notes[0].text.as_str()), (85, "12"));
        let nc = format!("echo 'lru_crawler metadump all' | nc -w 3 127.0.0.1 {}", target.port);
        assert_eq!(port.issues[0].commands[1].run, nc);

        let port = learn(&serve(b"", |r| server(r, 0)).await, check).await;
        assert_eq!(port.issues[0].score, 50, "an empty cache is worth less");
    }

    #[tokio::test]
    async fn a_locked_cache_is_not_an_issue() {
        let port = learn(&serve(b"", |_| b"CLIENT_ERROR unauthenticated\r\n".to_vec()).await, check).await;
        assert!(port.issues.is_empty());
        assert_eq!(port.notes[0].text, "a password is required");
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        torment(b"", |r| if r.starts_with(b"version") { server(r, 3) } else { vec![] }, check).await;
    }
}
