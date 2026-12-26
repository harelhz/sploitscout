//! Redis: does it want a password? If not, its version, system and how much it stores.
//!
//! PING and INFO only read. Without access they get an error that says why.

use super::dialog::{Wire, converse, metasploit};
use crate::model::{Command, Issue, Port, Software};
use crate::net::{Target, printable};

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(b"PING\r\nINFO\r\nQUIT\r\n").await?;
    let answer = String::from_utf8_lossy(&wire.read_all().await).into_owned();
    match answer.split([' ', '\r']).next()? {
        // Before version 2.8 the same error had no name of its own.
        "-NOAUTH" => port.note("login", "a password is required"),
        "-ERR" if answer.starts_with("-ERR operation not permitted") => {
            port.note("login", "a password is required")
        }
        "-DENIED" => port.note("login", "protected mode: it only answers programs on the machine itself"),
        _ if answer.lines().take(2).any(|line| line.starts_with("-NOPERM")) => {
            port.note("login", "everyone is let in, but with limited rights")
        }
        _ => {}
    }

    let field = |name: &str| {
        let value = answer.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))?;
        Some(printable(value.as_bytes(), 80)).filter(|v| !v.is_empty())
    };
    // Valkey, the free successor, also reports the Redis version it is compatible with.
    let (product, version) = match (field("valkey_version"), field("redis_version")) {
        (Some(version), _) => ("Valkey", version),
        (None, Some(version)) => ("Redis", version),
        // Some owners switch INFO off. Still, PING would not work if a password was needed.
        (None, None) if answer.starts_with("+PONG\r\n-ERR ") => ("Redis", String::new()),
        (None, None) => return None,
    };
    port.add_software(Software::new(product, &version, "redis info"));
    if port.os.is_none() {
        port.os = field("os");
    }
    // A sentinel only watches other Redis servers and holds no data of its own.
    if field("redis_mode").as_deref() == Some("sentinel") {
        port.note("role", "a sentinel, which only watches other Redis servers");
        return None;
    }

    // The keys come at the end of INFO, so only trust their number if the answer to QUIT arrived too.
    let is_complete = !version.is_empty() && answer.ends_with("+OK\r\n");
    let keys = is_complete.then(|| count_keys(&answer));
    port.note("keys", keys.map(|n| n.to_string()).unwrap_or_default());
    port.issue(open_issue(target, port.tls, product, &version, keys));
    Some(())
}

/// Adds up lines like "db0:keys=5,expires=0,avg_ttl=0".
fn count_keys(info: &str) -> u64 {
    info.lines()
        .filter_map(|line| line.strip_prefix("db")?.split_once(":keys=")?.1.split(',').next()?.parse().ok())
        .fold(0, u64::saturating_add)
}

fn open_issue(target: &Target, tls: bool, product: &str, version: &str, keys: Option<u64>) -> Issue {
    let tls = if tls { " --tls --insecure" } else { "" };
    let stored = keys.map(|n| format!(" (keys stored: {n})")).unwrap_or_default();
    let mut commands = vec![Command::new(
        format!("redis-cli -h {} -p {}{tls} --scan", target.ip, target.port),
        "lists all keys. Leave out --scan to get a prompt, then read a key with GET and its name",
    )];
    if version.starts_with("4.") || version.starts_with("5.") {
        commands.push(Command::new(
            metasploit("exploit/linux/redis/redis_replication_cmd_exec", target, "check"),
            "tests if a shell is possible. If it is, set LHOST and SRVHOST to your own IP and type run",
        ));
    }
    Issue {
        id: "redis-no-password".into(),
        title: format!("{product} needs no password"),
        what: format!(
            "Anyone can read and change all its data{stored}. Attackers often turn this into a shell by \
             making it write a file, such as an SSH key or a cron job, or load a module."
        ),
        score: 90,
        commands,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{learn, serve, torment};

    const INFO: &str = "# Server\r\nredis_version:5.0.7\r\nredis_git_sha1:00000000\r\nredis_mode:standalone\r\n\
        os:Linux 5.4.0-77-generic x86_64\r\narch_bits:64\r\ntcp_port:6379\r\n\
        config_file:/etc/redis/redis.conf\r\n\r\n# Keyspace\r\ndb0:keys=4,expires=0,avg_ttl=0\r\n\
        db3:keys=2,expires=1,avg_ttl=5\r\n";

    fn open(info: &str) -> Vec<u8> {
        format!("+PONG\r\n${}\r\n{info}\r\n+OK\r\n", info.len()).into_bytes()
    }

    #[tokio::test]
    async fn an_open_server_is_reported() {
        let target = serve(b"", |request| {
            assert_eq!(request, b"PING\r\nINFO\r\nQUIT\r\n");
            open(INFO)
        })
        .await;
        let port = learn(&target, check).await;
        assert_eq!(port.software[0].label(), "Redis 5.0.7");
        assert_eq!(port.os.as_deref(), Some("Linux 5.4.0-77-generic x86_64"));
        assert_eq!(port.notes[0].text, "6");
        let issue = &port.issues[0];
        assert_eq!(issue.score, 90);
        assert_eq!(issue.commands[0].run, format!("redis-cli -h 127.0.0.1 -p {} --scan", target.port));
        assert!(issue.commands[1].run.contains("redis_replication_cmd_exec"));
    }

    #[tokio::test]
    async fn closed_servers_say_why() {
        let cases: [(&[u8], &str); 6] = [
            (b"-NOAUTH Authentication required.\r\n-NOAUTH Authentication required.\r\n+OK\r\n", "password"),
            (b"-ERR operation not permitted\r\n", "password"),
            (b"-DENIED Redis is running in protected mode because...\r\n", "protected mode"),
            (b"-ERR max number of clients reached\r\n", ""),
            (
                b"+PONG\r\n-NOPERM this user has no permissions to run the 'info' command\r\n+OK\r\n",
                "limited rights",
            ),
            (b"+PONG\r\n", ""),
        ];
        for (answer, expected) in cases {
            let port = learn(&serve(answer, |_| vec![]).await, check).await;
            assert!(port.issues.is_empty() && port.software.is_empty());
            assert!(port.notes.first().map_or("", |n| &n.text).contains(expected), "{port:?}");
        }
    }

    #[tokio::test]
    async fn valkey_and_sentinels_are_told_apart() {
        let valkey = |_: &[u8]| open("redis_version:7.2.4\r\nserver_name:valkey\r\nvalkey_version:8.0.1\r\n");
        let port = learn(&serve(b"", valkey).await, check).await;
        assert_eq!(port.software[0].label(), "Valkey 8.0.1");
        assert_eq!(port.issues[0].commands.len(), 1);

        let sentinel = |_: &[u8]| open("redis_version:6.0.16\r\nredis_mode:sentinel\r\n");
        let port = learn(&serve(b"", sentinel).await, check).await;
        assert!(port.issues.is_empty() && port.software.len() == 1);
    }

    #[tokio::test]
    async fn only_what_arrived_is_reported() {
        // The end of the answer, with the keys, got lost.
        let port = learn(&serve(b"", |_| open(INFO)[..200].to_vec()).await, check).await;
        assert_eq!((port.software[0].label().as_str(), port.notes.len()), ("Redis 5.0.7", 0));
        assert!(port.issues[0].what.starts_with("Anyone can read and change all its data. "));
        // INFO is switched off, but no password is needed.
        let port =
            learn(&serve(b"", |_| b"+PONG\r\n-ERR unknown command\r\n+OK\r\n".to_vec()).await, check).await;
        assert_eq!((port.software[0].label().as_str(), port.notes.len(), port.issues.len()), ("Redis", 0, 1));
    }

    #[test]
    fn huge_key_counts_do_not_overflow() {
        let max = u64::MAX;
        assert_eq!(count_keys(&format!("db0:keys={max},x\r\ndb1:keys=9,x\r\ndb2:keys=\r\ndbx")), max);
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        torment(b"", |_| open(INFO), check).await;
    }
}
