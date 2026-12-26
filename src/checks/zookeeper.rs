//! ZooKeeper, which keeps settings for other programs (Kafka, Solr, Hadoop): version, machine, contents.
//!
//! The words `srvr` and `envi` get a page of text each. Then we open a session like any other client,
//! list the top of the tree and close the session.

use super::dialog::{Reader, Wire, converse};
use crate::model::{Command, Issue, Port, Software};
use crate::net::{Target, printable};

/// Protocol 0, a session of 4 seconds, no earlier session and an empty password for it.
const CONNECT: &[u8] = b"\0\0\0\x2c\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x0f\xa0\0\0\0\0\0\0\0\0\0\0\0\x10\
    \0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
/// Request 1, getChildren (8) of "/" without watching it for changes.
const LIST_ROOT: &[u8] = b"\0\0\0\x0e\0\0\0\x01\0\0\0\x08\0\0\0\x01/\0";
/// Request 2, closeSession (-11).
const CLOSE: &[u8] = b"\0\0\0\x08\0\0\0\x02\xff\xff\xff\xf5";

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let status = ask(target, port.tls, b"srvr").await?;
    if let Some(version) = field(&status, "Zookeeper version: ") {
        // "3.4.9-1757313, built on 08/23/2016 06:50 GMT": the part after the dash names the source code.
        let version = version.split(',').next()?;
        let version = version.rsplit_once('-').map_or(version, |(number, _)| number);
        port.add_software(Software::new("ZooKeeper", version, "zookeeper srvr"));
    }
    // Newer versions only answer this one if the administrator allows it.
    let system = ask(target, port.tls, b"envi").await?;
    if let Some(name) = field(&system, "host.name=") {
        port.add_name(&name);
        port.note("hostname", name);
    }
    if let Some(user) = field(&system, "user.name=") {
        port.note("runs as", user);
    }
    if port.os.is_none() {
        port.os = field(&system, "os.name=")
            .map(|name| format!("{name} {}", field(&system, "os.version=").unwrap_or_default()));
    }
    let names = list_root(target, port.tls).await?;
    port.issue(open_issue(target, &names)?);
    Some(())
}

/// Every word gets its own connection, which the server closes after the answer.
async fn ask(target: &Target, tls: bool, word: &[u8]) -> Option<String> {
    let mut wire = Wire::open(target, tls).await?;
    wire.send(word).await?;
    Some(String::from_utf8_lossy(&wire.read_all().await).into_owned())
}

/// The rest of the line that starts with `name`.
fn field(text: &str, name: &str) -> Option<String> {
    let value = text.lines().find_map(|line| line.strip_prefix(name))?;
    Some(printable(value.as_bytes(), 80)).filter(|v| !v.is_empty())
}

async fn list_root(target: &Target, tls: bool) -> Option<Vec<String>> {
    let mut wire = Wire::open(target, tls).await?;
    wire.send(CONNECT).await?;
    read_packet(&mut wire).await?;
    wire.send(LIST_ROOT).await?;
    let answer = read_packet(&mut wire).await?;
    wire.send(CLOSE).await;
    read_names(&answer)
}

async fn read_packet(wire: &mut Wire) -> Option<Vec<u8>> {
    let length = Reader(&wire.read(4).await?).u32()?;
    wire.read(length as usize).await
}

fn read_names(answer: &[u8]) -> Option<Vec<String>> {
    let mut r = Reader(answer);
    let (request, _, error) = (r.u32()?, r.take(8)?, r.u32()?);
    if (request, error) != (1, 0) {
        return None;
    }
    (0..r.u32()?)
        .map(|_| {
            let length = r.u32()?;
            Some(printable(r.take(length as usize)?, 40))
        })
        .collect()
}

fn open_issue(target: &Target, names: &[String]) -> Option<Issue> {
    // Every server has this one.
    let own: Vec<&str> = names.iter().map(String::as_str).filter(|n| *n != "zookeeper").collect();
    if own.len() == names.len() {
        return None;
    }
    let (score, contents) = match own.len() {
        0 => (45, "It is empty right now.".to_string()),
        n => (75, format!("It holds {n} entries at the top, such as {}.", own[..n.min(4)].join(", "))),
    };
    Some(Issue {
        id: "zookeeper-no-password".into(),
        title: "ZooKeeper needs no password".into(),
        what: format!(
            "Other programs keep their settings here, sometimes with passwords, and anyone can look through \
             them. {contents}"
        ),
        score,
        commands: vec![Command::new(
            format!("zkCli.sh -server {}:{}", target.url_host(), target.port),
            "opens a prompt (from the zookeeper package). Type: ls / to list, get /NAME to read",
        )],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    const SRVR: &[u8] =
        b"Zookeeper version: 3.4.9-1757313, built on 08/23/2016 06:50 GMT\nLatency min/avg/max: \
        0/0/20\nReceived: 2267148\nSent: 2269515\nConnections: 6\nOutstanding: 0\nZxid: 0x300000c6c\n\
        Mode: follower\nNode count: 1041\n";
    const ENVI: &[u8] = b"Environment:\nzookeeper.version=3.4.9-1757313, built on 08/23/2016 06:50 GMT\n\
        host.name=zk1.corp.htb\njava.version=1.8.0_162\njava.vendor=Oracle Corporation\nos.name=Linux\n\
        os.arch=amd64\nos.version=3.10.62-ltsi\nuser.name=root\nuser.home=/root/\n";

    fn names(names: &[&str]) -> Vec<u8> {
        let mut body = b"\0\0\0\x01\0\0\0\x03\0\0\x0c\x6c\0\0\0\0".to_vec();
        body.extend((names.len() as u32).to_be_bytes());
        for name in names {
            body.extend((name.len() as u32).to_be_bytes());
            body.extend(name.as_bytes());
        }
        [&(body.len() as u32).to_be_bytes(), &body[..]].concat()
    }

    fn server(request: &[u8], tree: &[&str]) -> Vec<u8> {
        match request {
            b"srvr" => SRVR.to_vec(),
            b"envi" => ENVI.to_vec(),
            // Protocol 0, a session of 4 seconds, its number and a password of 16 bytes.
            CONNECT => {
                [&b"\0\0\0\x24\0\0\0\0\0\0\x0f\xa0\x01\0\0\0\0\0\0\x07\0\0\0\x10"[..], &[7; 16]].concat()
            }
            LIST_ROOT => names(tree),
            _ => vec![],
        }
    }

    #[tokio::test]
    async fn an_open_tree_is_reported() {
        let target = serve(b"", |r| server(r, &["zookeeper", "brokers", "config"])).await;
        let port = learn(&target, check).await;
        assert_eq!(port.software[0].label(), "ZooKeeper 3.4.9");
        assert_eq!(port.names, ["zk1.corp.htb"]);
        assert_eq!(port.os.as_deref(), Some("Linux 3.10.62-ltsi"));
        assert_eq!(port.notes[1].text, "root");
        assert_eq!(port.issues[0].score, 75);
        assert!(port.issues[0].what.ends_with("It holds 2 entries at the top, such as brokers, config."));

        let port = learn(&serve(b"", |r| server(r, &["zookeeper"])).await, check).await;
        assert_eq!(port.issues[0].score, 45, "an empty tree is worth less");
    }

    #[tokio::test]
    async fn a_careful_server_still_tells_its_version() {
        let careful: Reply = |request| match request {
            b"srvr" => b"Zookeeper version: 3.5.3-beta-8ce24f9e675c, built on 04/03/2017\nMode: standalone\n"
                .to_vec(),
            b"envi" => b"envi is not executed because it is not in the whitelist.\n".to_vec(),
            _ => vec![],
        };
        let port = learn(&serve(b"", careful).await, check).await;
        assert_eq!(port.software[0].label(), "ZooKeeper 3.5.3-beta");
        assert!(port.issues.is_empty() && port.notes.is_empty() && port.os.is_none());
    }

    #[test]
    fn broken_lists_are_survived() {
        let good = names(&["zookeeper", "kafka"]);
        for end in 4..good.len() {
            assert_eq!(read_names(&good[4..end]), None);
        }
        assert_eq!(read_names(b"\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\xff\xff\xff\xff\0\0\0\0"), None);
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        torment(b"", |r| server(r, &["zookeeper", "brokers"]), check).await;
    }
}
