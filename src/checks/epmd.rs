//! epmd (port 4369), the phone book of Erlang programs such as RabbitMQ, ejabberd and CouchDB.
//!
//! One question, NAMES, lists every program and the port where it talks to its peers.

use super::dialog::{Wire, converse};
use crate::model::Port;
use crate::net::{Target, printable};

const NAMES: &[u8] = b"\0\x01n";

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(NAMES).await?;
    let programs = read_names(&wire.read_all().await)?;
    if programs.is_empty() {
        return None;
    }
    let list: Vec<String> =
        programs.iter().map(|(name, number)| format!("{name} on port {number}")).collect();
    port.hot(
        "erlang",
        format!(
            "{}. Whoever knows the secret cookie (often in a file called .erlang.cookie) can run commands there",
            list.join(", ")
        ),
    );
    if programs.iter().any(|(name, _)| name == "couchdb") {
        port.hot("couchdb", "before version 3.2.2 the cookie was \"monster\" by default (CVE-2022-24706)");
    }
    Some(())
}

/// Four bytes with epmd's own port number, then lines like "name rabbit at port 25672".
fn read_names(answer: &[u8]) -> Option<Vec<(String, u16)>> {
    let text = String::from_utf8_lossy(answer.get(4..)?);
    let programs = text.lines().filter_map(|line| {
        let (name, number) = line.strip_prefix("name ")?.split_once(" at port ")?;
        Some((printable(name.as_bytes(), 40), number.trim().parse().ok()?))
    });
    Some(programs.take(20).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    const ANSWER: &[u8] = b"\0\0\x11\x11name rabbit at port 25672\nname couchdb at port 41233\n";

    #[tokio::test]
    async fn programs_are_listed() {
        let server: Reply = |request| if request == NAMES { ANSWER.to_vec() } else { vec![] };
        let port = learn(&serve(b"", server).await, check).await;
        assert!(port.notes[0].text.starts_with("rabbit on port 25672, couchdb on port 41233. "));
        assert!(port.notes[1].text.contains("CVE-2022-24706"));
        torment(b"", server, check).await;
    }

    #[test]
    fn odd_lines_are_skipped() {
        let answer =
            b"\0\0\x11\x11name \x1b[2J at port 1\nname x at port 99999\nname y\njunk\nname z at port 5";
        assert_eq!(read_names(answer).unwrap(), [("[2J".to_string(), 1), ("z".to_string(), 5)]);
        assert_eq!(read_names(b"\0\0\x11"), None);
    }
}
