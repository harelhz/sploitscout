//! Java RMI (port 1099 and others): confirms it, and lists the programs a registry offers.
//!
//! After the handshake we call the one method of a registry that only reads, `list()`. The answer is a
//! serialised Java array of strings, so a small strict parser is enough.

use super::dialog::{Reader, Wire, converse, metasploit, nmap};
use crate::model::{Command, Issue, Port, Software};
use crate::net::{Target, printable};

/// "JRMI", version 2, stream protocol.
const HELLO: &[u8] = b"JRMI\0\x02K";
/// Our own address, which nobody checks. Then a call (P) in Java's serialisation format: object 0 is the
/// registry, method 1 is list(), and the last 8 bytes are the fingerprint of the registry's interface.
const LIST: &[u8] = b"\0\0\0\0\0\0P\xac\xed\0\x05w\x22\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\
    \x44\x15\x4d\xc9\xd4\xe6\x3b\xdf";
/// How a normal answer starts, up to the number of the call.
const ANSWER: &[u8] = b"Q\xac\xed\0\x05w\x0f\x01";

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(HELLO).await?;
    // N for yes, then our address as the server sees it.
    let header = wire.read(3).await?;
    let mut r = Reader(&header);
    if r.u8()? != b'N' {
        return None;
    }
    wire.read(usize::from(r.u16()?) + 4).await?;
    port.add_software(Software::new("Java RMI", "", "rmi handshake"));

    wire.send(LIST).await?;
    let answer = wire.read_all().await;
    if memchr::memmem::find(&answer, b"java.rmi.NoSuchObjectException").is_some() {
        port.note("rmi", "a single Java object, not the registry that lists them");
    }
    let names = read_names(&answer)?;
    if names.is_empty() {
        port.note("names", "none registered");
        return None;
    }
    port.hot("names", printable(names.join(", ").as_bytes(), 300));
    port.issue(open_issue(target, &names));
    Some(())
}

fn read_names(answer: &[u8]) -> Option<Vec<String>> {
    let mut r = Reader(answer);
    let start = r.take(ANSWER.len())?;
    r.take(14)?; // number of the call
    let class = r.take(23)?;
    if start != ANSWER || class != b"ur\0\x13[Ljava.lang.String;" {
        return None;
    }
    r.take(11)?; // fingerprint, flags and fields of the class
    // Where to download the class from, or null.
    if r.u8()? == b't' {
        let length = r.u16()?;
        r.take(length.into())?;
    }
    if r.take(2)? != b"xp" {
        return None;
    }
    (0..r.u32()?)
        .map(|_| {
            let (kind, length) = (r.u8()?, r.u16()?);
            let name = r.take(length.into())?;
            (kind == b't').then(|| printable(name, 60))
        })
        .collect()
}

fn open_issue(target: &Target, names: &[String]) -> Issue {
    let some = names[..names.len().min(3)].join(", ");
    if names.iter().any(|name| name == "jmxrmi") {
        return Issue {
            id: "jmx-reachable".into(),
            title: "Java management console (JMX) is reachable".into(),
            what:
                "It controls the Java program behind it. If it asks for no password, anyone can run commands \
                 through it."
                    .into(),
            score: 60,
            commands: vec![Command::new(
                metasploit("exploit/multi/misc/java_jmx_server", target, "check"),
                "tests if it wants a password. If not, set LHOST to your own IP and type run",
            )],
        };
    }
    Issue {
        id: "rmi-registry-open".into(),
        title: "Java RMI registry open to anyone".into(),
        what: format!(
            "Anyone can list the Java programs registered here ({some}) and try to use them. Very old Java \
             versions also run code that is sent to them this way."
        ),
        score: 50,
        commands: vec![
            Command::new(
                nmap(target, "rmi-dumpregistry"),
                "shows the class and the address behind each name",
            ),
            Command::new(
                metasploit("auxiliary/scanner/misc/java_rmi_server", target, "run"),
                "tests if this Java is old enough to run your code",
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    // All of these were sent by a real OpenJDK 11.
    const WELCOME: &[u8] = b"N\0\x09127.0.0.1\0\0\x8b,";
    const EMPTY: &[u8] =
        b"Q\xac\xed\0\x05w\x0f\x01\x18V\x11M\0\0\x01\xa2\xa9\xaf{n\x80\x01ur\0\x13[Ljava.lang.\
        String;\xad\xd2V\xe7\xe9\x1d{G\x02\0\0pxp\0\0\0\0";
    const TWO: &[u8] =
        b"Q\xac\xed\0\x05w\x0f\x01\x82_\xaf#\0\0\x01\xa2\xa9\xaf{p\x80\x03ur\0\x13[Ljava.lang.\
        String;\xad\xd2V\xe7\xe9\x1d{G\x02\0\0pxp\0\0\0\x02t\0\x0eaccounts/admint\0\x0cHelloService";
    const JMX: &[u8] =
        b"Q\xac\xed\0\x05w\x0f\x01\xba\x11b\xbe\0\0\x01\xa2\xa9\xaf{\xe0\x80\x03ur\0\x13[Ljava.\
        lang.String;\xad\xd2V\xe7\xe9\x1d{G\x02\0\0pxp\0\0\0\x01t\0\x06jmxrmi";
    const NO_SUCH_OBJECT: &[u8] =
        b"Q\xac\xed\0\x05w\x0f\x02\x82_\xaf#\0\0\x01\xa2\xa9\xaf{p\x80\x04sr\0\x1ejava\
        .rmi.NoSuchObjectException[\xdc\xd1\x8c\x01\x04P\x19\x02\0\0pxr";

    fn server(request: &[u8], answer: &[u8]) -> Vec<u8> {
        match request {
            HELLO => WELCOME.to_vec(),
            LIST => answer.to_vec(),
            _ => vec![],
        }
    }

    #[tokio::test]
    async fn registered_programs_are_listed() {
        let cases: [(Reply, &str, u8); 4] = [
            (|r| server(r, TWO), "accounts/admin, HelloService", 50),
            (|r| server(r, JMX), "jmxrmi", 60),
            (|r| server(r, EMPTY), "none registered", 0),
            (|r| server(r, NO_SUCH_OBJECT), "a single Java object, not the registry that lists them", 0),
        ];
        for (reply, note, score) in cases {
            let port = learn(&serve(b"", reply).await, check).await;
            assert_eq!(port.software[0].label(), "Java RMI");
            assert_eq!(port.notes[0].text, note);
            assert_eq!(port.issues.first().map_or(0, |i| i.score), score);
        }
    }

    #[test]
    fn a_download_address_is_skipped() {
        let mut answer = TWO.to_vec();
        let null = memchr::memmem::find(&answer, b"\x02\0\0pxp").unwrap() + 3;
        answer.splice(null..null + 1, *b"t\0\x04http");
        assert_eq!(read_names(&answer).unwrap(), ["accounts/admin", "HelloService"]);
    }

    #[test]
    fn broken_answers_are_survived() {
        for end in 0..TWO.len() {
            assert_eq!(read_names(&TWO[..end]), None);
            for byte in [0, b't', 0xff] {
                let mut bent = TWO.to_vec();
                bent[end] = byte;
                read_names(&bent);
            }
        }
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        torment(b"", |r| server(r, TWO), check).await;
    }
}
