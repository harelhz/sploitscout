//! JDWP, the Java debugger. Whoever reaches it controls the program, so an answer is all it takes.
//!
//! After the handshake we only ask for the version of the Java machine. One effect cannot be avoided: a
//! program that waits for its debugger starts to run when we leave.

use super::dialog::{Reader, Wire, converse, metasploit};
use crate::model::{Command, Issue, Port};
use crate::net::{Target, printable};

const HANDSHAKE: &[u8] = b"JDWP-Handshake";
/// Length, our id 1, no flags, then command 1 of group 1: VirtualMachine.Version.
const ASK_VERSION: &[u8] = b"\0\0\0\x0b\0\0\0\x01\0\x01\x01";

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(HANDSHAKE).await?;
    if wire.read(HANDSHAKE.len()).await? != HANDSHAKE {
        return None;
    }
    wire.send(ASK_VERSION).await?;
    let mut was_waiting = false;
    let answer = loop {
        let header = wire.read(11).await?;
        let mut r = Reader(&header);
        let (length, id, flags) = (r.u32()?, r.u32()?, r.u8()?);
        let body = wire.read(length.checked_sub(11)? as usize).await?;
        // The program may report events in between. Only answers have the top bit set.
        if id == 1 && flags & 0x80 != 0 {
            break body;
        }
        // Events start with 2 when the whole program stands still.
        was_waiting |= body.first() == Some(&2);
    };
    port.issue(open_issue(target));
    if was_waiting {
        port.note("behaviour", "the program was waiting for a debugger, and our visit has started it");
    }
    port.note("java", read_version(&answer)?);
    Some(())
}

/// The name and version of the Java machine: "OpenJDK 64-Bit Server VM 11.0.33".
fn read_version(answer: &[u8]) -> Option<String> {
    let mut r = Reader(answer);
    let mut text = |skip: usize| {
        r.take(skip)?;
        let length = r.u32()?;
        Some(printable(r.take(length as usize)?, 60))
    };
    text(0)?; // the same facts in a long sentence
    let version = text(8)?; // after two numbers with the version of the protocol
    Some(format!("{} {version}", text(0)?))
}

fn open_issue(target: &Target) -> Issue {
    Issue {
        id: "jdwp-open".into(),
        title: "Java debugger open to anyone".into(),
        what:
            "Anyone can take control of the Java program behind it and make it run commands on the machine."
                .into(),
        score: 95,
        commands: vec![
            Command::new(
                metasploit("exploit/multi/misc/java_jdwp_debugger", target, "check"),
                "confirms it. For a shell, set LHOST to your own IP and type run",
            ),
            Command::new(
                format!("jdb -attach {}:{}", target.url_host(), target.port),
                "opens the debugger by hand",
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{learn, serve, torment};

    // Both sent by a real OpenJDK 11. The event comes from a program that waits for its debugger.
    const EVENT: &[u8] = b"\0\0\0\x1d\0\0\0\0\0@d\x02\0\0\0\x01Z\0\0\0\0\0\0\0\0\0\0\0\x01";
    const VERSION: &[u8] = b"\0\0\0\xde\0\0\0\x01\x80\0\0\0\0\0\x9eJava Debug Wire Protocol (Reference \
        Implementation) version 11.0\nJVM Debug Interface version 11.0\nJVM version 11.0.33.1 (OpenJDK 64-Bit \
        Server VM, mixed mode)\0\0\0\x0b\0\0\0\0\0\0\0\t11.0.33.1\0\0\0\x18OpenJDK 64-Bit Server VM";

    fn server(request: &[u8]) -> Vec<u8> {
        match request {
            HANDSHAKE => HANDSHAKE.to_vec(),
            ASK_VERSION => [EVENT, VERSION].concat(),
            _ => vec![],
        }
    }

    #[tokio::test]
    async fn an_open_debugger_is_reported() {
        let target = serve(b"", server).await;
        let port = learn(&target, check).await;
        assert_eq!(port.issues[0].score, 95);
        assert_eq!(port.issues[0].commands[1].run, format!("jdb -attach 127.0.0.1:{}", target.port));
        assert!(port.notes[0].text.contains("our visit has started it"));
        assert_eq!(port.notes[1].text, "OpenJDK 64-Bit Server VM 11.0.33.1");
    }

    #[test]
    fn broken_versions_are_survived() {
        let body = &VERSION[11..];
        for end in 0..body.len() {
            assert_eq!(read_version(&body[..end]), None);
        }
        assert_eq!(read_version(&[0xff; 200]), None);
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        torment(b"", server, check).await;
    }
}
