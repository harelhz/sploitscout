//! X11, the Linux desktop, listening on the network: display 0 is port 6000, display 1 is 6001...
//!
//! We introduce ourselves without a key. An open server answers with its vendor and release number.

use super::dialog::{Reader, Wire, converse, metasploit};
use crate::model::{Command, Issue, Port, Software};
use crate::net::{Target, printable};

/// Little-endian, protocol 11.0, no key. New servers refuse the other byte order.
const HELLO: &[u8] = b"l\0\x0b\0\0\0\0\0\0\0\0\0";

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(HELLO).await?;
    let header = wire.read(8).await?;
    let mut r = Reader(&header);
    let (status, _, major, _, words) = (r.u8()?, r.u8()?, r.u16_le()?, r.u16_le()?, r.u16_le()?);
    if major != 11 {
        return None;
    }
    let body = wire.read(usize::from(words) * 4).await?;
    match status {
        0 => {
            let reason = printable(&body, 100);
            // "No protocol specified" means that we should have sent a key.
            let wants_key = ["protocol specified", "uthoriz"].iter().any(|words| reason.contains(words));
            let summary = if wants_key { "it wants a key we do not have" } else { "refused" };
            port.note("access", format!("{summary}: {reason}"));
        }
        1 => {
            let (release, vendor) = read_setup(&body)?;
            if vendor.contains("X.Org") {
                port.add_software(Software::new("X.Org", xorg_version(release), "x11 setup"));
            } else {
                port.note("server", format!("{vendor} {release}"));
            }
            port.issue(open_issue(target));
        }
        _ => {}
    }
    Some(())
}

fn read_setup(body: &[u8]) -> Option<(u32, String)> {
    let mut r = Reader(body);
    let release = r.u32_le()?;
    r.take(12)?; // resource numbers
    let length = r.u16_le()?;
    r.take(14)?; // sizes, byte orders and key codes
    Some((release, printable(r.take(length.into())?, 60)))
}

/// 12013000 is version 1.20.13. The next one was called 21.1 but kept a 1 in front: 12101004 is 21.1.4.
fn xorg_version(release: u32) -> String {
    let (major, minor) = (release / 10_000_000, release / 100_000 % 100);
    let (patch, build) = (release / 1000 % 100, release % 1000);
    if major == 1 && minor > 20 {
        format!("{minor}.{patch}.{build}")
    } else {
        format!("{major}.{minor}.{patch}")
    }
}

fn open_issue(target: &Target) -> Issue {
    let commands = match target.port.checked_sub(6000) {
        Some(display) => vec![
            Command::new(
                format!(
                    "xwd -root -silent -display {}:{display} -out screen.xwd && xwud -in screen.xwd",
                    target.url_host()
                ),
                "takes a picture of the screen and shows it",
            ),
            Command::new(
                metasploit("auxiliary/gather/x11_keyboard_spy", target, "run"),
                "shows every key that is typed on it",
            ),
            Command::new(
                metasploit("exploit/unix/x11/x11_keyboard_exec", target, "show options"),
                "types commands into a terminal it opens there. Set LHOST to your own IP and type run",
            ),
        ],
        None => vec![],
    };
    Issue {
        id: "x11-open".into(),
        title: "X11 desktop open to anyone".into(),
        what: "Anyone can watch this screen, read every key typed on it, and type commands into it.".into(),
        score: 90,
        commands,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    // Both recorded from real servers (from the tests of Metasploit).
    const REFUSED: &[u8] =
        b"\0\x40\x0b\0\0\0\x10\0Authorization required, but no authorization protocol specified\n";
    const ACCEPTED: &[u8] = b"\x01\0\x0b\0\0\0\x57\x09\x8c\xa5\xb8\0\0\0\0\x01\xff\xff\x1f\0\0\x01\0\0\x14\0\
        \xff\xff\x01\x07\0\0  \x08\xff\0\0\0\0The X.Org Foundation\x01\x01 \0\0\0\0\0\x04\x08 \0\0\0\0\0";

    fn open_server(request: &[u8]) -> Vec<u8> {
        assert_eq!(request, HELLO);
        let mut answer = ACCEPTED.to_vec();
        answer.resize(8 + 0x957 * 4, 0); // screens and colours
        answer
    }

    #[tokio::test]
    async fn an_open_screen_is_reported() {
        let mut target = serve(b"", open_server).await;
        let port = learn(&target, check).await;
        assert_eq!(port.software[0].label(), "X.Org 21.1.4");
        assert_eq!((port.issues[0].score, port.issues[0].commands.len()), (90, 3));
        target.port = 6001;
        assert!(open_issue(&target).commands[0].run.contains("-display 127.0.0.1:1 "));
        target.port = 5999;
        assert!(open_issue(&target).commands.is_empty());
    }

    #[tokio::test]
    async fn a_refusal_is_explained() {
        let port = learn(&serve(b"", |_| REFUSED.to_vec()).await, check).await;
        assert!(port.issues.is_empty());
        assert!(port.notes[0].text.contains("Authorization required"));
    }

    #[test]
    fn release_numbers_become_versions() {
        for (release, version) in [(12_013_000, "1.20.13"), (12_101_004, "21.1.4"), (60_802_000, "6.8.2")] {
            assert_eq!(xorg_version(release), version);
        }
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        let short: Reply = |_| [b"\x01\0\x0b\0\0\0\x0d\0", &ACCEPTED[8..60]].concat();
        torment(b"", short, check).await;
        for end in 0..ACCEPTED.len() - 8 {
            read_setup(&ACCEPTED[8..8 + end]);
        }
    }
}
