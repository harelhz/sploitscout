//! ADB (port 5555), the debug port of Android phones, TVs and boxes.
//!
//! We introduce ourselves and read who answers. A device that lets everybody in says so right away,
//! the others ask for a key first.

use super::dialog::{Reader, Wire, converse};
use crate::model::{Command, Issue, Port, Software};
use crate::net::{Target, printable};

/// CNXN, protocol version, largest message, then length, checksum and magic number of "host::".
const HELLO: &[u8] = b"CNXN\0\0\0\x01\0\x10\0\0\x07\0\0\0\x32\x02\0\0\xbc\xb1\xa7\xb1host::\0";

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(HELLO).await?;
    let header = wire.read(24).await?;
    let mut header = Reader(&header);
    let kind = header.take(4)?;
    header.take(8)?;
    let about = wire.read(header.u32_le()?.min(4096) as usize).await?;
    // "device::ro.product.name=x;ro.product.model=Pixel 4;ro.product.device=y;features=..."
    let about = String::from_utf8_lossy(&about).into_owned();
    let state = about.split(':').next().unwrap_or_default();
    let closed = match kind {
        b"CNXN" if state == "device" => None,
        b"CNXN" if matches!(state, "recovery" | "sideload" | "rescue") => Some("it waits for an update"),
        b"AUTH" => Some("the owner has to accept your computer on the screen of the device first"),
        b"STLS" => Some("only computers that were paired with the device get in"),
        _ => return None,
    };
    port.add_software(Software::new("Android Debug Bridge", "", "adb"));
    port.os = Some("Android".into());
    if let Some(why) = closed {
        port.note("login", why);
        return Some(());
    }
    let model =
        about.split(';').find_map(|part| part.split_once("ro.product.model=")).map(|(_, model)| model);
    let model = model.map(|m| printable(m.as_bytes(), 40)).filter(|m| !m.is_empty());
    port.note("device", model.as_deref().unwrap_or_default());
    let at = format!("{}:{}", target.url_host(), target.port);
    port.issue(Issue {
        id: "adb-open".into(),
        title: "Android debug port is open".into(),
        what: "Anyone who connects gets a command line on this device. It asks for no password, and nothing \
               shows up on its screen."
            .into(),
        score: 96,
        commands: vec![Command::new(
            format!("adb connect {at} && adb -s {at} shell"),
            "opens the command line",
        )],
    });
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    fn message(kind: &[u8], data: &[u8]) -> Vec<u8> {
        [kind, &[0; 8], &(data.len() as u32).to_le_bytes(), &[0; 8], data].concat()
    }

    #[tokio::test]
    async fn an_open_device() {
        let device: Reply = |request| match request {
            HELLO => message(b"CNXN", b"device::ro.product.name=a;ro.product.model=Pixel 4;features=x\0"),
            _ => vec![],
        };
        let port = learn(&serve(b"", device).await, check).await;
        assert_eq!((port.issues[0].id.as_str(), port.os.as_deref()), ("adb-open", Some("Android")));
        assert_eq!(port.notes[0].text, "Pixel 4");
        torment(b"", device, check).await;
    }

    #[tokio::test]
    async fn a_device_that_asks_first() {
        let device: Reply = |_| message(b"AUTH", &[7; 20]);
        let port = learn(&serve(b"", device).await, check).await;
        assert!(port.issues.is_empty() && port.notes[0].text.contains("accept"));
    }
}
