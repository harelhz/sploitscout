//! MySQL and MariaDB: which one, its version and how it checks passwords.
//!
//! The server introduces itself before any login, so reading its greeting is enough.

use super::dialog::{Reader, Wire, converse, distro};
use crate::model::{Port, Software};
use crate::net::{Target, printable};

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    let header = wire.read(4).await?;
    // Three bytes of length, then a packet counter.
    let length = Reader(&header).u32_le()? & 0xff_ffff;
    read_greeting(&wire.read(length as usize).await?, port)
}

fn read_greeting(packet: &[u8], port: &mut Port) -> Option<()> {
    let mut r = Reader(packet);
    match r.u8()? {
        0xff => read_refusal(r.u16_le()?, &printable(r.0, 150), port),
        10 => {
            let version = printable(r.until_zero()?, 80);
            // MariaDB used to pretend to be MySQL 5.5.5 so that old programs would accept it.
            let (product, version) = match version.strip_prefix("5.5.5-") {
                Some(real) => ("MariaDB", real),
                None if version.contains("MariaDB") => ("MariaDB", version.as_str()),
                None => ("MySQL", version.as_str()),
            };
            port.add_software(Software::new(product, version.replace("-MariaDB", ""), "mysql greeting"));
            if port.os.is_none() {
                port.os = distro(version);
            }
            // Connection number, first part of the challenge, capabilities, language and status.
            r.take(4 + 8 + 1 + 2 + 1 + 2 + 2)?;
            let challenge = r.u8()? as usize;
            r.take(10 + challenge.saturating_sub(8).max(13))?;
            // The method name lacks its closing zero in a few old versions.
            let method = r.0.split(|b| *b == 0).next()?;
            port.note("login method", printable(method, 40));
        }
        _ => {}
    }
    Some(())
}

/// The server hung up on us before the login and said why.
fn read_refusal(code: u16, message: &str, port: &mut Port) {
    let product = if message.contains("MariaDB") { "MariaDB" } else { "MySQL" };
    let reason = match code {
        1130 => {
            "only certain machines may connect, and yours is not one of them. Try again from inside the network"
        }
        1129 => "it blocked your address after too many failed connections",
        1040 => "it has too many connections right now, so try again later",
        _ => message,
    };
    port.add_software(Software::new(product, "", "mysql greeting"));
    port.note("access", reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{learn, serve, torment};
    use crate::model::Proto;

    /// Sent by a real MySQL 5.5.8 (from the tests of the Go MySQL driver).
    const REAL: &[u8] = b"\x0a5.5.8\0\xa5\0\0\0<F?:Dh\"a\0\xdf\xf7!\x02\0\x0f\x80\x15\0\0\0\0\0\0\0\0\0\0\
        bxr/UKmc3M2@\0mysql_native_password";

    fn greeting(version: &str, method: &str) -> Vec<u8> {
        let mut packet = vec![10];
        packet.extend(version.as_bytes());
        packet.extend(
            b"\0\x08\0\0\0abcdefgh\0\xff\xff\xff\x02\0\xff\xdf\x15\0\0\0\0\0\0\0\0\0\0abcdefghijkl\0",
        );
        packet.extend(method.as_bytes());
        packet.push(0);
        packet
    }

    fn read(packet: &[u8]) -> Port {
        let mut port = Port::new(3306, Proto::Tcp);
        read_greeting(packet, &mut port);
        port
    }

    #[test]
    fn greetings_are_read() {
        let cases = [
            (REAL.to_vec(), "MySQL 5.5.8", "mysql_native_password", None),
            (
                greeting("8.0.36-0ubuntu0.22.04.1", "caching_sha2_password"),
                "MySQL 8.0.36-0ubuntu0.22.04.1",
                "caching_sha2_password",
                Some("Ubuntu 22.04"),
            ),
            (
                greeting("5.5.5-10.3.23-MariaDB-0+deb10u1", "mysql_native_password"),
                "MariaDB 10.3.23-0+deb10u1",
                "mysql_native_password",
                Some("Debian 10"),
            ),
            (
                greeting("11.4.2-MariaDB-ubu2404", "mysql_native_password"),
                "MariaDB 11.4.2-ubu2404",
                "mysql_native_password",
                Some("Ubuntu 24.04"),
            ),
        ];
        for (packet, software, method, os) in cases {
            let port = read(&packet);
            assert_eq!(port.software[0].label(), software);
            assert_eq!((port.notes[0].text.as_str(), port.os.as_deref()), (method, os));
        }
    }

    #[test]
    fn refusals_are_explained() {
        let port = read(b"\xffj\x04Host '10.10.14.2' is not allowed to connect to this MariaDB server");
        assert_eq!(port.software[0].label(), "MariaDB");
        assert!(port.notes[0].text.starts_with("only certain machines may connect"));
        assert!(
            read(b"\xffi\x04Host 'x' is blocked because of").notes[0].text.contains("blocked your address")
        );
        assert_eq!(read(b"\xff\x1d\x04Server shutdown\x1b[31m").notes[0].text, "Server shutdown [31m");
    }

    #[tokio::test]
    async fn the_greeting_arrives_over_the_network() {
        let packet = [&[REAL.len() as u8, 0, 0, 0], REAL].concat();
        assert_eq!(learn(&serve(&packet, |_| vec![]).await, check).await.software[0].version, "5.5.8");
        torment(&packet, |_| vec![], check).await;
    }

    #[test]
    fn broken_greetings_are_survived() {
        for end in 0..REAL.len() {
            read(&REAL[..end]);
        }
    }
}
