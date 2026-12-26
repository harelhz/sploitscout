//! AMQP message brokers such as RabbitMQ: product, version, platform and machine name.
//!
//! We say which protocol we speak. The server then introduces itself, before any login.

use super::dialog::{Reader, Wire, converse};
use crate::model::{Port, Software};
use crate::net::{Target, printable};

/// Protocol 0-9-1.
const HELLO: &[u8] = b"AMQP\0\0\x09\x01";

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    wire.send(HELLO).await?;
    // Kind of frame, two bytes of channel number and the length.
    let header = wire.read(7).await?;
    let mut r = Reader(&header);
    r.take(3)?;
    read_start(&wire.read(r.u32()? as usize).await?, port)
}

fn read_start(body: &[u8], port: &mut Port) -> Option<()> {
    let mut r = Reader(body);
    // Method 10 of group 10 is connection.start.
    if r.u32()? != 0x000a_000a {
        return None;
    }
    r.take(2)?; // protocol version
    let table = read_table(long_text(&mut r)?);
    let methods = printable(long_text(&mut r)?, 100);

    let property = |name: &str| table.iter().find(|(key, _)| key == name).map_or("", |(_, value)| value);
    port.add_software(Software::new(property("product"), property("version"), "amqp greeting"));
    port.note("platform", property("platform"));
    // Like "rabbit@mq01.site.htb".
    let node = property("cluster_name");
    port.note("node", node);
    port.add_name(node.rsplit('@').next()?);
    if methods.contains("ANONYMOUS") {
        port.note(
            "login",
            "offers a login without a password, which usually only works on the machine itself",
        );
    } else {
        port.note("login", format!("a password is required ({methods})"));
    }
    Some(())
}

fn long_text<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    let length = r.u32()?;
    r.take(length as usize)
}

/// Names and values. Only the values that are text make sense here.
fn read_table(table: &[u8]) -> Vec<(String, String)> {
    let mut r = Reader(table);
    std::iter::from_fn(|| {
        let length = r.u8()?;
        let name = printable(r.take(length.into())?, 40);
        let value = match r.u8()? {
            b'S' | b'F' | b'A' | b'x' => long_text(&mut r)?,
            b'V' => b"",
            b't' | b'b' | b'B' => r.take(1)?,
            b's' | b'u' | b'U' => r.take(2)?,
            b'i' | b'I' | b'f' => r.take(4)?,
            b'D' => r.take(5)?,
            b'l' | b'L' | b'd' | b'T' => r.take(8)?,
            _ => return None,
        };
        Some((name, printable(value, 100)))
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};

    fn entry(name: &str, kind: u8, value: &[u8]) -> Vec<u8> {
        [&[name.len() as u8], name.as_bytes(), &[kind], value].concat()
    }

    fn long(text: &[u8]) -> Vec<u8> {
        [&(text.len() as u32).to_be_bytes(), text].concat()
    }

    /// What RabbitMQ says.
    fn start(methods: &str) -> Vec<u8> {
        let capabilities =
            [entry("publisher_confirms", b't', &[1]), entry("basic.nack", b't', &[1])].concat();
        let table = [
            entry("capabilities", b'F', &long(&capabilities)),
            entry("cluster_name", b'S', &long(b"rabbit@mq01.corp.htb")),
            entry("copyright", b'S', &long(b"Copyright (c) 2007-2022 VMware, Inc. or its affiliates.")),
            entry("platform", b'S', &long(b"Erlang/OTP 24.2.1")),
            entry("product", b'S', &long(b"RabbitMQ")),
            entry("version", b'S', &long(b"3.9.13")),
        ]
        .concat();
        let body =
            [b"\0\x0a\0\x0a\0\x09", &long(&table)[..], &long(methods.as_bytes()), &long(b"en_US")].concat();
        [&b"\x01\0\0"[..], &long(&body), b"\xce"].concat()
    }

    #[tokio::test]
    async fn rabbitmq_introduces_itself() {
        let rabbit: Reply = |request| if request == HELLO { start("PLAIN AMQPLAIN") } else { vec![] };
        let port = learn(&serve(b"", rabbit).await, check).await;
        assert_eq!(port.software[0].label(), "RabbitMQ 3.9.13");
        assert_eq!(port.names, ["mq01.corp.htb"]);
        let notes: Vec<&str> = port.notes.iter().map(|n| n.text.as_str()).collect();
        assert_eq!(
            notes,
            ["Erlang/OTP 24.2.1", "rabbit@mq01.corp.htb", "a password is required (PLAIN AMQPLAIN)"]
        );
        torment(b"", rabbit, check).await;

        let port = learn(&serve(b"", |_| start("ANONYMOUS PLAIN")).await, check).await;
        assert!(port.notes[2].text.starts_with("offers a login without a password"));
    }

    #[test]
    fn odd_tables_are_survived() {
        let table =
            [entry("n", b'l', &[0; 8]), entry("v", b'V', b""), entry("a", b'S', &long(b"b"))].concat();
        assert_eq!(read_table(&table)[2], ("a".to_string(), "b".to_string()));
        assert!(read_table(&entry("x", b'?', b"abc")).is_empty());
        assert!(read_table(&entry("x", b'S', b"\xff\xff\xff\xffabc")).is_empty());
    }
}
