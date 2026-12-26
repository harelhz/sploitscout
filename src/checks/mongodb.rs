//! MongoDB: version, system, and whether the databases can be listed without a login.
//!
//! The first question travels in the old OP_QUERY format, which every version answers. The reply says
//! if the server also speaks OP_MSG, the only format new versions accept for the other questions.

use super::dialog::{Reader, Wire, converse};
use crate::model::{Command, Issue, Port, Software};
use crate::net::{Target, printable};
use serde_json::{Map, Value};

const OP_REPLY: u32 = 1;
const OP_QUERY: u32 = 2004;
const OP_MSG: u32 = 2013;

pub async fn check(target: &Target, port: &mut Port) {
    converse(target, talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let mut wire = Wire::open(target, port.tls).await?;
    let hello = ask(&mut wire, "isMaster", false).await?;
    // Servers count their protocol revisions: 6 is MongoDB 3.6, the first with OP_MSG.
    let revision = hello["maxWireVersion"].as_u64().unwrap_or(0);
    let modern = revision >= 6;
    // In a group of servers this is the name of the one we talk to.
    port.add_name(host_part(&text(&hello["me"])));

    let build = ask(&mut wire, "buildInfo", modern).await?;
    port.add_software(Software::new("MongoDB", text(&build["version"]), "mongodb buildInfo"));

    let list = ask(&mut wire, "listDatabases", modern).await?;
    if !list["databases"].is_object() {
        let error = text(&list["errmsg"]);
        // "command listDatabases requires authentication", "Authorization failure", "need to login"
        if ["auth", "login"].iter().any(|word| error.to_lowercase().contains(word)) {
            port.note("login", "a password is required");
        } else if !error.is_empty() {
            port.note("databases", format!("not shown, because: {error}"));
        }
        return None;
    }
    let names: Vec<String> =
        values(&list["databases"]).map(|db| text(&db["name"])).filter(|n| !n.is_empty()).collect();
    port.hot("databases", printable(names.join(", ").as_bytes(), 300));
    port.issue(open_issue(target, port.tls, revision, &names));

    let info = ask(&mut wire, "hostInfo", modern).await?;
    let hostname = text(&info["system"]["hostname"]);
    port.note("hostname", host_part(&hostname));
    port.add_name(host_part(&hostname));
    // Some builds copy a whole line of /etc/os-release: PRETTY_NAME="Debian GNU/Linux 10 (buster)".
    let system = text(&info["os"]["name"]).replace("PRETTY_NAME=", "").replace('"', "");
    if port.os.is_none() && !system.is_empty() {
        port.os = Some(format!("{system} {}", text(&info["os"]["version"])).trim().to_string());
    }
    Some(())
}

fn open_issue(target: &Target, tls: bool, revision: u64, names: &[String]) -> Issue {
    let own: Vec<&str> =
        names.iter().map(String::as_str).filter(|n| !["admin", "config", "local"].contains(n)).collect();
    let (score, what) = match own.len() {
        0 => (
            60,
            "Anyone can log in and do everything, but it only holds the databases MongoDB makes for itself, \
             so there may be little to find."
                .to_string(),
        ),
        n => {
            let more = if n > 3 { format!(" and {} more", n - 3) } else { String::new() };
            let some = own[..n.min(3)].join(", ");
            (90, format!("Anyone can read and change all its data. Its databases include {some}{more}."))
        }
    };
    let options = if tls { "?tls=true&tlsInsecure=true" } else { "" };
    let url = format!("mongodb://{}:{}/{options}", target.url_host(), target.port);
    // The new shell refuses to talk to anything older than MongoDB 4.2.
    let shell = if revision < 8 { "mongo" } else { "mongosh" };
    Issue {
        id: "mongodb-no-password".into(),
        title: "MongoDB needs no password".into(),
        what,
        score,
        commands: vec![
            Command::new(
                format!("{shell} \"{url}\""),
                "opens a prompt. Type: show dbs, use NAME, show collections, db.NAME.find()",
            ),
            Command::new(
                format!("mongodump --uri=\"{url}\" --out=loot"),
                "copies all data to the folder loot",
            ),
        ],
    }
}

/// "db1.site.htb:27017" without the port.
fn host_part(member: &str) -> &str {
    member.rsplit_once(':').map_or(member, |(host, _)| host)
}

fn text(value: &Value) -> String {
    printable(value.as_str().unwrap_or("").as_bytes(), 100)
}

/// The elements of an array, which [`decode`] returns as an object with the keys "0", "1", "2"...
fn values(array: &Value) -> impl Iterator<Item = &Value> {
    array.as_object().into_iter().flat_map(Map::values)
}

/// Run a command on the admin database and return its answer.
async fn ask(wire: &mut Wire, command: &str, modern: bool) -> Option<Value> {
    wire.send(&request(command, modern)).await?;
    let header = wire.read(16).await?;
    let mut header = Reader(&header);
    let length = header.u32_le()? as usize;
    header.take(8)?; // request ids
    // What comes before the document: flags and a section type, or flags, cursor and counters.
    let skip = match header.u32_le()? {
        OP_MSG => 5,
        OP_REPLY => 20,
        _ => return None,
    };
    let body = wire.read(length.checked_sub(16)?).await?;
    let mut body = Reader(&body);
    body.take(skip)?;
    decode(&mut body, 8)
}

/// The message for `{command: 1}`.
fn request(command: &str, modern: bool) -> Vec<u8> {
    let mut fields = [b"\x10", command.as_bytes(), b"\0\x01\0\0\0"].concat();
    // Copies of the main server only answer if we say that a copy is good enough for us. Old versions
    // are told by the first number, 4.
    let (op, mut body) = if modern {
        fields.extend(b"\x02$db\0\x06\0\0\0admin\0");
        fields.extend(b"\x03$readPreference\0\x22\0\0\0\x02mode\0\x13\0\0\0secondaryPreferred\0\0");
        (OP_MSG, vec![0; 5])
    } else {
        (OP_QUERY, b"\x04\0\0\0admin.$cmd\0\0\0\0\0\xff\xff\xff\xff".to_vec())
    };
    body.extend((fields.len() as u32 + 5).to_le_bytes());
    body.extend(fields);
    body.push(0);
    let header = [body.len() as u32 + 16, 1, 0, op];
    [header.map(u32::to_le_bytes).concat(), body].concat()
}

/// Decode a BSON document. Types we have no use for become null.
fn decode(data: &mut Reader, depth: u8) -> Option<Value> {
    let length = data.u32_le()? as usize;
    let mut body = Reader(data.take(length.checked_sub(4)?)?);
    let mut document = Map::new();
    loop {
        let kind = body.u8()?;
        if kind == 0 {
            return Some(Value::Object(document));
        }
        let key = String::from_utf8_lossy(body.until_zero()?).into_owned();
        let value = match kind {
            0x01 => f64::from_bits(body.u64_le()?).into(),
            0x02 => {
                let length = body.u32_le()? as usize;
                let text = body.take(length)?;
                String::from_utf8_lossy(text.strip_suffix(b"\0").unwrap_or(text)).into()
            }
            0x03 | 0x04 => decode(&mut body, depth.checked_sub(1)?)?,
            0x08 => (body.u8()? != 0).into(),
            0x10 => (body.u32_le()? as i32).into(),
            0x12 => (body.u64_le()? as i64).into(),
            // Binary data (a subtype follows its length), object ids, times and null.
            0x05 | 0x07 | 0x09 | 0x0a | 0x11 => {
                let skip = match kind {
                    0x05 => body.u32_le()?.checked_add(1)?,
                    0x07 => 12,
                    0x0a => 0,
                    _ => 8,
                };
                body.take(skip as usize)?;
                Value::Null
            }
            _ => return None,
        };
        document.insert(key, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::dialog::mock::{Reply, learn, serve, torment};
    use serde_json::json;

    /// BSON for a test document.
    fn encode(document: &Value) -> Vec<u8> {
        let mut fields = vec![];
        let items: Vec<(String, &Value)> = match document {
            Value::Array(items) => items.iter().enumerate().map(|(i, v)| (i.to_string(), v)).collect(),
            _ => document.as_object().unwrap().iter().map(|(k, v)| (k.clone(), v)).collect(),
        };
        for (key, value) in items {
            let (kind, bytes) = match value {
                Value::String(s) => (2, [&(s.len() as u32 + 1).to_le_bytes(), s.as_bytes(), b"\0"].concat()),
                Value::Number(n) if n.is_f64() => (1, n.as_f64().unwrap().to_le_bytes().to_vec()),
                Value::Number(n) => (0x10, (n.as_i64().unwrap() as i32).to_le_bytes().to_vec()),
                Value::Object(_) => (3, encode(value)),
                Value::Array(_) => (4, encode(value)),
                _ => (0x0a, vec![]),
            };
            fields.extend([&[kind], key.as_bytes(), b"\0", &bytes].concat());
        }
        [&(fields.len() as u32 + 5).to_le_bytes(), &fields[..], b"\0"].concat()
    }

    fn message(op: u32, document: &Value) -> Vec<u8> {
        let mut body =
            if op == OP_MSG { vec![0; 5] } else { b"\x08\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\0\0".to_vec() };
        body.extend(encode(document));
        [[body.len() as u32 + 16, 7, 1, op].map(u32::to_le_bytes).concat(), body].concat()
    }

    /// MongoDB `revision` that answers in the format it was asked in.
    fn server(request: &[u8], revision: u32, databases: Value) -> Vec<u8> {
        let op = u32::from_le_bytes(request[12..16].try_into().unwrap());
        let asks =
            |command: &str| memchr::memmem::find(request, format!("\x10{command}\0").as_bytes()).is_some();
        let answer = if asks("isMaster") {
            let (us, other) = ("db1.corp.htb:27017", "db2.corp.htb:27017");
            json!({"ismaster": true, "hosts": [other, us], "me": us, "maxWireVersion": revision, "ok": 1.0})
        } else if (op == OP_MSG) != (revision >= 6) {
            return vec![];
        } else if asks("buildInfo") {
            json!({"version": "3.6.8", "ok": 1.0})
        } else if asks("listDatabases") {
            let copy_is_fine = memchr::memmem::find(request, b"secondaryPreferred").is_some();
            if copy_is_fine || request[16] == 4 { databases } else { error("not primary", 13435) }
        } else {
            json!({"system": {"hostname": "mongod:27017"}, "os": {"name": "Ubuntu", "version": "18.04"}, "ok": 1.0})
        };
        message(if op == OP_MSG { OP_MSG } else { OP_REPLY }, &answer)
    }

    fn error(text: &str, code: i32) -> Value {
        json!({"ok": 0.0, "errmsg": text, "code": code})
    }

    fn with_data() -> Value {
        let names = ["admin", "config", "local", "sensitive", "users", "shop", "logs"];
        json!({"databases": names.map(|name| json!({"name": name, "sizeOnDisk": 32768.0})), "ok": 1.0})
    }

    #[tokio::test]
    async fn an_open_server_is_reported() {
        let cases: [(Reply, &str); 3] = [
            (|r| server(r, 0, with_data()), "mongo"),
            (|r| server(r, 6, with_data()), "mongo"),
            (|r| server(r, 25, with_data()), "mongosh"),
        ];
        for (reply, shell) in cases {
            let target = serve(b"", reply).await;
            let port = learn(&target, check).await;
            assert_eq!(port.software[0].label(), "MongoDB 3.6.8");
            assert_eq!(port.os.as_deref(), Some("Ubuntu 18.04"));
            assert_eq!(port.names, ["db1.corp.htb"]);
            let issue = &port.issues[0];
            assert_eq!(issue.score, 90);
            assert!(issue.what.ends_with("Its databases include sensitive, users, shop and 1 more."));
            assert_eq!(issue.commands[0].run, format!("{shell} \"mongodb://127.0.0.1:{}/\"", target.port));
        }
    }

    #[tokio::test]
    async fn an_empty_server_is_worth_less() {
        let target =
            serve(b"", |r| server(r, 21, json!({"databases": [{"name": "admin"}], "ok": 1.0}))).await;
        assert_eq!(learn(&target, check).await.issues[0].score, 60);
    }

    #[tokio::test]
    async fn a_locked_server_is_not_an_issue() {
        let locked: Reply = |r| server(r, 21, error("command listDatabases requires authentication", 13));
        let empty: Reply = |r| server(r, 21, error("node is not in primary or recovering state", 13436));
        let cases = [
            (locked, "a password is required"),
            (empty, "not shown, because: node is not in primary or recovering state"),
        ];
        for (reply, expected) in cases {
            let port = learn(&serve(b"", reply).await, check).await;
            assert!(port.issues.is_empty());
            assert_eq!(port.notes[0].text, expected);
        }
    }

    #[test]
    fn every_type_the_official_driver_sends_is_understood() {
        // Made with the MongoDB Go driver: an object id, binary, date, timestamp, null, long, bool...
        let golden = b"|\0\0\0\x07id\0\x01\x02\x03\0\0\0\0\0\0\0\0\0\x05bin\0\x03\0\0\0\0\x09\x09\x09\x09date\0\xe8\x03\0\0\0\0\0\0\x11ts\0\x06\0\0\0\x05\0\0\0\x0anil\0\x12long\0\xfb\xff\xff\xff\xff\xff\xff\xff\x08yes\0\x01\x04list\0\x15\0\0\0\x020\0\x02\0\0\0x\0\x101\0\x07\0\0\0\0\x01ok\0\0\0\0\0\0\0\xf0?\0";
        let document = decode(&mut Reader(golden), 8).unwrap();
        assert_eq!(
            (&document["long"], &document["yes"], &document["ok"]),
            (&json!(-5), &json!(true), &json!(1.0))
        );
        assert_eq!(values(&document["list"]).cloned().collect::<Vec<_>>(), [json!("x"), json!(7)]);
    }

    #[test]
    fn hostile_documents_are_survived() {
        let good = encode(&with_data());
        for end in 0..good.len() {
            assert_eq!(decode(&mut Reader(&good[..end]), 8), None);
            let mut bent = good.clone();
            for byte in [0, 1, 4, 5, 0x7f, 0xff] {
                bent[end] = byte;
                decode(&mut Reader(&bent), 8);
            }
        }
        let mut nested = json!({});
        for _ in 0..50 {
            nested = json!({ "a": nested });
        }
        assert_eq!(decode(&mut Reader(&encode(&nested)), 8), None);
    }

    #[tokio::test]
    async fn hostile_servers_are_survived() {
        torment(b"", |r| server(r, 21, with_data()), check).await;
    }
}
