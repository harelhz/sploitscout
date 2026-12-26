//! Kerberos, the login service of a Windows domain and some Unix networks (TCP 88).
//!
//! We ask for a ticket for a user we made up, without any password. No account is touched, so none can
//! be locked. The refusal tells what time it is on the server, and often which domain it serves and
//! who made it. The time matters because Kerberos turns away everybody whose clock is wrong.

use super::ber::{INTEGER, Reader, SEQUENCE, tlv};
use crate::model::{Port, Software, clean_hostname};
use crate::net::{Target, printable, read_n, within};
use openssl::asn1::Asn1Time;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

// Kinds of values.
const BITS: u8 = 0x03;
const TIME: u8 = 0x18;
const TEXT: u8 = 0x1b;
/// Added to the number of a field.
const FIELD: u8 = 0xa0;

// Kinds of messages.
const TICKET_REQUEST: u8 = 0x6a;
const ERROR: u8 = 0x7e;

const NOBODY: &str = "sploitscout";
/// Names that end in .invalid are reserved: they never belong to anybody.
const NOWHERE: &str = "NOWHERE.INVALID";

pub async fn check(target: &Target, port: &mut Port) {
    // Every step has its own time limit. This one is for servers that answer everything slowly.
    let _ = timeout(Duration::from_secs(10), talk(target, port)).await;
}

async fn talk(target: &Target, port: &mut Port) -> Option<()> {
    let realm = port.domain.as_deref().unwrap_or(NOWHERE).to_ascii_uppercase();
    let request = ticket_request(&realm);
    let answer = ask(target, &[&(request.len() as u32).to_be_bytes()[..], &request].concat()).await?;
    let refusal = Refusal::read(&answer)?;
    note_clock(refusal.clock_ahead()?, target, port);
    if let Some((product, os)) = refusal.made_by() {
        port.add_software(Software::new(product, "", "kerberos"));
        port.os = Some(os.into());
    }

    let mut domain = refusal.domain_unlike(&realm);
    if domain.is_none() && port.domain.is_none() {
        // Most servers only repeat the realm we made up. But a message whose length has the highest bit
        // set must be refused as too long (RFC 4120, 7.2.2), and that refusal has nothing to repeat.
        let answer = ask(target, &[0x80, 0, 0, 0]).await?;
        domain = Refusal::read(&answer)?.domain_unlike(&realm);
    }
    let domain = domain?;
    port.note("domain", &domain);
    port.add_name(&domain);
    port.domain = Some(domain);
    Some(())
}

/// Send a message on a new connection and return the answer. Both start with their length.
async fn ask(target: &Target, message: &[u8]) -> Option<Vec<u8>> {
    const LONGEST: u32 = 64 * 1024;
    let mut conn = target.connect().await.ok()?;
    within(target.timeout, conn.write_all(message)).await.ok()?;
    let len = u32::from_be_bytes(read_n(&mut conn, 4, target.timeout).await.ok()?.try_into().ok()?);
    if len > LONGEST {
        return None;
    }
    read_n(&mut conn, len as usize, target.timeout).await.ok()
}

/// "I am nobody from this realm. Give me the ticket that every login starts with." (AS-REQ)
fn ticket_request(realm: &str) -> Vec<u8> {
    let field = |number: u8, value: &[u8]| tlv(FIELD | number, value);
    let number = |n: u8| tlv(INTEGER, &[n]);
    let text = |text: &str| tlv(TEXT, text.as_bytes());
    let name = |kind: u8, parts: &[&str]| {
        let parts = parts.iter().map(|part| text(part)).collect::<Vec<_>>().concat();
        tlv(SEQUENCE, &[field(0, &number(kind)), field(1, &tlv(SEQUENCE, &parts))].concat())
    };
    let body = [
        field(0, &tlv(BITS, &[0; 5])), // no special wishes
        field(1, &name(1, &[NOBODY])),
        field(2, &text(realm)),
        field(3, &name(2, &["krbtgt", realm])),
        field(5, &tlv(TIME, b"20370913024805Z")), // for as long as possible
        field(7, &number(1)),
        field(8, &tlv(SEQUENCE, &[18, 17, 23].map(number).concat())), // AES-256, AES-128 or RC4
    ];
    let request = [field(1, &number(5)), field(2, &number(10)), field(4, &tlv(SEQUENCE, &body.concat()))];
    tlv(TICKET_REQUEST, &tlv(SEQUENCE, &request.concat()))
}

/// The numbered fields of an error message (KRB-ERROR).
struct Refusal<'a>(&'a [u8]);

impl<'a> Refusal<'a> {
    const TIME: u8 = 4;
    const CODE: u8 = 6;
    const CLIENT_REALM: u8 = 7;
    const REALM: u8 = 9;
    const REASON: u8 = 11;

    fn read(answer: &'a [u8]) -> Option<Self> {
        Some(Refusal(Reader(Reader(answer).get(ERROR)?).get(SEQUENCE)?))
    }

    /// The value inside a field, empty if there is no such field.
    fn get(&self, number: u8) -> &'a [u8] {
        let field = Reader(self.0).find(|(tag, _)| *tag == FIELD | number);
        field.and_then(|(_, inside)| Reader(inside).next()).map_or(&[], |(_, value)| value)
    }

    /// Product and operating system, told apart by the style of the refusal.
    fn made_by(&self) -> Option<(&'static str, &'static str)> {
        const UNKNOWN_USER: u8 = 6;
        const WRONG_REALM: u8 = 68;
        match (self.get(Self::CODE), self.get(Self::CLIENT_REALM), self.get(Self::REASON)) {
            (.., reason) if reason.starts_with(b"CLIENT_NOT_FOUND") => Some(("MIT Kerberos", "Linux/Unix")),
            // Only Windows gives a bare number: no reason, and no word about who was asking.
            ([UNKNOWN_USER | WRONG_REALM], [], []) => Some(("Microsoft Windows Kerberos", "Windows")),
            _ => None,
        }
    }

    /// How many seconds the server's clock is ahead of ours, negative if it is behind.
    fn clock_ahead(&self) -> Option<i64> {
        // OpenSSL can read this way of writing the time, because certificates use it too.
        let theirs = Asn1Time::from_str(&printable(self.get(Self::TIME), 20)).ok()?;
        let ahead = Asn1Time::days_from_now(0).ok()?.diff(&theirs).ok()?;
        Some(i64::from(ahead.days) * 86_400 + i64::from(ahead.secs))
    }

    /// The domain of the server, unless it only repeats the realm we asked for.
    fn domain_unlike(&self, realm: &str) -> Option<String> {
        let known = |field| printable(self.get(field), 200);
        let theirs = [Self::CLIENT_REALM, Self::REALM].map(known);
        theirs.iter().filter(|r| !r.eq_ignore_ascii_case(realm)).find_map(|r| clean_hostname(r))
    }
}

/// Tell about a clock that makes logins fail. The limit is 5 minutes, so 4 is already too close.
fn note_clock(ahead: i64, target: &Target, port: &mut Port) {
    let seconds = ahead.unsigned_abs();
    if seconds <= 4 * 60 {
        return;
    }
    let side = if ahead > 0 { "ahead of" } else { "behind" };
    let difference = in_words(seconds);
    port.hot(
        "clock",
        format!(
            "{difference} {side} yours. Kerberos logins fail above 5 min, so first run: sudo ntpdate {}",
            target.ip
        ),
    );
}

/// 25,325 seconds are "7 h 2 min".
fn in_words(seconds: u64) -> String {
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3600 % 24, seconds / 60 % 60);
    match (days, hours) {
        (0, 0) => format!("{minutes} min {} s", seconds % 60),
        (0, _) => format!("{hours} h {minutes} min"),
        (1, _) => format!("1 day {hours} h {minutes} min"),
        _ => format!("{days} days {hours} h {minutes} min"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Proto;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// Our question as impacket writes it.
    const QUESTION: &[u8] =
        b"\0\0\0\x97j\x81\x940\x81\x91\xa1\x03\x02\x01\x05\xa2\x03\x02\x01\x0a\xa4\x81\x84\
        0\x81\x81\xa0\x07\x03\x05\0\0\0\0\0\xa1\x180\x16\xa0\x03\x02\x01\x01\xa1\x0f0\x0d\x1b\x0bsploitscout\
        \xa2\x11\x1b\x0fNOWHERE.INVALID\xa3$0\x22\xa0\x03\x02\x01\x02\xa1\x1b0\x19\x1b\x06krbtgt\
        \x1b\x0fNOWHERE.INVALID\xa5\x11\x18\x0f20370913024805Z\xa7\x03\x02\x01\x01\
        \xa8\x0b0\x09\x02\x01\x12\x02\x01\x11\x02\x01\x17";
    /// Two answers of MIT's krb5kdc 1.22: to the question above, and to a message that is too long.
    const MIT: &[u8] = b"~\x81\xa60\x81\xa3\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x1e\
        \xa4\x11\x18\x0f20261225170112Z\xa5\x05\x02\x03\x01R\x7f\xa6\x03\x02\x01\x06\
        \xa7\x11\x1b\x0fNOWHERE.INVALID\xa8\x180\x16\xa0\x03\x02\x01\x01\xa1\x0f0\x0d\x1b\x0bsploitscout\
        \xa9\x11\x1b\x0fNOWHERE.INVALID\xaa$0\x22\xa0\x03\x02\x01\x02\xa1\x1b0\x19\x1b\x06krbtgt\
        \x1b\x0fNOWHERE.INVALID\xab\x12\x1b\x10CLIENT_NOT_FOUND";
    const MIT_TOO_LONG: &[u8] = b"~T0R\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x1e\
        \xa4\x11\x18\x0f20261225170112Z\xa5\x05\x02\x03\x01\xbe\x99\xa6\x03\x02\x01=\
        \xa9\x09\x1b\x07LAB.HTB\xaa\x1c0\x1a\xa0\x03\x02\x01\x02\xa1\x130\x11\x1b\x06krbtgt\x1b\x07LAB.HTB";
    /// What a Windows domain controller says about an unknown user, from Metasploit's collection.
    const WINDOWS: &[u8] = b"~Z0X\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x1e\
        \xa4\x11\x18\x0f20220513001553Z\xa5\x05\x02\x03\x02\xd0\xf5\xa6\x03\x02\x01\x06\
        \xa9\x0c\x1b\x0aDEMO.LOCAL\xaa\x1f0\x1d\xa0\x03\x02\x01\x01\xa1\x160\x14\x1b\x06krbtgt\x1b\x0aDEMO.LOCAL";

    /// Check a server that has one of these answers for each connection. Also gives what it was asked.
    async fn scan(domain: Option<&str>, answers: &[&[u8]]) -> (Port, Vec<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target = Target::new(addr.ip(), addr.port(), Duration::from_millis(500));
        let mut port = Port { domain: domain.map(str::to_string), ..Port::new(addr.port(), Proto::Tcp) };
        let mut asked = Vec::new();
        let server = async {
            for answer in answers {
                let (mut client, _) = listener.accept().await.unwrap();
                let mut question = vec![0; 500];
                let len = client.read(&mut question).await.unwrap();
                asked.push(question[..len].to_vec());
                client.write_all(&[&(answer.len() as u32).to_be_bytes()[..], answer].concat()).await.unwrap();
            }
            std::future::pending::<()>().await;
        };
        tokio::select! { () = check(&target, &mut port) => {}, () = server => {} }
        (port, asked)
    }

    fn product(port: &Port) -> &str {
        port.software.first().map_or("", |s| &s.product)
    }

    #[tokio::test]
    async fn an_mit_server_gives_its_domain_when_asked_twice() {
        let (port, asked) = scan(None, &[MIT, MIT_TOO_LONG]).await;
        assert_eq!(asked, [QUESTION, &[0x80, 0, 0, 0]]);
        assert_eq!((product(&port), port.os.as_deref()), ("MIT Kerberos", Some("Linux/Unix")));
        assert_eq!(
            (port.domain.as_deref(), port.names.as_slice()),
            (Some("lab.htb"), &["lab.htb".into()][..])
        );
        assert!(port.notes.iter().any(|n| n.label == "domain" && n.text == "lab.htb"));
    }

    #[tokio::test]
    async fn a_known_domain_needs_one_question() {
        let (port, asked) = scan(Some("demo.local"), &[WINDOWS, MIT_TOO_LONG]).await;
        assert_eq!(asked.len(), 1);
        assert!(asked[0].ends_with(&ticket_request("DEMO.LOCAL")), "realms are written in capitals");
        assert_eq!((product(&port), port.os.as_deref()), ("Microsoft Windows Kerberos", Some("Windows")));
        assert_eq!((port.domain.as_deref(), port.names.len()), (Some("demo.local"), 0));
    }

    #[tokio::test]
    async fn the_right_realm_in_the_first_answer_is_enough() {
        let time: &[u8] = b"20261225170112Z";
        let own = field_list(&[(4, TIME, time), (6, INTEGER, &[68]), (7, TEXT, b"CORP.HTB")]);
        let (port, asked) = scan(None, &[&own, MIT_TOO_LONG]).await;
        assert_eq!((port.domain.as_deref(), asked.len()), (Some("corp.htb"), 1));
        assert_eq!((product(&port), port.os.as_deref()), ("", None), "Windows never repeats who asked");
    }

    #[tokio::test]
    async fn other_services_are_left_alone() {
        for answer in
            [&b""[..], b"HTTP/1.1 400 Bad Request", &field_list(&[(9, TEXT, b"NO.TIME")]), &WINDOWS[1..]]
        {
            let (port, asked) = scan(None, &[answer]).await;
            assert_eq!((&port, asked.len()), (&Port::new(port.number, Proto::Tcp), 1), "{answer:?}");
        }
    }

    fn field_list(fields: &[(u8, u8, &[u8])]) -> Vec<u8> {
        let fields: Vec<_> = fields.iter().map(|(n, kind, v)| tlv(FIELD | n, &tlv(*kind, v))).collect();
        tlv(ERROR, &tlv(SEQUENCE, &fields.concat()))
    }

    fn ahead(time: &[u8]) -> Option<i64> {
        Refusal::read(&field_list(&[(4, TIME, time)]))?.clock_ahead()
    }

    #[test]
    fn clocks_are_compared() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let noon = 1_798_200_000; // 2026-12-25 12:00:00
        assert!((ahead(b"20261225120000Z").unwrap() - (noon - now)).abs() <= 1);
        for bad in [&b""[..], b"\0", b"20261225\x00120000Z", b"20269999999999Z", b"\xff\xff", b"yesterday"] {
            assert_eq!(ahead(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_clocks_that_break_logins_are_mentioned() {
        let target = Target::new([10, 10, 10, 5].into(), 88, Duration::ZERO);
        let note = |ahead| {
            let mut port = Port::new(88, Proto::Tcp);
            note_clock(ahead, &target, &mut port);
            port.notes.pop().map(|n| (n.text, n.hot))
        };
        assert_eq!((note(0), note(240), note(-240)), (None, None, None));
        let advice = "Kerberos logins fail above 5 min, so first run: sudo ntpdate 10.10.10.5";
        for (ahead, words) in [
            (241, "4 min 1 s ahead of"),
            (25_325, "7 h 2 min ahead of"),
            (-3_600, "1 h 0 min behind"),
            (90_000, "1 day 1 h 0 min ahead of"),
            (-172_860, "2 days 0 h 1 min behind"),
        ] {
            assert_eq!(note(ahead), Some((format!("{words} yours. {advice}"), true)));
        }
    }

    #[test]
    fn broken_answers_never_panic() {
        for good in [MIT, MIT_TOO_LONG, WINDOWS] {
            for at in 0..good.len() {
                for byte in [0, 0x7f, 0xff] {
                    let mut bad = good.to_vec();
                    bad[at] = byte;
                    for data in [&bad[..], &good[..at]] {
                        let Some(refusal) = Refusal::read(data) else { continue };
                        let _ = (refusal.made_by(), refusal.clock_ahead(), refusal.domain_unlike(NOWHERE));
                    }
                }
            }
        }
    }
}
