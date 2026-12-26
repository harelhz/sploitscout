//! Small scripted servers, written from the protocol documents, to test whole conversations.

use super::*;
use crate::checks::ntlm::tests::{CICADA, sample};
use crate::checks::wire::{part, u16_at, u32_at, utf16};
use crate::model::Proto;
use crate::net::read_n;
use std::sync::Arc;
use tokio::net::TcpListener;

const LIMIT: Duration = Duration::from_millis(300);
const DENIED: u32 = 0xc000_0022;
const MORE_LOGIN: u32 = 0xc000_0016;
const GREETING: &[u8] = b"NTLMSSP\0\x01";

/// Answers every request with whatever `answer` makes of it. `None` hangs up.
async fn serve(answer: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static) -> Target {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                while let Ok(head) = read_n(&mut stream, 4, LIMIT).await {
                    let len = u32::from_be_bytes(head.try_into().unwrap()) as usize;
                    let request = read_n(&mut stream, len, LIMIT).await.unwrap();
                    let Some(reply) = answer(&request) else { return };
                    let reply = [&(reply.len() as u32).to_be_bytes(), &reply[..]].concat();
                    stream.write_all(&reply).await.unwrap();
                }
            });
        }
    });
    Target::new(addr.ip(), addr.port(), LIMIT)
}

async fn scan(answer: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static) -> Port {
    let target = serve(answer).await;
    let mut port = Port::new(target.port, Proto::Tcp);
    check(&target, &mut port).await;
    port
}

fn notes(port: &Port, label: &str) -> Vec<String> {
    port.notes.iter().filter(|n| n.label == label).map(|n| n.text.clone()).collect()
}

fn issue<'a>(port: &'a Port, id: &str) -> Option<&'a Issue> {
    port.issues.iter().find(|i| i.id == id)
}

/// An old server: only SMB 1. `peek` is its answer to the MS17-010 test.
fn old_server(request: &[u8], system: &str, software: &str, peek: u32) -> Option<Vec<u8>> {
    let reply = |status: u32, params: Vec<u8>, body: &[u8]| {
        let head = request[..5].to_vec().u32(status).u8(0x98).put(&request[10..24]).u16(7).u16(1).u16(9);
        let head = head.put(&request[30..32]).u8(params.len() as u8 / 2);
        head.put(&params).u16(body.len() as u16).put(body)
    };
    if !request.starts_with(b"\xffSMB") {
        return None;
    }
    let texts = format!("{system}\0{software}\0HTB\0").into_bytes();
    let alone = || vec![0xff, 0, 0, 0];
    Some(match request[4] {
        0x72 => reply(0, vec![].u16(0).u8(3).zeros(16).u32(0x8000_0000).zeros(11), &[]),
        0x73 if memchr::memmem::find(request, GREETING).is_some() => {
            // Windows 2000 leaves out its version.
            let version = if system == "Windows 5.0" { (0, 0, 0) } else { (5, 1, 2600) };
            let blob = sample(0, &CICADA, version);
            reply(MORE_LOGIN, alone().u16(0).u16(blob.len() as u16), &blob.put(&texts))
        }
        0x73 if memchr::memmem::find(request, &utf16("Guest")).is_none() => {
            reply(0, alone().u16(0).u16(0), &texts)
        }
        0x75 => reply(0, alone().u16(0).u32(1).u32(1), b"IPC\0"),
        0x25 if request[61] == 0x23 => reply(peek, vec![], &[]),
        _ => reply(DENIED, vec![], &[]),
    })
}

#[tokio::test]
async fn old_samba_gives_its_exact_version() {
    let port = scan(|r| old_server(r, "Unix", "Samba 3.0.20-Debian", 0xc000_0205)).await;
    assert_eq!(port.software, [Software::new("Samba", "3.0.20-Debian", "smb")]);
    assert_eq!(port.os.as_deref(), Some("Debian"));
    assert_eq!(notes(&port, "smb"), ["SMBv1 is enabled, an old version full of known holes"]);
    assert_eq!(notes(&port, "signing"), ["not required (NTLM relay possible)"]);
    assert!(issue(&port, "ms17-010").is_none(), "Samba never has a Windows bug");
    assert!(notes(&port, "ms17-010").is_empty());
}

#[tokio::test]
async fn missing_ms17_010_is_confirmed() {
    const PATCHED: u32 = 0xc000_0008;
    let port = scan(|r| old_server(r, "Windows 5.1", "Windows 2000 LAN Manager", 0xc000_0205)).await;
    let found = issue(&port, "ms17-010").unwrap();
    assert_eq!(found.score, 97);
    let options = format!("set RHOSTS 127.0.0.1; set RPORT {}; set LHOST 127.0.0.1; check", port.number);
    let run = format!("msfconsole -q -x 'use exploit/windows/smb/ms17_010_eternalblue; {options}'");
    assert_eq!(found.commands[0].run, run);
    assert_eq!((port.os.as_deref(), notes(&port, "os")), (Some("Windows XP"), vec!["Windows XP".into()]));
    assert_eq!(port.software, [Software::new(WINDOWS, "5.1.2600", "smb")]);

    let port = scan(|r| old_server(r, "Windows 5.0", "Windows 2000 LAN Manager", PATCHED)).await;
    assert_eq!((port.os.as_deref(), port.issues.len()), (Some("Windows 2000"), 0));
    assert_eq!(notes(&port, "ms17-010"), ["patched, so the EternalBlue exploit does not work"]);
    assert_eq!(port.software, [Software::new(WINDOWS, "5.0", "smb")]);
}

/// A new server: SMB 3.1.1 that refuses anonymous logins, wants Guest to sign, and offers four
/// shares. "HR" is open. "PAYR" lets everybody in as well, but its files are locked.
fn new_server(request: &[u8], remark: &str) -> Option<Vec<u8>> {
    if !request.starts_with(b"\xfeSMB") {
        return None; // SMB 1 is off
    }
    let command = request[12];
    let locked = request.ends_with(&utf16("PAYR")) || request[36] == 6;
    let tree = if locked { 6 } else { 5 };
    let reply = |status: u32, body: Vec<u8>| {
        let head =
            b"\xfeSMB".to_vec().u16(64).u16(1).u32(status).put(&request[12..16]).u32(1).put(&request[20..36]);
        Some(head.u32(tree).u64(77).zeros(16).put(&body))
    };
    let challenge = || sample(0x1_0000, &CICADA, (10, 0, 20348));
    if command > 1 {
        let key = Challenge::find(&challenge()).unwrap().login(Who::Guest).unwrap().1.unwrap();
        let unsigned = request[..48].to_vec().zeros(16).put(&request[64..]);
        let signature =
            super::super::ntlm::hmac(openssl::hash::MessageDigest::sha256(), &key, &unsigned).unwrap();
        if request[48..64] != signature[..16] {
            return reply(DENIED, vec![]);
        }
    }
    match command {
        0 => reply(0, vec![].u16(65).u16(3).u16(if request[66] == 5 { 0x311 } else { 0x210 }).zeros(58)),
        1 if memchr::memmem::find(request, GREETING).is_some() => {
            reply(MORE_LOGIN, vec![].u16(9).u16(0).u16(72).u16(0).put(&challenge()))
        }
        1 if memchr::memmem::find(request, &utf16("Guest")).is_some() => reply(0, vec![].u16(9).zeros(6)),
        3 if [&b"$"[..], b"R"].iter().any(|end| request.ends_with(&end.to_vec().u8(0))) => {
            reply(0, vec![].u16(16).u16(1).zeros(8).u32(0x0012_00a9))
        }
        5 if !locked => reply(0, vec![].u16(89).zeros(62).put(&[8; 16]).zeros(8)),
        11 => {
            let call = &request[120..];
            let answer = if call[2] == rpc::BIND {
                vec![5, 0, rpc::BIND_ACCEPTED, 3]
            } else {
                let mut list = vec![].u32(1).u32(1).u32(1).u32(4).u32(1).u32(4).u32(1).u32(3).u32(1);
                list = list.u32(1).u32(0).u32(1).u32(1).u32(0).u32(1).u32(1).u32(0).u32(1);
                for text in ["IPC$\0", remark, "HR\0", "\0", "DEV\0", "it's\0", "PAYR\0", "\0"] {
                    let raw = utf16(text);
                    let chars = raw.len() as u32 / 2;
                    list = list.u32(chars).u32(0).u32(chars).put(&raw).zeros(raw.len() % 4);
                }
                vec![5, 0, rpc::ANSWER, 3, 0x10, 0, 0, 0].u16(list.len() as u16 + 24).zeros(14).put(&list)
            };
            let body =
                vec![].u16(49).u16(0).u32(0).put(&request[72..88]).zeros(8).u32(112).u32(answer.len() as u32);
            reply(0, body.zeros(8).put(&answer))
        }
        _ => reply(DENIED, vec![]),
    }
}

#[tokio::test]
async fn guest_signs_and_finds_the_open_share() {
    let port = scan(|r| new_server(r, "Remote IPC\0")).await;
    assert_eq!(
        (notes(&port, "smb"), notes(&port, "signing")),
        (vec!["version 3.1.1".into()], vec!["required".into()])
    );
    assert_eq!(notes(&port, "shares"), ["HR (open), IPC$, DEV \"it's\", PAYR"]);
    assert_eq!(port.domain.as_deref(), Some("cicada.htb"));
    assert_eq!(port.os.as_deref(), Some("Windows Server 2022"));
    assert_eq!(port.software, [Software::new(WINDOWS, "10.0.20348", "smb")]);
    let found = issue(&port, "smb-open-shares").unwrap();
    assert_eq!(found.title, "Shared folders open without a password: HR");
    let run = format!("smbclient -U 'Guest%' -p {} //127.0.0.1/HR -c 'recurse; ls'", port.number);
    assert_eq!(found.commands, [Command::new(run, "List every file in HR")]);
    assert!(issue(&port, "smb-guest-login").unwrap().commands[0].run.starts_with("nxc smb 127.0.0.1 --port"));
}

/// The answer about "HR" is so late that we have moved on. It must not open the next share.
#[tokio::test]
async fn late_answers_do_not_count_for_the_next_question() {
    let port = scan(|r| {
        let mut reply = new_server(r, "")?;
        if r.ends_with(&utf16("HR")) {
            reply[24] -= 1; // number of the question
        }
        Some(reply)
    })
    .await;
    assert_eq!(notes(&port, "shares"), ["IPC$, HR, DEV \"it's\", PAYR"]);
    assert!(issue(&port, "smb-open-shares").is_none());
}

#[tokio::test]
async fn an_echo_is_not_a_file_server() {
    let port = scan(|r| Some(r.to_vec())).await;
    assert_eq!(port, Port::new(port.number, Proto::Tcp));
}

/// Only a clear no proves that SMB 1, and with it EternalBlue, is off.
#[tokio::test]
async fn silence_about_the_old_version_settles_nothing() {
    let port = scan(|r| new_server(r, "")).await;
    assert_eq!((port.settled.len(), notes(&port, "smb").len()), (MS17_010.len(), 1));
    let port = scan(|r| {
        if r.starts_with(b"\xffSMB") {
            std::thread::sleep(LIMIT);
        }
        new_server(r, "")
    })
    .await;
    assert_eq!((port.settled.len(), notes(&port, "smb").len()), (0, 2));
}

#[tokio::test]
async fn samba_leaks_its_version_in_a_remark() {
    let port = scan(|r| new_server(r, "IPC Service (Samba 4.9.5-Debian)\0")).await;
    assert_eq!(port.software, [Software::new("Samba", "4.9.5-Debian", "smb")]);
}

#[tokio::test]
async fn kerberos_only_servers_are_noticed() {
    let port = scan(|r| {
        let mut reply = new_server(r, "")?;
        if r[12] == 1 {
            reply[8..12].copy_from_slice(&0xc000_00bb_u32.to_le_bytes());
            reply.truncate(72);
        }
        Some(reply)
    })
    .await;
    assert_eq!(notes(&port, "login").len(), 1);
}

/// Damaged answers may cost time or facts, but never a panic or a hang.
#[tokio::test(flavor = "multi_thread")]
async fn damaged_answers_are_survived() {
    let mut runs = Vec::new();
    for seed in 0..400u64 {
        runs.push(tokio::spawn(scan(move |r| {
            let new = seed % 2 == 0;
            let mut reply = if new { new_server(r, "x\0") } else { old_server(r, "Unix", "Samba 3", 0) }?;
            // A different byte is hit in every answer of every run.
            let mut dice =
                seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(r.len() as u64 * 0x1234_5677);
            for _ in 0..1 + seed % 4 {
                dice = dice.rotate_left(23).wrapping_mul(0xd6e8_feb8_6659_fd93);
                let at = dice as usize % reply.len();
                reply[at] = (dice >> 32) as u8;
            }
            if seed % 5 == 0 {
                reply.truncate(dice as usize % reply.len());
            }
            Some(reply)
        })));
    }
    for run in runs {
        timeout(Duration::from_secs(12), run).await.expect("must end").expect("must not panic");
    }
}

#[tokio::test]
async fn endless_answers_are_cut_off() {
    // A reply header that announces 16 MB, and a server that only ever says "still here".
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            stream.write_all(&[0, 0xff, 0xff, 0xff]).await.ok();
        }
    });
    let mut port = Port::new(445, Proto::Tcp);
    check(&Target::new(addr.ip(), addr.port(), LIMIT), &mut port).await;
    assert_eq!(port, Port::new(445, Proto::Tcp));
}

#[test]
fn usual_ports_stay_out_of_commands() {
    let on = |port, tried| unless_usual(&Target::new([10, 0, 0, 1].into(), port, LIMIT), tried, " -p ");
    assert_eq!([on(139, &[139, 445]), on(445, &[445]), on(139, &[445])], ["", "", " -p 139"]);
}

#[test]
fn port_139_wants_encoded_names() {
    let name = encode_name(*b"*SMBSERVER      ");
    assert_eq!((name.len(), &name[..9], part(&name, 31, 3)), (34, &b"\x20CKFDENEC"[..], Some(&b"CA\0"[..])));
    assert_eq!((u16_at(&name, 40), u32_at(&name, 33)), (None, None));
}

/// What the server calls its users and folders ends up in commands, and those on the screen and in a shell.
#[test]
fn names_cannot_turn_commands_into_something_else() {
    let target = Target::new("10.0.0.1".parse().unwrap(), 445, LIMIT);
    let login = |name: &str| {
        let mut port = Port::new(445, Proto::Tcp);
        let account = Account { name: name.into(), about: "password: Hunter2!".into(), disabled: false };
        let accounts = Accounts { list: vec![account], ..Default::default() };
        report_accounts(&target, &mut port, &accounts, "''");
        let hint = port.issues.iter().find(|issue| issue.id.starts_with("smb-password-hint")).unwrap();
        hint.commands.iter().map(|command| command.run.clone()).collect::<Vec<_>>()
    };
    assert_eq!(login("mar ko'"), [r"nxc smb 10.0.0.1 -u 'mar ko'\''' -p 'PASSWORD'"]);
    // Control characters, a hidden one, files that nxc would read and send, and an option.
    for name in ["bob\x1b[2J", "x\nrm -rf ~ #", "eve\u{202e}gnp", "/etc/passwd", ".ssh/id_rsa", r"..\x", "-x"]
    {
        assert_eq!(login(name), [""; 0], "{name:?}");
    }

    let look = |name: &str| {
        let mut port = Port::new(445, Proto::Tcp);
        let share = Share { name: name.into(), remark: String::new(), kind: Share::FOLDER, access: Some(1) };
        report_shares(&target, &mut port, &[share], "-N");
        port.issues[0].commands.len()
    };
    assert_eq!(["Büro – Süd", "a\x1b[2J", "a\u{202e}exe.txt"].map(look), [1, 0, 0]);
}
