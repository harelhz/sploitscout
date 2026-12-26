//! NFS: asks the portmapper (port 111) which RPC programs run, then asks mountd which folders are
//! shared and with whom. Nothing is mounted.
//!
//! The other ports of a file server all look the same from outside, so they are asked which program
//! they are. mountd is asked for its folders only when port 111 cannot tell.

use super::talk::{PATIENCE, quote, random, some_of};
use crate::model::{Command, Issue, Port, Proto};
use crate::net::{Target, printable, read_n, within};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

const PORTMAPPER: u32 = 100_000;
const NFS: u32 = 100_003;
const MOUNTD: u32 = 100_005;
const DUMP: u32 = 4;
const EXPORT: u32 = 5;
const TCP: u32 = 6;
const RPCBIND_PORT: u16 = 111;

/// The programs of a file server: number, name, what it does.
const HELPERS: [(u32, &str, &str); 6] = [
    (NFS, "nfs", "the file sharing itself, port 111 knows more"),
    (MOUNTD, "mountd", "part of NFS file sharing, decides who may open which folder"),
    (100_021, "nlockmgr", "part of NFS file sharing, locks files"),
    (100_024, "status", "part of NFS file sharing, notices restarts"),
    (100_227, "nfs-acl", "part of NFS file sharing, permissions"),
    (100_011, "rquotad", "part of NFS file sharing, disk quotas"),
];

const MAX_REPLY: usize = 256 * 1024;

/// Other RPC programs worth a word: number, name, what it is good for.
const NOTABLE: [(u32, &str, &str); 11] = [
    (100_002, "rusersd", "tells who is logged in"),
    (100_004, "ypserv", "NIS: hands out password hashes to anyone who knows its domain name"),
    (100_009, "yppasswdd", "NIS: changes passwords over the network"),
    (100_017, "rexd", "runs commands for others with almost no checks"),
    (100_026, "bootparamd", "can give away the NIS domain name"),
    (100_068, "cmsd", "old calendar service with public remote exploits"),
    (100_083, "ttdbserverd", "old ToolTalk service with public remote exploits"),
    (100_232, "sadmind", "old Solaris admin service with public remote exploits"),
    (100_249, "snmpXdmid", "old Solaris service with public remote exploits"),
    (100_300, "nisd", "NIS+: a central list of users and passwords"),
    (150_001, "pcnfsd", "old PC-NFS service with public remote exploits"),
];

pub async fn check(target: &Target, port: &mut Port) {
    let _ = timeout(PATIENCE, look(target, port)).await;
}

async fn look(target: &Target, port: &mut Port) {
    let tcp = port.proto == Proto::Tcp;
    if port.number != RPCBIND_PORT
        && let Some((number, name, role)) = which_helper(target, tcp).await
    {
        port.service = name.into();
        port.note("role", role);
        let asked_already =
            async { rpc(&target.on_port(RPCBIND_PORT), tcp, PORTMAPPER, 2, DUMP).await.is_some() };
        if number != MOUNTD || asked_already.await {
            return;
        }
    }
    let programs = rpc(target, tcp, PORTMAPPER, 2, DUMP).await.map(|r| read_programs(&r)).unwrap_or_default();
    if !programs.is_empty() && programs.iter().all(|p| p.number == PORTMAPPER) {
        port.note("programs", "none besides itself");
        return;
    }
    for (number, name, meaning) in NOTABLE {
        if programs.iter().any(|p| p.number == number) {
            port.hot(name, meaning);
        }
    }
    let exports = match programs.as_slice() {
        // Not a portmapper. Perhaps this port is mountd itself.
        [] => rpc(target, tcp, MOUNTD, 3, EXPORT).await,
        programs => ask_mountd(target, programs).await,
    };
    let Some(exports) = exports.map(|r| read_exports(&r)) else { return };
    let me = own_address(target);
    let shared: Vec<Shared> = exports.into_iter().map(|(path, who)| Shared::new(path, &who, me)).collect();
    if shared.is_empty() {
        port.note("shared folders", "none");
        return;
    }
    let labels: Vec<String> = shared.iter().map(Shared::label).collect();
    port.hot("shared folders", some_of(&labels, 10));
    let v3 = programs.iter().any(|p| p.number == NFS && p.version == 3);
    if let Some(issue) = report(target, &shared, if v3 || programs.is_empty() { 3 } else { 4 }) {
        port.issue(issue);
    }
}

/// Which program of a file server is behind this port? Each is called by its number, all at once.
async fn which_helper(target: &Target, tcp: bool) -> Option<(u32, &'static str, &'static str)> {
    let mut calls = tokio::task::JoinSet::new();
    for helper in HELPERS {
        let target = target.clone();
        calls.spawn(async move {
            // Procedure 0 does nothing. Every program has it.
            let (id, call) = call(helper.0, 3, 0);
            is_there(&ask(&target, tcp, &call).await?, id).then_some(helper)
        });
    }
    // Several programs may share a port. The first in our list says most about it.
    let found = calls.join_all().await;
    HELPERS.into_iter().find(|helper| found.contains(&Some(*helper)))
}

/// Ask for the shared folders, over TCP if possible.
async fn ask_mountd(target: &Target, programs: &[Program]) -> Option<Vec<u8>> {
    for tcp in [true, false] {
        let mountd = programs.iter().filter(|p| p.number == MOUNTD && p.tcp == tcp).max_by_key(|p| p.version);
        if let Some(p) = mountd
            && let Some(results) = rpc(&target.on_port(p.port), tcp, MOUNTD, p.version, EXPORT).await
        {
            return Some(results);
        }
    }
    None
}

/// Call a remote procedure that takes no arguments. Returns its results if it succeeded.
async fn rpc(target: &Target, tcp: bool, program: u32, version: u32, procedure: u32) -> Option<Vec<u8>> {
    let (id, call) = call(program, version, procedure);
    results(&ask(target, tcp, &call).await?, id).map(<[u8]>::to_vec)
}

/// A call without arguments, and the random number that its answer will carry.
fn call(program: u32, version: u32, procedure: u32) -> (u32, Vec<u8>) {
    let id = random() as u32;
    // "Call", RPC version 2, and the login of a nameless machine's user 0, just like showmount's.
    let words = [id, 0, 2, program, version, procedure, 1, 20, 0, 0, 0, 0, 0, 0, 0];
    (id, words.iter().flat_map(|w| w.to_be_bytes()).collect())
}

async fn ask(target: &Target, tcp: bool, call: &[u8]) -> Option<Vec<u8>> {
    if tcp { ask_tcp(target, call).await } else { target.ask_udp(call).await.ok() }
}

/// Over TCP a message is cut into fragments: 4 bytes of length, whose top bit marks the last one.
async fn ask_tcp(target: &Target, call: &[u8]) -> Option<Vec<u8>> {
    let mut conn = target.connect().await.ok()?;
    let mut message = (0x8000_0000 | call.len() as u32).to_be_bytes().to_vec();
    message.extend_from_slice(call);
    within(target.timeout, conn.write_all(&message)).await.ok()?;
    let mut reply = vec![];
    loop {
        let head = read_n(&mut conn, 4, target.timeout).await.ok()?;
        let head = Xdr(&head).word()?;
        let (last, length) = (head >> 31 == 1, (head & 0x7fff_ffff) as usize);
        if reply.len() + length > MAX_REPLY || (length == 0 && !last) {
            return None;
        }
        reply.extend(read_n(&mut conn, length, target.timeout).await.ok()?);
        if last {
            return Some(reply);
        }
    }
}

const SUCCESS: u32 = 0;
/// The program is there, but speaks another version.
const OTHER_VERSION: u32 = 2;

/// Read past the header of a reply that says "accepted": how the call went, and the rest.
fn outcome(reply: &[u8], id: u32) -> Option<(u32, &[u8])> {
    let mut r = Xdr(reply);
    if [r.word()?, r.word()?, r.word()?] != [id, 1, 0] {
        return None;
    }
    let _verifier_kind = r.word()?;
    let _verifier = r.bytes()?;
    Some((r.word()?, r.0))
}

fn results(reply: &[u8], id: u32) -> Option<&[u8]> {
    outcome(reply, id).filter(|(code, _)| *code == SUCCESS).map(|(_, results)| results)
}

fn is_there(reply: &[u8], id: u32) -> bool {
    outcome(reply, id).is_some_and(|(code, _)| matches!(code, SUCCESS | OTHER_VERSION))
}

/// Reads XDR: big-endian 32-bit words, and strings padded to a multiple of four bytes.
struct Xdr<'a>(&'a [u8]);

impl<'a> Xdr<'a> {
    fn word(&mut self) -> Option<u32> {
        let (word, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*word))
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let length = self.word()? as usize;
        let data = self.0.get(..length)?;
        self.0 = self.0.get(length.next_multiple_of(4)..).unwrap_or(&[]);
        Some(data)
    }

    fn text(&mut self) -> Option<String> {
        self.bytes().map(|b| String::from_utf8_lossy(b).into_owned())
    }

    /// Lists are "1, item, 1, item, ..., 0".
    fn more(&mut self) -> bool {
        self.word() == Some(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Program {
    number: u32,
    version: u32,
    tcp: bool,
    port: u16,
}

fn read_programs(results: &[u8]) -> Vec<Program> {
    let mut r = Xdr(results);
    let mut programs = vec![];
    while r.more()
        && let (Some(number), Some(version), Some(protocol), Some(port)) =
            (r.word(), r.word(), r.word(), r.word())
    {
        let port = port.try_into().unwrap_or(0);
        programs.push(Program { number, version, tcp: protocol == TCP, port });
    }
    programs
}

/// (folder, names or addresses allowed to mount it)
fn read_exports(results: &[u8]) -> Vec<(String, Vec<String>)> {
    let mut r = Xdr(results);
    let mut exports = vec![];
    while r.more()
        && let Some(path) = r.text()
    {
        let mut who = vec![];
        while r.more()
            && let Some(name) = r.text()
        {
            who.push(name);
        }
        exports.push((path, who));
    }
    exports
}

/// The address the server sees us coming from. Nothing is sent to find out.
fn own_address(target: &Target) -> Option<IpAddr> {
    let any: IpAddr =
        if target.ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect(target.addr()).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// Who may mount a folder, best news first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Access {
    Everyone,
    /// Our address is on the list.
    Us,
    /// The list has names in it, and only the server knows which machines those are.
    Unclear,
    Others,
}

impl Access {
    fn of(who: &[String], me: Option<IpAddr>) -> Self {
        who.iter().map(|entry| Access::from_entry(entry.trim(), me)).min().unwrap_or(Access::Everyone)
    }

    /// One entry: "*", "10.10.10.3", "10.10.0.0/16", "10.10.0.0/255.255.0.0", "*.acme.com", "@staff".
    fn from_entry(entry: &str, me: Option<IpAddr>) -> Self {
        if matches!(entry, "" | "*" | "everyone" | "(everyone)") {
            return Access::Everyone;
        }
        let (network, mask) = entry.trim_start_matches('@').split_once('/').unwrap_or((entry, ""));
        let (Ok(network), Some(me)) = (network.parse::<IpAddr>(), me) else { return Access::Unclear };
        let (difference, bits) = match (network, me) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u128::from(u32::from(a) ^ u32::from(b)), 32),
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b), 128),
            _ => return Access::Others,
        };
        let prefix = match mask {
            "" => Some(bits),
            m => m.parse().ok().or_else(|| m.parse().ok().map(|m: Ipv4Addr| u32::from(m).count_ones())),
        };
        match prefix {
            Some(0) => Access::Everyone,
            Some(p) if p <= bits && difference >> (bits - p) == 0 => Access::Us,
            Some(p) if p <= bits => Access::Others,
            _ => Access::Unclear,
        }
    }
}

struct Shared {
    path: String,
    /// "everyone", or the names and addresses on the server's list.
    who: String,
    access: Access,
}

impl Shared {
    fn new(path: String, who: &[String], me: Option<IpAddr>) -> Self {
        let access = Access::of(who, me);
        let names: Vec<String> = who.iter().map(|w| printable(w.as_bytes(), 60)).collect();
        let who = if access == Access::Everyone { "everyone".into() } else { some_of(&names, 4) };
        Shared { path, who, access }
    }

    fn label(&self) -> String {
        format!("{} ({})", printable(self.path.as_bytes(), 80), self.who)
    }
}

fn report(target: &Target, shared: &[Shared], version: u8) -> Option<Issue> {
    let best = shared.iter().map(|s| s.access).min()?;
    let folders: Vec<&Shared> = shared.iter().filter(|s| s.access <= best.max(Access::Us)).collect();
    let labels: Vec<String> = folders.iter().map(|s| s.label()).collect();
    let labels = some_of(&labels, 5);
    let (id, title, score, what) = match best {
        Access::Everyone | Access::Us => (
            "nfs-open",
            "NFS shares folders without a password",
            80,
            format!(
                "You can open these folders from your own machine: {labels}. If a file there says permission \
                 denied, create a local user with the same user id as the file's owner."
            ),
        ),
        Access::Unclear => (
            "nfs-limited",
            "NFS shares folders with some machines",
            45,
            format!("The server shares {labels}. It is not clear if that includes you, so try to open it."),
        ),
        Access::Others => return None,
    };
    let options = if version == 3 { "vers=3,nolock" } else { "vers=4" };
    let commands = folders
        .iter()
        .filter_map(|s| quote(&format!("{}:{}", target.url_host(), s.path)))
        .take(3)
        .enumerate()
        .map(|(i, source)| {
            let here = format!("/mnt/nfs{}", i + 1);
            let run = format!(
                "sudo mkdir -p {here} && sudo mount -t nfs -o {options} {source} {here} && ls -lan {here}"
            );
            Command::new(run, "Open the folder on your machine and show who owns each file")
        })
        .collect();
    Some(Issue { id: id.into(), title: title.into(), what, score, commands })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::talk::tests::server_saying;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    fn text(s: &str) -> Vec<u8> {
        let mut out = words(&[s.len() as u32]);
        out.extend(s.bytes());
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// "/srv/my files" for everyone, "/home" for 10.0.0.0/8 and *.acme.com.
    fn exports() -> Vec<u8> {
        let one = words(&[1]);
        let end = words(&[0]);
        let parts = [&one, &text("/srv/my files"), &end, &one, &text("/home"), &one, &text("10.0.0.0/8")];
        let rest = [&one, &text("*.acme.com"), &end, &end];
        parts.into_iter().chain(rest).flatten().copied().collect()
    }

    #[test]
    fn reads_exports_even_when_cut_short() {
        let data = exports();
        let all = read_exports(&data);
        assert_eq!(all[0], ("/srv/my files".to_string(), vec![]));
        assert_eq!(all[1], ("/home".to_string(), vec!["10.0.0.0/8".to_string(), "*.acme.com".to_string()]));
        for cut in 0..data.len() {
            assert!(read_exports(&data[..cut]).len() <= 2);
        }
        assert!(read_exports(&words(&[1, u32::MAX, 0])).is_empty());
        assert_eq!(read_programs(&words(&[1, NFS, 3, TCP, 2049, 1, 1, 1])).len(), 1);
        assert_eq!(results(&words(&[7, 1, 0, 0, 0, 0, 5]), 7), Some(&words(&[5])[..]));
        assert_eq!(results(&words(&[7, 1, 0, 0, 0, 1]), 7), None);
        assert_eq!(results(&words(&[8, 1, 0, 0, 0, 0]), 7), None);
    }

    #[test]
    fn knows_who_may_mount() {
        let me = Some("10.10.14.5".parse().unwrap());
        let access = |who: &str| Access::of(&who.split(',').map(str::to_string).collect::<Vec<_>>(), me);
        assert_eq!(Access::of(&[], me), Access::Everyone);
        assert_eq!(access("10.0.0.1,*"), Access::Everyone);
        assert_eq!(access("0.0.0.0/0"), Access::Everyone);
        assert_eq!(access("10.10.0.0/16"), Access::Us);
        assert_eq!(access("10.10.0.0/255.255.0.0"), Access::Us);
        assert_eq!(access("192.168.1.5,10.10.14.5"), Access::Us);
        assert_eq!(access("@10.10.0.0/16"), Access::Us);
        assert_eq!(access("*.acme.com,@staff"), Access::Unclear);
        assert_eq!(access("10.0.0.0/99"), Access::Unclear);
        assert_eq!(access("10.0.0.0/8/8"), Access::Unclear);
        assert_eq!(access("192.168.1.0/24,::1"), Access::Others);
        assert_eq!(Access::of(&["::/0".into()], Some("::1".parse().unwrap())), Access::Everyone);
        assert_eq!(Access::of(&["10.0.0.0/8".into()], None), Access::Unclear);
    }

    /// Answer calls to `program` with `results`, in two fragments. Other programs are not here.
    async fn answer_calls(listener: TcpListener, program: u32, results: Vec<u8>) {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut call = [0u8; 64];
            conn.read_exact(&mut call).await.unwrap();
            let mut reply = call[4..8].to_vec();
            if call[16..20] == program.to_be_bytes() {
                reply.extend(words(&[1, 0, 0, 0, SUCCESS]));
                reply.extend(&results);
            } else {
                reply.extend(words(&[1, 0, 0, 0, 1]));
            }
            let (a, b) = reply.split_at(10);
            conn.write_all(&words(&[a.len() as u32])).await.unwrap();
            conn.write_all(a).await.unwrap();
            conn.write_all(&words(&[0x8000_0000 | b.len() as u32])).await.unwrap();
            conn.write_all(b).await.unwrap();
        }
    }

    #[tokio::test]
    async fn finds_shared_folders() {
        let mapper = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mountd = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = mapper.local_addr().unwrap();
        let list = [
            [1, MOUNTD, 3, TCP, mountd.local_addr().unwrap().port().into()],
            [1, NFS, 3, TCP, 2049],
            [1, 100_004, 2, TCP, 900],
        ];
        tokio::spawn(answer_calls(mapper, PORTMAPPER, [words(&list.concat()), words(&[0])].concat()));
        tokio::spawn(answer_calls(mountd, MOUNTD, exports()));
        let target = Target::new(addr.ip(), addr.port(), Duration::from_secs(1));
        let mut port = Port::new(target.port, Proto::Tcp);
        check(&target, &mut port).await;
        assert_eq!(port.notes[0].label, "ypserv");
        assert_eq!(port.notes[1].text, "/srv/my files (everyone), /home (10.0.0.0/8, *.acme.com)");
        let issue = &port.issues[0];
        assert_eq!((issue.id.as_str(), issue.score, issue.commands.len()), ("nfs-open", 80, 1));
        assert!(!issue.what.contains("/home"));
        assert_eq!(
            issue.commands[0].run,
            "sudo mkdir -p /mnt/nfs1 && sudo mount -t nfs -o vers=3,nolock '127.0.0.1:/srv/my files' /mnt/nfs1 \
             && ls -lan /mnt/nfs1"
        );
    }

    #[tokio::test]
    async fn names_the_other_ports_of_a_file_server() {
        for (program, name) in [(NFS, Some("nfs")), (100_021, Some("nlockmgr")), (PORTMAPPER, None)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(answer_calls(listener, program, vec![]));
            let target = Target::new(addr.ip(), addr.port(), Duration::from_secs(1));
            assert_eq!(which_helper(&target, true).await.map(|(_, name, _)| name), name);
        }
        let other_version = words(&[7, 1, 0, 0, 0, OTHER_VERSION, 2, 4]);
        assert!(is_there(&other_version, 7) && results(&other_version, 7).is_none());
    }

    #[tokio::test]
    async fn ignores_other_services() {
        for data in [&b"220 ftp\r\n"[..], b"\xff\xff\xff\xff", b"\x80\x00\x00\x04abcd", b""] {
            let target = server_saying(data).await;
            let mut port = Port::new(target.port, Proto::Tcp);
            check(&target, &mut port).await;
            assert_eq!(port, Port::new(target.port, Proto::Tcp));
        }
    }
}
