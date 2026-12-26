//! SMB, Windows file sharing (ports 445 and 139).
//!
//! Learns without a password: protocol versions and signing, computer name, domain and Windows
//! version, the exact Samba version, which shares anyone can open, who has an account, and whether
//! the EternalBlue patch (MS17-010) is missing. Shares are only opened: nothing inside is listed or
//! read. The only login we try is Guest with an empty password.

mod accounts;
mod rpc;
#[cfg(test)]
mod tests;
mod v1;
mod v2;

use super::netbios::encode_name;
use super::ntlm::{Challenge, Who};
use super::wire::Put;
use crate::model::{Command, Issue, Port, Software, shell_quote};
use crate::net::{Target, is_trick, printable, read_n, within};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

use accounts::{Account, Accounts, Source};

/// The name under which bugs in Windows file sharing are known.
const WINDOWS: &str = "Microsoft Windows SMB";
/// EternalBlue and its relatives.
const MS17_010: [&str; 6] =
    ["CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145", "CVE-2017-0146", "CVE-2017-0147", "CVE-2017-0148"];
/// If there are more shares than this, the rest is only named and not tried.
const MOST_SHARES: usize = 40;

/// What the checks need from a connection, whichever SMB generation it speaks.
trait Smb: Sized {
    /// Connect and agree on a protocol version that suits this login.
    async fn connect(target: &Target, who: Who) -> Option<Self>;
    /// Log in. Gives what the server said about itself, and whether it let us in.
    async fn login(&mut self, who: Who) -> (Option<Challenge>, bool);
    /// Connect to a share. Gives the access rights it allows, `None` if refused.
    async fn open_share(&mut self, path: &str) -> Option<u32>;
    /// Open the top folder of that share for listing. True if we may.
    async fn open_top(&mut self) -> bool;
    /// Open a named pipe on the IPC$ share.
    async fn open_pipe(&mut self, name: &str) -> Option<()>;
    /// Send a message down the pipe and return the first part of the answer.
    async fn call_pipe(&mut self, data: &[u8]) -> Option<Vec<u8>>;
    /// The next part of the answer.
    async fn read_pipe(&mut self) -> Option<Vec<u8>>;
}

pub async fn check(target: &Target, port: &mut Port) {
    // Every step has its own time limit. This one is for servers that answer everything slowly.
    let done = timeout(target.timeout * 10, talk(target, port)).await;
    if done.is_err() && !port.notes.is_empty() {
        port.note("smb", "too slow to check everything");
    }
}

async fn talk(target: &Target, port: &mut Port) {
    let mut modern = v2::Session::connect(target, Who::Nobody).await;
    let mut welcome = false;
    if let Some(smb) = &mut modern {
        port.note("smb", format!("version {}", smb.version()));
        note_signing(port, smb.must_sign);
        welcome = greet(smb, port).await;
        if smb.kerberos_only {
            port.note("login", "NTLM is switched off, only Kerberos works (option -k in most tools)");
        }
    }
    // The shares come last, because there can be many of them.
    let old = check_old_version(target, port, modern.is_none()).await;
    if let Some(smb) = modern {
        explore(smb, welcome, target, port, "").await;
    } else if let Some((smb, welcome)) = old {
        // Today's smbclient refuses to speak SMB 1 unless told to.
        explore(smb, welcome, target, port, "--option='client min protocol=NT1' ").await;
    }
}

/// See if SMB 1 is on, and if so, whether the EternalBlue patch is missing. Gives the connection, and
/// whether the server let us in as nobody.
async fn check_old_version(target: &Target, port: &mut Port, only_old: bool) -> Option<(v1::Session, bool)> {
    let start = Instant::now();
    let Some(mut smb) = v1::Session::connect(target, Who::Nobody).await else {
        if only_old {
            return None;
        }
        if start.elapsed() < target.timeout {
            // It said no, and EternalBlue needs the old version.
            port.settled.extend(MS17_010);
        } else {
            port.note("smb", "no answer when asked for the old SMBv1, so it may be on");
        }
        return None;
    };
    port.hot("smb", "SMBv1 is enabled, an old version full of known holes");
    if only_old {
        note_signing(port, smb.must_sign);
    }
    let welcome = greet(&mut smb, port).await;
    note_system(port, &smb.system, &smb.software);
    if welcome && !is_samba(port) {
        let patched = smb.has_ms17_010(&target.ip.to_string()).await;
        if patched.is_some() {
            port.settled.extend(MS17_010);
        }
        match patched {
            Some(true) => port.note("ms17-010", "patched, so the EternalBlue exploit does not work"),
            Some(false) => report_ms17_010(target, port, smb.our_ip()),
            None => {}
        }
    }
    Some((smb, welcome))
}

/// Log in as nobody and note down what the server says about itself. True if it let us in.
async fn greet(smb: &mut impl Smb, port: &mut Port) -> bool {
    let (challenge, welcome) = smb.login(Who::Nobody).await;
    if let Some(challenge) = challenge {
        challenge.describe(port, WINDOWS, "smb");
        if challenge.is_samba() {
            note_samba(port, "");
        }
    }
    welcome
}

/// List the shares and try to open them, as nobody if the server is fine with that (`welcome`). If
/// none opens, try again as Guest.
async fn explore<S: Smb>(mut smb: S, welcome: bool, target: &Target, port: &mut Port, option: &str) {
    let host = target.ip.to_string();
    let (mut shares, mut accounts) = (None, None);
    if welcome {
        shares = list_shares(&mut smb, &host).await;
        accounts = list_accounts(&mut smb, target).await;
    }
    // Some servers only talk to one visitor at a time.
    drop(smb);
    let (mut login, mut user) = ("-N", "''");
    let locked = !shares.iter().flatten().any(Share::is_open_folder);
    if (locked || accounts.is_none())
        && let Some(mut smb) = S::connect(target, Who::Guest).await
        && smb.login(Who::Guest).await.1
    {
        report_guest(target, port);
        if locked && let Some(as_guest) = list_shares(&mut smb, &host).await {
            (shares, login) = (Some(as_guest), "-U 'Guest%'");
        }
        if accounts.is_none() {
            (accounts, user) = (list_accounts(&mut smb, target).await, "Guest");
        }
    }
    if let Some(shares) = shares {
        report_shares(target, port, &shares, &format!("{option}{login}"));
    }
    if let Some(accounts) = accounts {
        report_accounts(target, port, &accounts, user);
    }
}

async fn list_accounts(smb: &mut impl Smb, target: &Target) -> Option<Accounts> {
    smb.open_share(&format!(r"\\{}\IPC$", target.ip)).await?;
    // There can be many questions. A slow server must not cost us what we already know.
    accounts::list(smb, Instant::now() + target.timeout * 3).await
}

/// Ask for the list of shares, then try each folder once to see if it opens.
async fn list_shares(smb: &mut impl Smb, host: &str) -> Option<Vec<Share>> {
    smb.open_share(&format!(r"\\{host}\IPC$")).await?;
    let mut shares = rpc::list_shares(smb, host).await?;
    for share in shares.iter_mut().filter(|s| s.kind == Share::FOLDER).take(MOST_SHARES) {
        let rights = smb.open_share(&format!(r"\\{host}\{}", share.name)).await;
        // Many shares let everybody in, and then every file behind them is locked.
        share.access = if rights.is_some() && smb.open_top().await { rights } else { None };
    }
    Some(shares)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Share {
    name: String,
    remark: String,
    kind: u8,
    /// Rights the share allows us, `None` if we cannot look inside or did not try.
    access: Option<u32>,
}

impl Share {
    // Kinds.
    const FOLDER: u8 = 0;
    const PIPES: u8 = 3;
    // Rights.
    const READ: u32 = 1;
    const WRITE: u32 = 2;

    fn can(&self, right: u32) -> bool {
        self.access.is_some_and(|rights| rights & right != 0)
    }

    /// Opens for us and may hold something interesting. The names below exist on most servers and
    /// are open by design.
    fn is_open_folder(&self) -> bool {
        const EVERYWHERE: [&str; 4] = ["IPC$", "print$", "NETLOGON", "SYSVOL"];
        self.can(Self::READ) && !EVERYWHERE.iter().any(|name| self.name.eq_ignore_ascii_case(name))
    }

    fn safe_name(&self) -> String {
        printable(self.name.as_bytes(), 80)
    }

    /// `backups "Nightly copies" (open)`
    fn describe(&self) -> String {
        let mut text = self.safe_name();
        if !self.name.ends_with('$') && !self.remark.is_empty() {
            text += &format!(" \"{}\"", printable(self.remark.as_bytes(), 60));
        }
        match (self.can(Self::READ), self.can(Self::WRITE)) {
            (true, true) => text + " (open, maybe writable)",
            (true, false) => text + " (open)",
            _ => text,
        }
    }
}

fn note_signing(port: &mut Port, required: bool) {
    if required {
        port.note("signing", "required");
    } else {
        port.hot("signing", "not required (NTLM relay possible)");
    }
}

/// SMB 1 servers describe themselves: "Windows 7 Professional 7601 Service Pack 1", "Samba 3.0.20-Debian".
fn note_system(port: &mut Port, system: &str, software: &str) {
    if let Some(version) = software.strip_prefix("Samba ") {
        note_samba(port, version);
    } else if system.starts_with("Windows ") {
        // This is more exact than the name we guessed from the build number.
        let (system, version) = match system {
            "Windows 5.0" => ("Windows 2000", "5.0"),
            "Windows 5.1" => ("Windows XP", "5.1"),
            exact => (exact, ""),
        };
        // These two are so old that their login may not tell the version.
        if !version.is_empty() && port.software.iter().all(|s| s.product != WINDOWS) {
            port.add_software(Software::new(WINDOWS, version, "smb"));
        }
        port.notes.retain(|n| n.label != "os");
        port.note("os", system);
        port.os = Some(system.into());
    }
}

fn note_samba(port: &mut Port, version: &str) {
    const UNKNOWN: &str = "Linux/Unix";
    port.add_software(Software::new("Samba", version, "smb"));
    // Samba likes to pose as Windows.
    port.software.retain(|s| s.product != WINDOWS);
    port.notes.retain(|n| n.label != "os");
    if port.os.as_deref().is_none_or(|os| os == UNKNOWN || os.starts_with("Windows")) {
        let system = ["Debian", "Ubuntu"].into_iter().find(|name| version.contains(name));
        port.os = Some(system.unwrap_or(UNKNOWN).into());
    }
}

fn is_samba(port: &Port) -> bool {
    port.software.iter().any(|s| s.product == "Samba")
}

fn report_shares(target: &Target, port: &mut Port, shares: &[Share], options: &str) {
    // By default Samba describes its IPC$ share as "IPC Service (Samba 4.9.5-Debian)".
    for text in shares.iter().filter(|s| s.kind == Share::PIPES).map(|s| &s.remark) {
        let version = text.split_once("Samba ").and_then(|(_, rest)| rest.split([' ', ')', ',']).next());
        if let Some(version) = version.filter(|v| v.starts_with(|c: char| c.is_ascii_digit())) {
            note_samba(port, &printable(version.as_bytes(), 40));
        }
    }

    const MOST_NAMED: usize = 15;
    let (open, closed): (Vec<&Share>, Vec<&Share>) = shares.iter().partition(|s| s.is_open_folder());
    let mut list: Vec<String> = open.iter().chain(&closed).take(MOST_NAMED).map(|s| s.describe()).collect();
    if shares.len() > MOST_NAMED {
        list.push(format!("and {} more", shares.len() - MOST_NAMED));
    }
    let list = list.join(", ");
    if open.is_empty() {
        port.note("shares", list);
        return;
    }
    port.hot("shares", list);
    let port_option = unless_usual(target, &[139, 445], " -p ");
    let look = |share: &&Share| {
        let path = shell_quote(&format!("//{}/{}", target.ip, share.name));
        let run = format!("smbclient {options}{port_option} {path} -c 'recurse; ls'");
        Command::new(run, format!("List every file in {}", share.safe_name()))
    };
    let names = open.iter().take(5).map(|s| s.safe_name()).collect::<Vec<_>>().join(", ");
    port.issue(Issue {
        id: "smb-open-shares".into(),
        title: format!("Shared folders open without a password: {names}"),
        what:
            "Anyone can connect to these shared folders. Look inside for passwords, config files and backups."
                .into(),
        score: 78,
        commands: open.iter().filter(|s| is_visible(&s.name)).take(5).map(look).collect(),
    });
}

/// The screen shows this name as it is. Quotes keep the shell away from other characters, but not the
/// terminal from these.
fn is_visible(name: &str) -> bool {
    !name.contains(|c: char| c.is_control() || is_trick(c))
}

/// A user name for the command line of nxc. If it is the name of a file, such as ".ssh/id_rsa", nxc sends
/// every line of that file to the server. Windows allows no slashes in names, so only a trap has them.
fn login_name(name: &str) -> Option<String> {
    let harmless = is_visible(name) && !name.starts_with('-') && !name.contains(['/', '\\']);
    harmless.then(|| shell_quote(name))
}

/// Tell a tool the port, unless it is one of those that this tool tries by itself.
fn unless_usual(target: &Target, tried: &[u16], option: &str) -> String {
    if tried.contains(&target.port) { String::new() } else { format!("{option}{}", target.port) }
}

fn report_guest(target: &Target, port: &mut Port) {
    // Samba lets strangers in as guest on purpose. On Windows somebody switched it on.
    if is_samba(port) {
        return;
    }
    port.issue(Issue {
        id: "smb-guest-login".into(),
        title: "The Guest account works without a password".into(),
        what: "Guest is normally switched off. Somebody turned it on, so look at what else it may open."
            .into(),
        score: 60,
        commands: vec![Command::new(
            format!(
                "nxc smb {}{} -u Guest -p '' --shares",
                target.ip,
                unless_usual(target, &[445], " --port ")
            ),
            "List the shared folders, and what Guest may do in each",
        )],
    });
}

fn report_accounts(target: &Target, port: &mut Port, accounts: &Accounts, user: &str) {
    /// Every machine has these, or nobody can log in with them.
    const USUAL: [&str; 6] =
        ["administrator", "guest", "krbtgt", "defaultaccount", "wdagutilityaccount", "nobody"];
    const MOST_NAMED: usize = 10;
    let name = |account: &Account| printable(account.name.as_bytes(), 40);
    let their_port = unless_usual(target, &[445], " --port ");
    match accounts.lockout {
        Some(0) => port.note("lockout", "none, wrong passwords never lock an account"),
        Some(tries) => port.note("lockout", format!("{tries} wrong passwords lock an account")),
        None => {}
    }

    let hints = accounts.list.iter().filter(|account| account.may_tell_password());
    for account in hints.take(3) {
        let (name, about) = (name(account), printable(account.about.as_bytes(), 120));
        port.hot("password hint", format!("{name}: \"{about}\""));
        let log_in = |name| {
            Command::new(
                format!("nxc smb {}{their_port} -u {name} -p 'PASSWORD'", target.ip),
                "Log in. Put the password from the description in",
            )
        };
        port.issue(Issue {
            id: format!("smb-password-hint-{}", name.to_lowercase()),
            title: format!("The description of user {name} may contain a password"),
            what: format!(
                "Anyone can read it: \"{about}\" Try that password on the other users too, because first \
                 passwords are often the same for everybody."
            ),
            score: 88,
            commands: login_name(&account.name).map(log_in).into_iter().collect(),
        });
    }

    let people: Vec<String> = accounts
        .list
        .iter()
        .filter(|account| !account.disabled && !USUAL.contains(&account.name.to_lowercase().as_str()))
        .map(name)
        .collect();
    if people.is_empty() {
        return;
    }
    let short = |most: usize| {
        let mut list = people.iter().take(most).cloned().collect::<Vec<_>>().join(", ");
        if people.len() > most {
            list += &format!(" and {} more", people.len() - most);
        }
        list
    };
    port.hot("users", short(MOST_NAMED));
    let ip = target.ip;
    let run = match accounts.source {
        Source::Linux => format!("enum4linux-ng {ip} -R"),
        Source::Database => format!("nxc smb {ip}{their_port} -u {user} -p '' --users"),
        Source::Numbers => format!("nxc smb {ip}{their_port} -u {user} -p '' --rid-brute"),
    };
    port.issue(Issue {
        id: "smb-user-names".into(),
        title: format!("User names given to anyone who asks: {}", short(3)),
        what: "A name is half of a login. Try these with every password you find, on every service of this machine."
            .into(),
        score: 64,
        commands: vec![Command::new(run, "List all of them")],
    });
}

fn report_ms17_010(target: &Target, port: &mut Port, our_ip: Option<IpAddr>) {
    let our_ip = our_ip.map(|ip| format!("; set LHOST {ip}")).unwrap_or_default();
    let their_port = unless_usual(target, &[445], "; set RPORT ");
    let load = |module: &str| {
        let ip = target.ip;
        format!(
            "msfconsole -q -x 'use exploit/windows/smb/{module}; set RHOSTS {ip}{their_port}{our_ip}; check'"
        )
    };
    port.issue(Issue {
        id: "ms17-010".into(),
        title: "Missing EternalBlue patch (MS17-010)".into(),
        what: "A security update from March 2017 is missing. A public exploit gives anyone full control of this \
               machine (SYSTEM), without a password."
            .into(),
        score: 97,
        commands: vec![
            Command::new(load("ms17_010_eternalblue"), "Load the exploit and check the target. Type run to use it"),
            Command::new(load("ms17_010_psexec"), "The one for Windows XP, Server 2003 and 32-bit systems"),
        ],
    });
}

/// One TCP connection that carries SMB messages, each behind its kind and length.
struct Transport {
    stream: TcpStream,
    wait: Duration,
}

impl Transport {
    async fn open(target: &Target) -> Option<Transport> {
        let mut transport = Transport { stream: target.connect().await.ok()?, wait: target.timeout };
        if target.port == 139 {
            // This port first asks whom we are calling. Every machine answers to "*SMBSERVER".
            const CALL: u8 = 0x81;
            const ACCEPTED: u8 = 0x82;
            let names = encode_name(*b"*SMBSERVER      ").put(&encode_name(*b"PWNRADAR        "));
            transport.send(CALL, &names).await?;
            transport.receive().await.filter(|(kind, _)| *kind == ACCEPTED)?;
        }
        Some(transport)
    }

    /// Send a question and wait for the answer to it. `is_ours` skips the late answer to a question we
    /// had given up on, and says `None` to anything that is no answer at all.
    async fn ask(&mut self, msg: &[u8], is_ours: impl Fn(&[u8]) -> Option<bool>) -> Option<Vec<u8>> {
        const STILL_HERE: u8 = 0x85;
        self.send(0, msg).await?;
        loop {
            match self.receive().await? {
                (0, data) if is_ours(&data)? => return Some(data),
                (0 | STILL_HERE, _) => {}
                _ => return None,
            }
        }
    }

    async fn send(&mut self, kind: u8, msg: &[u8]) -> Option<()> {
        let [_, len @ ..] = (msg.len() as u32).to_be_bytes();
        within(self.wait, self.stream.write_all(&vec![kind].put(&len).put(msg))).await.ok()
    }

    async fn receive(&mut self) -> Option<(u8, Vec<u8>)> {
        // The largest answer we ask for is 64 KiB plus headers.
        const LONGEST: u32 = 128 * 1024;
        let head: [u8; 4] = read_n(&mut self.stream, 4, self.wait).await.ok()?.try_into().ok()?;
        let len = u32::from_be_bytes(head) & 0xff_ffff;
        if len > LONGEST {
            return None;
        }
        Some((head[0], read_n(&mut self.stream, len as usize, self.wait).await.ok()?))
    }
}
