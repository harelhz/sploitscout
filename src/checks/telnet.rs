//! Telnet: refuses every option the server proposes, then reads the text it shows before asking for
//! a login. That text often names the machine and its system. Nothing is typed.

use super::talk::PATIENCE;
use crate::model::{Command, Issue, Port};
use crate::net::{Target, printable, within};
use regex::Regex;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// Telnet commands. Each starts with the byte IAC.
const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const BEGIN: u8 = 250;
const END: u8 = 240;

const MAX_TEXT: usize = 16 * 1024;

pub async fn check(target: &Target, port: &mut Port) {
    let mut text = vec![];
    let _ = timeout(PATIENCE - Duration::from_secs(1), read_welcome(target, port.tls, &mut text)).await;
    describe(target, port, &String::from_utf8_lossy(&text));
}

/// Collect the text up to the first prompt.
async fn read_welcome(target: &Target, tls: bool, text: &mut Vec<u8>) -> Option<()> {
    let mut conn = target.open(tls).await.ok()?;
    let mut unread = vec![];
    let mut buf = [0u8; 4096];
    while text.len() < MAX_TEXT && unread.len() < MAX_TEXT && !asks_for_login(text) {
        // Servers may look up our name before they show anything.
        let wait = if text.is_empty() { PATIENCE / 2 } else { target.timeout };
        let n = within(wait, conn.read(&mut buf)).await.ok().filter(|n| *n > 0)?;
        unread.extend_from_slice(&buf[..n]);
        let refusals = digest(&mut unread, text);
        within(target.timeout, conn.write_all(&refusals)).await.ok()?;
    }
    Some(())
}

/// Move plain text from `unread` to `text` and return our answer to the commands in between.
/// A command that has not fully arrived stays in `unread`.
fn digest(unread: &mut Vec<u8>, text: &mut Vec<u8>) -> Vec<u8> {
    let mut answer = vec![];
    let mut rest = unread.as_slice();
    loop {
        rest = match rest {
            [IAC, IAC, after @ ..] => {
                text.push(IAC);
                after
            }
            [IAC, DO, option, after @ ..] => {
                answer.extend([IAC, WONT, *option]);
                after
            }
            [IAC, WILL, option, after @ ..] => {
                answer.extend([IAC, DONT, *option]);
                after
            }
            [IAC, WONT | DONT, _, after @ ..] => after,
            [IAC, BEGIN, body @ ..] => match body.windows(2).position(|w| w == [IAC, END]) {
                Some(end) => &body[end + 2..],
                None => break,
            },
            [IAC] | [IAC, DO | WILL | WONT | DONT] | [] => break,
            [IAC, _, after @ ..] => after,
            [byte, after @ ..] => {
                text.push(*byte);
                after
            }
        };
    }
    *unread = rest.to_vec();
    answer
}

fn last_line(text: &str) -> &str {
    text.rsplit(['\n', '\r']).next().unwrap_or("").trim()
}

fn asks_for_login(text: &[u8]) -> bool {
    let line = String::from_utf8_lossy(text).to_lowercase();
    ["login:", "username:", "password:", "user:", "name:"].iter().any(|p| last_line(&line).ends_with(p))
}

fn describe(target: &Target, port: &mut Port, text: &str) {
    static HOST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([\w.-]+) login:$").unwrap());
    let prompt = last_line(text);
    if let Some(host) = HOST.captures(prompt)
        && !["user", "please", "account", "your"].contains(&host[1].to_lowercase().as_str())
    {
        port.add_name(&host[1]);
        port.note("name", &host[1]);
    }
    if port.os.is_none() {
        port.os = os_hint(text);
    }
    let message = printable(wordy_lines(text).as_bytes(), 250);
    let lower = message.to_lowercase();
    if ["password", "login with", "log in with"].iter().any(|hint| lower.contains(hint)) {
        port.hot("message", message);
    } else {
        port.note("message", message);
    }
    if is_shell(prompt) {
        port.issue(report(target, prompt));
    }
}

/// The text without its prompt and without ASCII art, whose lines are mostly punctuation.
fn wordy_lines(text: &str) -> String {
    let body = if asks_for_login(text.as_bytes()) || is_shell(last_line(text)) {
        text.rsplit_once(['\n', '\r']).map_or("", |(body, _)| body)
    } else {
        text
    };
    let has_words = |line: &&str| {
        let visible = line.chars().filter(|c| !c.is_whitespace()).count();
        line.chars().filter(|c| c.is_alphanumeric()).count() * 3 > visible * 2
    };
    body.lines().filter(has_words).collect::<Vec<_>>().join("\n")
}

/// The system named in lines such as "Ubuntu 8.04" or "Debian GNU/Linux 7".
fn os_hint(text: &str) -> Option<String> {
    static SYSTEM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?x) \b(?: Ubuntu\ \d[\d.]*(?:\ LTS)? | Debian\ GNU/Linux\ \d+ | Fedora\ (?:\w+\ )?release\ \d+
            | CentOS\ (?:Linux\ )?release\ \d[\d.]* | Red\ Hat\ [\w\ ]*release\ \d[\d.]* | SunOS\ \d[\d.]*
            | (?:Free|Net|Open)BSD | MikroTik\ v\d[\d.]* | Linux\ \d[\w.-]* )",
        )
        .unwrap()
    });
    if text.contains("Microsoft Telnet") {
        return Some("Windows".into());
    }
    SYSTEM.find(text).map(|m| m.as_str().trim_end_matches('.').to_string())
}

/// "root@router:~#", "/ #", "switch1#" or "$": a prompt that takes commands, with no login before it.
fn is_shell(prompt: &str) -> bool {
    static SHELL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:[\w.-]*|[~/][\w./~-]* ?|\[?[\w.-]+@[\w.-]+[: ][\w./~-]*\]? ?)[#$]$").unwrap()
    });
    prompt.len() < 80 && SHELL.is_match(prompt)
}

fn report(target: &Target, prompt: &str) -> Issue {
    Issue {
        id: "telnet-no-login".into(),
        title: "Telnet opens a command prompt without a login".into(),
        what: format!(
            "Connecting is enough: the server never asks for a name or password and shows the prompt \
             \"{prompt}\" right away, so anyone can type commands."
        ),
        score: 96,
        commands: vec![Command::new(
            format!("telnet {} {}", target.ip, target.port),
            "Connect and type a command, for example id",
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::talk::tests::server_saying;
    use crate::model::Proto;
    use tokio::net::TcpListener;

    fn read(text: &str) -> Port {
        let mut port = Port::new(23, Proto::Tcp);
        describe(&Target::new([10, 10, 10, 3].into(), 23, Duration::from_secs(1)), &mut port, text);
        port
    }

    #[test]
    fn options_are_refused_and_text_is_kept() {
        let mut unread =
            b"\xff\xfd\x18Hi\xff\xfb\x01\xff\xfa\x18\x01\xff\xf0\xff\xff!\xff\xfe\x01\xff\xf1.\xff\xfd"
                .to_vec();
        let mut text = vec![];
        assert_eq!(digest(&mut unread, &mut text), b"\xff\xfc\x18\xff\xfe\x01");
        assert_eq!(text, b"Hi\xff!.");
        assert_eq!(unread, b"\xff\xfd");
        for cut in [&b"\xff"[..], b"\xff\xfa", b"\xff\xfa\x18\x01\xff"] {
            let mut unread = cut.to_vec();
            assert!(digest(&mut unread, &mut text).is_empty());
            assert_eq!(unread, cut);
        }
    }

    #[test]
    fn the_welcome_names_host_and_system() {
        let port = read(
            "\r\n                _                  _       _ _  \r\n _ __ ___   ___| |_ __ _ ___ _ __ | | ___ (_) |_\r\n\r\n\
             Warning: Never expose this VM to an untrusted network!\r\n\r\nLogin with msfadmin/msfadmin to get started\
             \r\n\r\n\r\nmetasploitable login: ",
        );
        assert_eq!(port.notes[0].text, "metasploitable");
        assert_eq!(
            port.notes[1].text,
            "Warning: Never expose this VM to an untrusted network! Login with msfadmin/msfadmin to get started"
        );
        assert!(port.notes[1].hot && port.issues.is_empty());

        let os = |text: &str| read(text).os.unwrap_or_default();
        assert_eq!(os("Ubuntu 20.04.2 LTS\r\nweb.acme.htb login: "), "Ubuntu 20.04.2 LTS");
        assert_eq!(read("Ubuntu 8.04\r\nweb.acme.htb login: ").names, ["web.acme.htb"]);
        assert_eq!(os("Debian GNU/Linux 7\r\nx login: "), "Debian GNU/Linux 7");
        assert_eq!(os("CentOS release 5.5 (Final)\r\nKernel 2.6.18 on an i686"), "CentOS release 5.5");
        assert_eq!(os("Linux 2.6.24-16-server (box) (pts/1)\r\n\r\nbox login: "), "Linux 2.6.24-16-server");
        assert_eq!(os("Welcome to Microsoft Telnet Service \r\n\n\rlogin: "), "Windows");
        assert_eq!(os("HP JetDirect\r\n\r\nPassword: "), "");
        assert_eq!(read("User login: ").notes, []);
    }

    #[test]
    fn a_shell_is_told_from_a_question() {
        for prompt in ["#", "$", "/ #", "~ $", "root@OpenWrt:/# ", "[root@box ~]#", "bash-4.2$", "switch1#"] {
            assert_eq!(read(&format!("Hello\r\n{prompt}")).issues[0].score, 96, "{prompt}");
        }
        for prompt in ["login:", "Router>", "Enter account #", "#######", "Choice: ", "", "Hello\r\n#\r\n"] {
            assert!(read(prompt).issues.is_empty(), "{prompt}");
        }
    }

    /// Like the usual Linux telnetd, which stays silent until each round of options is settled.
    #[tokio::test]
    async fn negotiates_until_the_prompt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            for (offer, refusal) in [
                (
                    &b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27"[..],
                    &b"\xff\xfc\x18\xff\xfc\x20\xff\xfc\x23\xff\xfc\x27"[..],
                ),
                (
                    b"\xff\xfb\x03\xff\xfd\x01\xff\xfd\x1f\xff\xfb\x05",
                    b"\xff\xfe\x03\xff\xfc\x01\xff\xfc\x1f\xff\xfe\x05",
                ),
            ] {
                conn.write_all(offer).await.unwrap();
                let mut answer = vec![0u8; refusal.len()];
                conn.read_exact(&mut answer).await.unwrap();
                assert_eq!(answer, refusal);
            }
            conn.write_all(b"Ubuntu 8.04\r\nmetasploitable login: ").await.unwrap();
            // Stay connected: the check must stop at the prompt by itself.
            conn.read_u8().await.ok();
        });
        let target = Target::new(addr.ip(), addr.port(), Duration::from_secs(5));
        let mut port = Port::new(target.port, Proto::Tcp);
        let quick = timeout(Duration::from_secs(2), check(&target, &mut port)).await;
        assert!(quick.is_ok());
        assert_eq!(
            (port.os.as_deref(), port.notes[0].text.as_str()),
            (Some("Ubuntu 8.04"), "metasploitable")
        );
    }

    #[tokio::test]
    async fn silence_teaches_nothing() {
        let target = server_saying(b"").await;
        let mut port = Port::new(target.port, Proto::Tcp);
        check(&target, &mut port).await;
        assert_eq!(port, Port::new(target.port, Proto::Tcp));
    }
}
