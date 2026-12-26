//! What the text-protocol checks share: a line-by-line conversation, shell quoting, random names.

use crate::model::shell_quote;
use crate::net::{Conn, Target, within};
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

/// No check takes longer than this, however slowly the server answers.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// Nothing that calls itself a line is longer than this.
const MAX_LINE: usize = 16 * 1024;
const MAX_REPLY_LINES: usize = 200;

/// A conversation in lines of text.
pub struct Talk {
    conn: Conn,
    unread: Vec<u8>,
    /// How long to wait for one line.
    pub limit: Duration,
}

/// An FTP or SMTP answer: a three digit code and its text, line by line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl Reply {
    /// 2xx: the server did what it was asked.
    pub fn ok(&self) -> bool {
        self.code / 100 == 2
    }

    pub fn text(&self) -> String {
        self.lines.join(" ")
    }
}

impl Talk {
    pub async fn open(target: &Target, tls: bool) -> io::Result<Self> {
        Ok(Talk { conn: target.open(tls).await?, unread: vec![], limit: target.timeout })
    }

    /// Send text exactly as given, line ending included.
    pub async fn send(&mut self, text: &str) -> io::Result<()> {
        within(self.limit, self.conn.write_all(text.as_bytes())).await
    }

    /// The next line without its line ending. `None` when the server hangs up or stays silent.
    pub async fn line(&mut self) -> Option<String> {
        let deadline = Instant::now() + self.limit;
        let mut buf = [0u8; 4096];
        loop {
            if let Some(end) = memchr::memchr(b'\n', &self.unread) {
                let line: Vec<u8> = self.unread.drain(..=end).collect();
                return Some(text_of(&line));
            }
            if self.unread.len() > MAX_LINE {
                return None;
            }
            match timeout_at(deadline, self.conn.read(&mut buf)).await.ok()? {
                Ok(n) if n > 0 => self.unread.extend_from_slice(&buf[..n]),
                // The last words before hanging up often lack a line ending.
                _ => {
                    let rest = std::mem::take(&mut self.unread);
                    return (!rest.is_empty()).then(|| text_of(&rest));
                }
            }
        }
    }

    /// The next FTP or SMTP reply: "220 hi", or "220-hi" and more lines up to "220 bye".
    pub async fn reply(&mut self) -> Option<Reply> {
        let first = self.line().await?;
        let (code, mut more, text) = split_code(&first)?;
        let mut lines = vec![text.to_string()];
        while more && lines.len() < MAX_REPLY_LINES {
            let Some(line) = self.line().await else { break };
            match split_code(&line) {
                Some((c, m, text)) if c == code => {
                    more = m;
                    lines.push(text.to_string());
                }
                _ => lines.push(line),
            }
        }
        Some(Reply { code, lines })
    }

    /// Send an FTP or SMTP command and read the reply.
    pub async fn ask(&mut self, command: &str) -> Option<Reply> {
        self.send(&format!("{command}\r\n")).await.ok()?;
        self.reply().await
    }
}

fn text_of(line: &[u8]) -> String {
    String::from_utf8_lossy(line).trim_end_matches(['\r', '\n']).to_string()
}

/// "250-SIZE" is (250, more lines follow, "SIZE").
fn split_code(line: &str) -> Option<(u16, bool, &str)> {
    let digits = line.get(..3).filter(|d| d.bytes().all(|b| b.is_ascii_digit()))?;
    let rest = line.get(3..)?;
    match rest.chars().next() {
        Some('-') => Some((digits.parse().ok()?, true, &rest[1..])),
        Some(' ') => Some((digits.parse().ok()?, false, &rest[1..])),
        None => Some((digits.parse().ok()?, false, "")),
        Some(_) => None,
    }
}

/// Make a name from the network safe to paste into a shell. `None` if it has odd characters.
pub fn quote(name: &str) -> Option<String> {
    let readable = |c: char| c == ' ' || c.is_ascii_graphic() || c.is_alphanumeric();
    if name.is_empty() || name.len() > 255 || !name.chars().all(readable) || name.contains('\u{fffd}') {
        return None;
    }
    Some(shell_quote(name))
}

/// "a, b, c and 4 more"
pub fn some_of(names: &[String], max: usize) -> String {
    let shown = names.iter().take(max).cloned().collect::<Vec<_>>().join(", ");
    match names.len().saturating_sub(max) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// A different number every time, for message ids.
pub fn random() -> u64 {
    RandomState::new().hash_one(0)
}

/// A name nobody has: nine characters, which even the oldest servers accept.
pub fn random_name() -> String {
    format!("zq{:07x}", random() & 0xfff_ffff)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A local port that sends `data` to its first visitor and hangs up.
    pub async fn server_saying(data: &'static [u8]) -> Target {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            conn.write_all(data).await.ok();
        });
        Target::new(addr.ip(), addr.port(), Duration::from_secs(1))
    }

    #[tokio::test]
    async fn replies_span_lines_and_survive_garbage() {
        let target = server_saying(
            b"220-Welcome\r\n 221 not the end\r\n220 bye\r\n250\nnonsense\r\n25\xff x\r\n500-cut",
        )
        .await;
        let mut talk = Talk::open(&target, false).await.unwrap();
        let first = talk.reply().await.unwrap();
        assert_eq!((first.code, first.text().as_str()), (220, "Welcome  221 not the end bye"));
        assert_eq!(talk.reply().await, Some(Reply { code: 250, lines: vec!["".into()] }));
        assert_eq!(talk.reply().await, None);
        assert_eq!(talk.reply().await, None);
        assert_eq!(talk.reply().await, Some(Reply { code: 500, lines: vec!["cut".into()] }));
        assert_eq!(talk.line().await, None);
    }

    #[test]
    fn names_are_quoted_for_the_shell() {
        assert_eq!(quote("/srv/nfs-1").as_deref(), Some("/srv/nfs-1"));
        assert_eq!(quote("/my share").as_deref(), Some("'/my share'"));
        assert_eq!(quote("a'; reboot #").as_deref(), Some(r"'a'\''; reboot #'"));
        for bad in ["", "a\nb", "\x1b[2J", "bad\u{fffd}", "\u{202e}txt"] {
            assert_eq!(quote(bad), None);
        }
    }

    #[test]
    fn random_names_differ() {
        assert_ne!(random_name(), random_name());
        assert_eq!(random_name().len(), 9);
        assert_eq!(some_of(&["a".into(), "b".into(), "c".into()], 2), "a, b and 1 more");
    }
}
