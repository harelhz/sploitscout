//! SMB 1: all that Windows XP and Samba 3 speak, and long obsolete everywhere else.
//!
//! Everything is sent as plain ASCII, which every server accepts and which needs no padding.

use super::{Smb, Transport};
use crate::checks::ntlm::{self, Challenge, Who};
use crate::checks::wire::{Put, part, u16_at, u32_at};
use crate::net::{Target, printable};
use std::net::IpAddr;

// Commands.
const NEGOTIATE: u8 = 0x72;
const SESSION_SETUP: u8 = 0x73;
const TREE_CONNECT: u8 = 0x75;
const TRANSACTION: u8 = 0x25;
const CREATE: u8 = 0xa2;
const READ: u8 = 0x2e;

// What a transaction does with a pipe.
const PEEK_PIPE: u16 = 0x23;
const CALL_PIPE: u16 = 0x26;

const OK: u32 = 0;
const MORE_TO_READ: u32 = 0x8000_0005;
const OUT_OF_RESOURCES: u32 = 0xc000_0205;
const NO_SUCH_PIPE: u32 = 0xc000_0008;
const DENIED: u32 = 0xc000_0022;

/// Length of the header. Answers count their offsets from its start.
const HEAD: usize = 32;
/// Login messages use NTLM ("extended security") instead of the scheme from the 1980s.
const EXTENDED: u32 = 0x8000_0000;
/// Starts the parameters of a command that no other command follows.
const ALONE: [u8; 4] = [0xff, 0, 0, 0];

pub struct Session {
    transport: Transport,
    extended: bool,
    pub must_sign: bool,
    /// Number of the last question. Its answer has the same one.
    message: u16,
    user: u16,
    tree: u16,
    pipe: u16,
    /// How the server describes itself: "Windows 7 Professional 7601 Service Pack 1" or "Unix".
    pub system: String,
    /// "Samba 3.0.20-Debian", or a Windows version again.
    pub software: String,
}

struct Reply {
    status: u32,
    data: Vec<u8>,
}

impl Reply {
    /// Two-byte parameters of the answer.
    fn params(&self) -> &[u8] {
        let count = self.data.get(HEAD).copied().unwrap_or(0) as usize;
        part(&self.data, HEAD + 1, 2 * count).unwrap_or_default()
    }

    /// What follows the parameters.
    fn body(&self) -> &[u8] {
        self.data.get(HEAD + 3 + self.params().len()..).unwrap_or_default()
    }
}

impl Session {
    /// Our own address on the way to this server.
    pub fn our_ip(&self) -> Option<IpAddr> {
        self.transport.stream.local_addr().ok().map(|a| a.ip())
    }

    async fn ask(&mut self, command: u8, params: &[u8], body: &[u8]) -> Option<Reply> {
        const LONG_NAMES_AND_NT_ERRORS: u16 = 0x4001;
        const IS_ANSWER: u8 = 0x80;
        let flags = LONG_NAMES_AND_NT_ERRORS | if self.extended { 0x800 } else { 0 };
        let message = self.message.wrapping_add(1);
        self.message = message;
        let msg = vec![]
            .put(b"\xffSMB")
            .u8(command)
            .u32(0)
            .u8(0x18)
            .u16(flags)
            .zeros(12)
            .u16(self.tree)
            .u16(0x5c07) // our process number, which does not matter
            .u16(self.user)
            .u16(message)
            .u8(params.len() as u8 / 2)
            .put(params)
            .u16(body.len() as u16)
            .put(body);
        let is_ours = |data: &[u8]| {
            let is_answer = data.starts_with(b"\xffSMB") && data.get(9)? & IS_ANSWER != 0;
            is_answer.then_some(u16_at(data, 30)? == message)
        };
        let data = self.transport.ask(&msg, is_ours).await?;
        Some(Reply { status: u32_at(&data, 5)?, data })
    }

    async fn login_step(&mut self, token: &[u8]) -> Option<Reply> {
        const NT_COMMANDS_AND_ERRORS: u32 = 0x50;
        let params = vec![].put(&ALONE).u16(61440).u16(2).u16(1).u32(0);
        let (params, body) = if self.extended {
            let params = params.u16(token.len() as u16).u32(0).u32(NT_COMMANDS_AND_ERRORS | EXTENDED);
            (params, token.to_vec().zeros(2))
        } else {
            (params.u32(0).u32(0).u32(NT_COMMANDS_AND_ERRORS), vec![0; 4])
        };
        let reply = self.ask(SESSION_SETUP, &params, &body).await?;
        self.user = u16_at(&reply.data, 28)?;
        let token = if self.extended { u16_at(reply.params(), 6).unwrap_or(0) as usize } else { 0 };
        let mut texts =
            reply.body().get(token..).unwrap_or_default().split(|&b| b == 0).map(|t| printable(t, 100));
        self.system = texts.next().unwrap_or_default();
        self.software = texts.next().unwrap_or_default();
        Some(reply)
    }

    /// Ask something about a pipe on IPC$.
    async fn transaction(&mut self, what: u16, pipe: u16, data: &[u8], most: [u16; 2]) -> Option<Reply> {
        const NAME: &[u8] = b"\\PIPE\\\0";
        let len = data.len() as u16;
        let at = (HEAD + 3 + 32 + NAME.len()) as u16;
        let params = vec![].u16(0).u16(len).u16(most[0]).u16(most[1]).zeros(10);
        let params = params.u16(0).u16(at).u16(len).u16(at).u16(2).u16(what).u16(pipe);
        self.ask(TRANSACTION, &params, &NAME.to_vec().put(data)).await
    }

    /// The harmless MS17-010 test every scanner uses: peek into pipe 0, which does not exist, and
    /// allow the largest possible answer. A patched server notices the bad pipe. An unpatched one
    /// first tries to reserve space for the answer and complains about that.
    pub async fn has_ms17_010(&mut self, host: &str) -> Option<bool> {
        self.open_share(&format!(r"\\{host}\IPC$")).await?;
        match self.transaction(PEEK_PIPE, 0, &[], [0xffff; 2]).await?.status {
            NO_SUCH_PIPE | DENIED => Some(true),
            OUT_OF_RESOURCES => Some(false),
            _ => None,
        }
    }
}

impl Smb for Session {
    /// `None` means SMB 1 is switched off.
    async fn connect(target: &Target, _: Who) -> Option<Session> {
        let transport = Transport::open(target).await?;
        let mut smb = Session {
            transport,
            extended: true,
            must_sign: false,
            message: 0,
            user: 0,
            tree: 0,
            pipe: 0,
            system: String::new(),
            software: String::new(),
        };
        let reply = smb.ask(NEGOTIATE, &[], b"\x02NT LM 0.12\0").await?;
        let params = reply.params();
        if u16_at(params, 0)? != 0 {
            return None;
        }
        smb.must_sign = params.get(2)? & 8 != 0;
        smb.extended = u32_at(params, 19)? & EXTENDED != 0;
        Some(smb)
    }

    async fn login(&mut self, who: Who) -> (Option<Challenge>, bool) {
        let reply = self.login_step(&ntlm::wrap_first(&ntlm::negotiate(0))).await;
        let Some(reply) = reply else { return (None, false) };
        if !self.extended {
            return (None, reply.status == OK && who == Who::Nobody);
        }
        let Some(challenge) = Challenge::find(&reply.data) else { return (None, false) };
        let Some((token, _)) = challenge.login(who) else { return (Some(challenge), false) };
        let reply = self.login_step(&ntlm::wrap_last(&token)).await;
        (Some(challenge), reply.is_some_and(|r| r.status == OK))
    }

    async fn open_share(&mut self, path: &str) -> Option<u32> {
        const READ_ONLY: u32 = 1;
        if !path.is_ascii() {
            return None;
        }
        // Flag 8 asks for the access rights. The empty password belongs to the share, not to us.
        let params = vec![].put(&ALONE).u16(8).u16(1);
        let reply = self.ask(TREE_CONNECT, &params, format!("\0{path}\0?????\0").as_bytes()).await?;
        if reply.status != OK {
            return None;
        }
        self.tree = u16_at(&reply.data, 24)?;
        Some(u32_at(reply.params(), 6).unwrap_or(READ_ONLY))
    }

    async fn open_top(&mut self) -> bool {
        const LIST: u32 = 0x0010_0001;
        const OPEN_EXISTING: u32 = 1;
        const FOLDER: u32 = 1;
        // The 7 means that others may use it too, the 2 that the server may act as us.
        let params = vec![].put(&ALONE).u8(0).u16(1).zeros(8).u32(LIST).zeros(12).u32(7);
        let params = params.u32(OPEN_EXISTING).u32(FOLDER).u32(2).u8(0);
        self.ask(CREATE, &params, b"\\\0").await.is_some_and(|r| r.status == OK)
    }

    async fn open_pipe(&mut self, name: &str) -> Option<()> {
        const READ_AND_WRITE: u32 = 0x0002_019f;
        const OPEN_EXISTING: u32 = 1;
        let params = vec![]
            .put(&ALONE)
            .u8(0)
            .u16(name.len() as u16 + 1)
            .zeros(8)
            .u32(READ_AND_WRITE)
            .zeros(12)
            .u32(3) // others may use it too
            .u32(OPEN_EXISTING)
            .u32(0)
            .u32(2) // the server may act as us
            .u8(0);
        let reply = self.ask(CREATE, &params, format!("\\{name}\0").as_bytes()).await?;
        self.pipe = u16_at(reply.params(), 5).filter(|_| reply.status == OK)?;
        Some(())
    }

    async fn call_pipe(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let reply = self.transaction(CALL_PIPE, self.pipe, data, [0, 4280]).await?;
        if !matches!(reply.status, OK | MORE_TO_READ) {
            return None;
        }
        let (len, at) = (u16_at(reply.params(), 12)?, u16_at(reply.params(), 14)?);
        part(&reply.data, at as usize, len as usize).map(<[u8]>::to_vec)
    }

    async fn read_pipe(&mut self) -> Option<Vec<u8>> {
        let params = vec![].put(&ALONE).u16(self.pipe).u32(0).u16(4280).zeros(8);
        let reply = self.ask(READ, &params, &[]).await?;
        if !matches!(reply.status, OK | MORE_TO_READ) {
            return None;
        }
        let (len, at) = (u16_at(reply.params(), 10)?, u16_at(reply.params(), 12)?);
        part(&reply.data, at as usize, len as usize).map(<[u8]>::to_vec)
    }
}
