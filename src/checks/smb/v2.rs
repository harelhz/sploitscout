//! SMB 2 and 3: what Windows Vista and everything newer speaks.

use super::{Smb, Transport};
use crate::checks::ntlm::{self, Challenge, Who, hmac};
use crate::checks::wire::{Put, part, u16_at, u32_at, u64_at, utf16};
use crate::net::Target;
use openssl::hash::MessageDigest;
use openssl::rand::rand_bytes;

/// Every dialect, to learn the newest one the server speaks.
const ANY: &[u16] = &[0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
/// The dialects that sign messages in a simple way.
const SIMPLE: &[u16] = &[0x0202, 0x0210];

// Commands.
const NEGOTIATE: u16 = 0;
const SESSION_SETUP: u16 = 1;
const TREE_CONNECT: u16 = 3;
const CREATE: u16 = 5;
const READ: u16 = 8;
const IOCTL: u16 = 11;

const OK: u32 = 0;
const PENDING: u32 = 0x103;
const MORE_TO_READ: u32 = 0x8000_0005;
const NOT_SUPPORTED: u32 = 0xc000_00bb;

/// Length of the header. Answers count their offsets from its start.
const HEAD: usize = 64;

pub struct Session {
    transport: Transport,
    dialect: u16,
    pub must_sign: bool,
    pub kerberos_only: bool,
    message: u64,
    session: u64,
    tree: u32,
    pipe: Vec<u8>,
    /// Signs our messages once we are logged in as a real account.
    key: Option<Vec<u8>>,
}

struct Reply {
    status: u32,
    data: Vec<u8>,
}

impl Session {
    pub fn version(&self) -> &'static str {
        match self.dialect {
            0x0202 => "2.0.2",
            0x0210 => "2.1",
            0x0300 => "3.0",
            0x0302 => "3.0.2",
            0x0311 => "3.1.1",
            _ => "2 or newer",
        }
    }

    async fn ask(&mut self, command: u16, body: &[u8]) -> Option<Reply> {
        let signed = if self.key.is_some() { 8 } else { 0 };
        let mut msg = vec![]
            .put(b"\xfeSMB")
            .u16(HEAD as u16)
            .u16(1)
            .u32(0)
            .u16(command)
            .u16(8) // how many more messages we would like to be allowed to send
            .u32(signed)
            .u32(0)
            .u64(self.message)
            .u32(0)
            .u32(self.tree)
            .u64(self.session)
            .zeros(16)
            .put(body);
        if let Some(key) = &self.key {
            let signature = hmac(MessageDigest::sha256(), key, &msg)?;
            msg[48..HEAD].copy_from_slice(&signature[..16]);
        }
        // The answer has the number of its question. Slow answers are announced by a "still working".
        const IS_ANSWER: u32 = 1;
        let message = self.message;
        self.message += 1;
        let is_ours = |data: &[u8]| {
            let is_answer = data.starts_with(b"\xfeSMB") && u32_at(data, 16)? & IS_ANSWER != 0;
            is_answer.then_some(u64_at(data, 24)? == message && u32_at(data, 8)? != PENDING)
        };
        let data = self.transport.ask(&msg, is_ours).await?;
        Some(Reply { status: u32_at(&data, 8)?, data })
    }

    async fn login_step(&mut self, token: &[u8]) -> Option<Reply> {
        let body = vec![]
            .u16(25)
            .u16(0x100)
            .zeros(8)
            .u16(HEAD as u16 + 24)
            .u16(token.len() as u16)
            .u64(0)
            .put(token);
        let reply = self.ask(SESSION_SETUP, &body).await?;
        self.session = u64_at(&reply.data, 40)?;
        Some(reply)
    }

    async fn log_in(&mut self, challenge: &Challenge, who: Who) -> Option<()> {
        let (token, key) = challenge.login(who)?;
        let reply = self.login_step(&ntlm::wrap_last(&token)).await.filter(|r| r.status == OK)?;
        // Guest and anonymous sessions have no key. Everyone else signs, in case the server insists.
        const GUEST_OR_NOBODY: u16 = 3;
        let flags = u16_at(&reply.data, HEAD + 2)?;
        self.key = key.filter(|_| flags & GUEST_OR_NOBODY == 0);
        Some(())
    }
}

impl Smb for Session {
    async fn connect(target: &Target, who: Who) -> Option<Session> {
        // Nobody never signs, so any dialect will do. Guest has to if the server insists.
        let dialects = if who == Who::Nobody { ANY } else { SIMPLE };
        let transport = Transport::open(target).await?;
        let mut smb = Session {
            transport,
            dialect: 0,
            must_sign: false,
            kerberos_only: false,
            message: 0,
            session: 0,
            tree: 0,
            pipe: vec![],
            key: None,
        };
        let mut guid = [0; 16];
        rand_bytes(&mut guid).ok()?;
        let list: Vec<u8> = dialects.iter().flat_map(|d| d.to_le_bytes()).collect();
        let mut body = vec![].u16(36).u16(dialects.len() as u16).u32(1).u32(0).put(&guid);
        if dialects.contains(&0x0311) {
            // 3.1.1 insists on hearing which hash we would use to protect the handshake: SHA-512.
            let hash = vec![].u16(1).u16(38).u32(0).u16(1).u16(32).u16(1).put(&guid).put(&guid);
            let at = (HEAD + 36 + list.len()).next_multiple_of(8);
            body = body.u32(at as u32).u32(1).put(&list).zeros(at - HEAD - 36 - list.len()).put(&hash);
        } else {
            body = body.zeros(8).put(&list);
        }
        let reply = smb.ask(NEGOTIATE, &body).await.filter(|r| r.status == OK)?;
        smb.must_sign = u16_at(&reply.data, HEAD + 2)? & 2 != 0;
        smb.dialect = u16_at(&reply.data, HEAD + 4)?;
        Some(smb)
    }

    async fn login(&mut self, who: Who) -> (Option<Challenge>, bool) {
        let reply = self.login_step(&ntlm::wrap_first(&ntlm::negotiate(0))).await;
        self.kerberos_only = reply.as_ref().is_some_and(|r| r.status == NOT_SUPPORTED);
        let Some(challenge) = reply.and_then(|r| Challenge::find(&r.data)) else { return (None, false) };
        let welcome = self.log_in(&challenge, who).await.is_some();
        (Some(challenge), welcome)
    }

    async fn open_share(&mut self, path: &str) -> Option<u32> {
        let path = utf16(path);
        let body = vec![].u16(9).u16(0).u16(HEAD as u16 + 8).u16(path.len() as u16).put(&path);
        let reply = self.ask(TREE_CONNECT, &body).await.filter(|r| r.status == OK)?;
        self.tree = u32_at(&reply.data, 36)?;
        u32_at(&reply.data, HEAD + 12)
    }

    async fn open_top(&mut self) -> bool {
        const LIST: u32 = 0x0010_0001;
        const OPEN_EXISTING: u32 = 1;
        const FOLDER: u32 = 1;
        // The 2 means that the server may act as us, the 7 that others may use it too.
        let body = vec![].u16(57).u16(0).u32(2).zeros(16).u32(LIST).u32(0).u32(7).u32(OPEN_EXISTING);
        // The name of the top folder is empty.
        let body = body.u32(FOLDER).u16(HEAD as u16 + 56).u16(0).u64(0).u8(0);
        self.ask(CREATE, &body).await.is_some_and(|r| r.status == OK)
    }

    async fn open_pipe(&mut self, name: &str) -> Option<()> {
        const READ_AND_WRITE: u32 = 0x0012_019f;
        const OPEN_EXISTING: u32 = 1;
        let name = utf16(name);
        let body = vec![]
            .u16(57)
            .u16(0)
            .u32(2) // the server may act as us
            .zeros(16)
            .u32(READ_AND_WRITE)
            .u32(0)
            .u32(3) // others may use it too
            .u32(OPEN_EXISTING)
            .u32(0)
            .u16(HEAD as u16 + 56)
            .u16(name.len() as u16)
            .u64(0)
            .put(&name);
        let reply = self.ask(CREATE, &body).await.filter(|r| r.status == OK)?;
        self.pipe = part(&reply.data, HEAD + 64, 16)?.to_vec();
        Some(())
    }

    async fn call_pipe(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        const TRANSCEIVE: u32 = 0x0011_c017;
        let body = vec![]
            .u16(57)
            .u16(0)
            .u32(TRANSCEIVE)
            .put(&self.pipe)
            .u32(HEAD as u32 + 56)
            .u32(data.len() as u32)
            .zeros(12)
            .u32(65536) // largest answer
            .u32(1)
            .u32(0)
            .put(data);
        let reply = self.ask(IOCTL, &body).await.filter(|r| matches!(r.status, OK | MORE_TO_READ))?;
        let (at, len) = (u32_at(&reply.data, HEAD + 32)?, u32_at(&reply.data, HEAD + 36)?);
        part(&reply.data, at as usize, len as usize).map(<[u8]>::to_vec)
    }

    async fn read_pipe(&mut self) -> Option<Vec<u8>> {
        let body = vec![].u16(49).u16(0x50).u32(65536).u64(0).put(&self.pipe).zeros(17);
        let reply = self.ask(READ, &body).await.filter(|r| matches!(r.status, OK | MORE_TO_READ))?;
        let (at, len) = (*reply.data.get(HEAD + 2)?, u32_at(&reply.data, HEAD + 4)?);
        part(&reply.data, at as usize, len as usize).map(<[u8]>::to_vec)
    }
}
