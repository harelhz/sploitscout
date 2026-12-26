//! "Is anyone there?" without root: unprivileged ping, backed up by ordinary TCP connections.

use crate::net::socket_budget;
use crate::progress::Progress;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, timeout};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pong {
    pub rtt: Duration,
    /// Time-to-live left on the reply, which hints at the operating system.
    pub ttl: Option<u8>,
}

/// Ping a machine, a second time if it does not answer within the limit. `None` as well when this
/// system does not allow unprivileged ping.
pub async fn ping(ip: IpAddr, limit: Duration) -> Option<Pong> {
    let sock = ping_socket().ok().filter(|_| ip.is_ipv4())?;
    for attempt in 1..=2 {
        let sent = Instant::now();
        sock.send_to(&echo_request(attempt), SocketAddr::new(ip, 0)).await.ok()?;
        let answer = async {
            loop {
                let (from, ttl, reply) = sock.async_io(Interest::READABLE, || receive(&sock)).await.ok()?;
                if reply && from == ip {
                    return Some(Pong { rtt: sent.elapsed(), ttl });
                }
            }
        };
        if let Ok(Some(pong)) = timeout(limit, answer).await {
            return Some(pong);
        }
    }
    None
}

fn ping_socket() -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
    let on: libc::c_int = 1;
    // SAFETY: a valid socket and a valid pointer to an int of the size we pass.
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_RECVTTL,
            (&raw const on).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock.into())
}

/// An ICMP echo request. The kernel fills in the identifier; the checksum is ours.
fn echo_request(seq: u16) -> [u8; 16] {
    let mut p = [0u8; 16];
    p[0] = 8;
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    p[8..].copy_from_slice(b"abcdefgh");
    let mut sum: u32 = p.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    p[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    p
}

/// Read one packet: who sent it, its TTL, and whether it is an echo reply.
fn receive(sock: &UdpSocket) -> io::Result<(IpAddr, Option<u8>, bool)> {
    let mut data = [0u8; 512];
    let mut control = [0u64; 16];
    // SAFETY: every pointer in `msg` points at a live local buffer of the stated length, and the
    // control messages are only walked with the CMSG macros after the kernel has filled them in.
    unsafe {
        let mut from: libc::sockaddr_in = std::mem::zeroed();
        let mut iov = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = (&raw mut from).cast();
        msg.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;
        let n = libc::recvmsg(sock.as_raw_fd(), &raw mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut ttl = None;
        let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::IPPROTO_IP
                && matches!((*c).cmsg_type, libc::IP_TTL | libc::IP_RECVTTL)
            {
                ttl = Some(libc::CMSG_DATA(c).cast::<libc::c_int>().read_unaligned() as u8);
            }
            c = libc::CMSG_NXTHDR(&raw const msg, c);
        }
        let data = &data[..n as usize];
        // Some systems hand over the IP header as well.
        let skip = if data.first().is_some_and(|b| b >> 4 == 4) { usize::from(data[0] & 15) * 4 } else { 0 };
        let reply = data.get(skip) == Some(&0);
        Ok((Ipv4Addr::from(u32::from_be(from.sin_addr.s_addr)).into(), ttl, reply))
    }
}

/// Ports that at least one of which answers, even with "closed", on nearly every machine.
const KNOCK: [u16; 12] = [80, 443, 22, 445, 135, 3389, 8080, 21, 25, 53, 139, 5985];

/// Any answer at all to a TCP connection proves the machine is there.
async fn answers_tcp(ip: IpAddr, limit: Duration) -> bool {
    let mut tries = JoinSet::new();
    for port in KNOCK {
        tries.spawn(async move {
            match timeout(limit, TcpStream::connect(SocketAddr::new(ip, port))).await {
                Ok(Ok(_)) => true,
                Ok(Err(e)) => {
                    matches!(e.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset)
                }
                Err(_) => false,
            }
        });
    }
    while let Some(done) = tries.join_next().await {
        if done.unwrap_or(false) {
            return true;
        }
    }
    false
}

async fn is_up(ip: IpAddr) -> bool {
    // Long enough for the system to send a lost knock again, which it does after a second.
    let limit = Duration::from_millis(1500);
    tokio::select! {
        Some(_) = ping(ip, limit / 2) => true,
        true = answers_tcp(ip, limit) => true,
        else => false,
    }
}

/// Which of these machines are up, sorted by address.
pub async fn alive(ips: &[IpAddr], progress: &Progress) -> Vec<IpAddr> {
    let at_once = (socket_budget() / (KNOCK.len() + 1)).max(1);
    // One machine after the other: a slow link drops what comes all at once, and on a local network the
    // system can only look for a thousand addresses at the same time.
    let mut start = interval(Duration::from_millis(8));
    start.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut queue = ips.iter().copied();
    let mut tries: JoinSet<Option<IpAddr>> = JoinSet::new();
    let mut up = Vec::new();
    while queue.len() > 0 || !tries.is_empty() {
        tokio::select! {
            _ = start.tick(), if queue.len() > 0 && tries.len() < at_once => {
                queue.next().map(|ip| tries.spawn(async move { is_up(ip).await.then_some(ip) }));
            }
            Some(done) = tries.join_next() => up.extend(done.ok().flatten()),
            _ = progress.wait_stop() => break,
        }
        progress.phase(format!("looking for live machines: {} found, {} to go", up.len(), queue.len()));
    }
    up.sort_unstable();
    up
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_request_checksum_is_valid() {
        let sum: u32 = echo_request(1).chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
        assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff);
    }

    #[tokio::test]
    async fn this_computer_is_alive() {
        let me: IpAddr = "127.0.0.1".parse().unwrap();
        let limit = Duration::from_secs(1);
        // Containers may forbid unprivileged ping, so only judge an answer when there is one.
        if let Some(pong) = ping(me, limit).await {
            assert!(pong.rtt < limit && pong.ttl == Some(64), "{pong:?}");
        }
        assert!(answers_tcp(me, limit).await);
    }
}
