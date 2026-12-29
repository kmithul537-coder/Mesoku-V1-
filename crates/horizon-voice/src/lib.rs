//! Stage 1 of proximity chat: connects to a Simple Voice Chat server.
//! An independent implementation of its network protocol (no audio yet).
use aes_gcm::aead::{rand_core::RngCore, Aead, OsRng};
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const REQUEST_CHANNEL: &str = "voicechat:request_secret";
pub const SECRET_CHANNEL: &str = "voicechat:secret";
pub const COMPATIBILITY: i32 = 21;

pub fn request_payload() -> Vec<u8> {
    COMPATIBILITY.to_be_bytes().to_vec()
}

pub struct Secret {
    key: [u8; 16],
    id: [u8; 16],
    port: u16,
    host: String,
}

fn take<'a>(d: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if d.len() < n {
        return None;
    }
    let (a, b) = d.split_at(n);
    *d = b;
    Some(a)
}

fn varint(d: &mut &[u8]) -> Option<usize> {
    let mut v = 0usize;
    for i in 0..5 {
        let b = take(d, 1)?[0];
        v |= ((b & 0x7f) as usize) << (7 * i);
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn put_varint(out: &mut Vec<u8>, mut v: usize) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub fn parse_secret(mut d: &[u8]) -> Option<Secret> {
    let d = &mut d;
    let key = take(d, 16)?.try_into().ok()?;
    let id = take(d, 16)?.try_into().ok()?;
    let port = i32::from_be_bytes(take(d, 4)?.try_into().ok()?);
    // player uuid, codec, mtu, distance, keep-alive, groups flag
    take(d, 16 + 1 + 4 + 8 + 4 + 1)?;
    let n = varint(d)?;
    let host = String::from_utf8(take(d, n)?.to_vec()).ok()?;
    Some(Secret { key, id, port: u16::try_from(port).ok()?, host })
}

fn seal(key: &[u8; 16], plain: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes128Gcm::new(key.into());
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let mut out = iv.to_vec();
    out.extend(cipher.encrypt(Nonce::from_slice(&iv), plain).ok()?);
    Some(out)
}

fn open(key: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 {
        return None;
    }
    Aes128Gcm::new(key.into())
        .decrypt(Nonce::from_slice(&data[..12]), &data[12..])
        .ok()
}

/// The running UDP link; dropping it stops the thread.
pub struct Link {
    stop: Arc<AtomicBool>,
    pub connected: Arc<AtomicBool>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// `server` is the Minecraft address, "host" or "host:port".
pub fn connect(secret: Secret, server: &str) -> std::io::Result<Link> {
    let mc_host = match server.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => h,
        _ => server,
    };
    // A configured voice_host may be "host", "host:port" or just a port.
    let (mut host, mut port) = (mc_host.to_string(), secret.port);
    if let Ok(p) = secret.host.parse::<u16>() {
        port = p;
    } else if let Some((h, p)) = secret.host.rsplit_once(':') {
        if let Ok(p) = p.parse() {
            host = h.to_string();
            port = p;
        }
    } else if !secret.host.is_empty() {
        host = secret.host.clone();
    }
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect((host, port))?;
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    let stop = Arc::new(AtomicBool::new(false));
    let connected = Arc::new(AtomicBool::new(false));
    let (s, c) = (stop.clone(), connected.clone());
    std::thread::Builder::new()
        .name("voice".into())
        .spawn(move || run(socket, secret, s, c))?;
    Ok(Link { stop, connected })
}

fn send(socket: &UdpSocket, s: &Secret, plain: &[u8]) {
    let Some(body) = seal(&s.key, plain) else { return };
    let mut out = vec![0xFF];
    out.extend_from_slice(&s.id);
    put_varint(&mut out, body.len());
    out.extend(body);
    if let Err(e) = socket.send(&out) {
        log::debug!("voice: send failed: {e}");
    }
}

fn run(socket: UdpSocket, secret: Secret, stop: Arc<AtomicBool>, connected: Arc<AtomicBool>) {
    let mut nonce: Option<Vec<u8>> = None;
    let mut last: Option<Instant> = None;
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::Relaxed) {
        let up = connected.load(Ordering::Relaxed);
        if !up && last.map_or(true, |t| t.elapsed() >= Duration::from_secs(1)) {
            match &nonce {
                None => send(&socket, &secret, &[0x5]),
                Some(n) => send(&socket, &secret, &[&[0x9][..], n].concat()),
            }
            last = Some(Instant::now());
        }
        let Ok(len) = socket.recv(&mut buf) else { continue };
        let mut d = &buf[..len];
        if take(&mut d, 1) != Some(&[0xFF]) {
            continue;
        }
        let Some(body) = varint(&mut d).and_then(|n| take(&mut d, n)) else { continue };
        let Some(p) = open(&secret.key, body) else { continue };
        match p.first() {
            Some(0x6) if nonce.is_none() && p.len() == 17 => {
                nonce = Some(p[1..].to_vec());
                last = None;
            }
            Some(0xA) if !up => {
                connected.store(true, Ordering::Relaxed);
                log::info!("voice: connected");
            }
            // Ping and keep-alive are answered with the same bytes.
            Some(0x7 | 0x8) => send(&socket, &secret, &p),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_against_a_fake_server() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let port = server.local_addr().unwrap().port();
        let key = [7u8; 16];
        let mut wire = Vec::new();
        wire.extend(key);
        wire.extend([1u8; 16]);
        wire.extend((port as i32).to_be_bytes());
        wire.extend([0u8; 34]);
        wire.extend([0, 1]); // empty voice host, recording flag
        let link = connect(parse_secret(&wire).unwrap(), "127.0.0.1:25565").unwrap();
        let mut buf = [0u8; 2048];
        for (want, reply) in [(0x5u8, [vec![0x6], vec![3; 16]].concat()), (0x9, vec![0xA])] {
            let (len, from) = server.recv_from(&mut buf).unwrap();
            let mut d = &buf[17..len];
            let n = varint(&mut d).unwrap();
            assert_eq!(open(&key, &d[..n]).unwrap()[0], want);
            let body = seal(&key, &reply).unwrap();
            let mut out = vec![0xFF];
            put_varint(&mut out, body.len());
            out.extend(body);
            server.send_to(&out, from).unwrap();
        }
        std::thread::sleep(Duration::from_millis(300));
        assert!(link.connected.load(Ordering::Relaxed));
    }
}
