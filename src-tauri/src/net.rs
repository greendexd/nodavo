use crate::{
    OS, PeerInfo,
    input::Input,
    layout::{Placement, Screen},
    share::Packet,
};
use crossbeam_channel::{Sender, bounded, select_biased};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use snow::{Builder, TransportState};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

pub const PORT: u16 = 48419;
const SERVICE: &str = "_nodavo._tcp.local.";
const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const LIMIT: usize = 49152;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
#[derive(Serialize, Deserialize, Debug)]
pub enum Msg {
    Hello(u8, PeerInfo),
    Yes,
    Ping,
    Capabilities(bool, bool),
    Displays(Vec<Screen>),
    Layout(Vec<Placement>),
    Sync([u8; 32]),
    Identify,
    Input(Input),
    Bulk(Packet),
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Identity {
    pub private: Vec<u8>,
    pub public: Vec<u8>,
}
impl Identity {
    pub fn generate() -> Self {
        let pair = Builder::new(PATTERN.parse().unwrap())
            .generate_keypair()
            .expect("OS randomness");
        Self {
            private: pair.private,
            public: pair.public,
        }
    }
}
pub fn short(v: &[u8]) -> String {
    blake3::hash(v).to_hex()[..16].to_owned()
}
pub fn lan(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}
pub fn addresses() -> Vec<Ipv4Addr> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.ip() {
            IpAddr::V4(ip) if lan(ip) => Some(ip),
            _ => None,
        })
        .collect()
}
#[derive(Clone, Serialize)]
pub struct Nearby {
    pub os: String,
    pub label: String,
    pub ip: Ipv4Addr,
    pub id: String,
}
pub enum Signal {
    New(Box<Connection>),
    Data(u64, Msg),
    Lost(u64),
    Failed,
    Found(Nearby),
    Gone(String),
}
pub struct Connection {
    pub id: u64,
    pub ip: Ipv4Addr,
    pub pin: Vec<u8>,
    pub code: String,
    pub initiator: bool,
    stream: TcpStream,
    pub fast: Sender<Msg>,
    pub bulk: Sender<Msg>,
}
impl Drop for Connection {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}
fn read_frame<'a>(stream: &mut TcpStream, buf: &'a mut [u8]) -> io::Result<&'a [u8]> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head)?;
    let n = u16::from_be_bytes(head) as usize;
    if n == 0 || n > buf.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.read_exact(&mut buf[..n])?;
    Ok(&buf[..n])
}
fn handshake(
    stream: &mut TcpStream,
    own: &Identity,
    initiator: bool,
) -> Result<(TransportState, Vec<u8>, String)> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let b = Builder::new(PATTERN.parse()?)
        .local_private_key(&own.private)?
        .prologue(b"Nodavo/2")?;
    let mut h = if initiator {
        b.build_initiator()?
    } else {
        b.build_responder()?
    };
    let mut buf = [0; 1024];
    let mut plain = [0; 1024];
    for step in 0..3 {
        if (step % 2 == 0) == initiator {
            let n = h.write_message(&[], &mut buf[2..])?;
            buf[..2].copy_from_slice(&(n as u16).to_be_bytes());
            stream.write_all(&buf[..n + 2])?;
        } else if h.read_message(read_frame(stream, &mut buf)?, &mut plain)? != 0 {
            return Err("unexpected handshake payload".into());
        }
    }
    let pin = h.get_remote_static().ok_or("missing device key")?.to_vec();
    if pin.len() != 32 || pin == own.public {
        return Err("invalid identity".into());
    }
    let code = u64::from_be_bytes(h.get_handshake_hash()[..8].try_into()?) % 100_000_000;
    Ok((h.into_transport_mode()?, pin, format!("{code:08}")))
}
fn attach(
    mut stream: TcpStream,
    own: &Identity,
    initiator: bool,
    tx: Sender<Signal>,
) -> Result<()> {
    let IpAddr::V4(ip) = stream.peer_addr()?.ip() else {
        return Err("ipv4 only".into());
    };
    let (cipher, pin, code) = handshake(&mut stream, own, initiator)?;
    let cipher = Arc::new(Mutex::new(cipher));
    let writer = cipher.clone();
    let (fast, priority) = bounded::<Msg>(256);
    let (bulk, background) = bounded::<Msg>(4);
    let id = rand::random();
    let mut outgoing = stream.try_clone()?;
    let link = Connection {
        id,
        ip,
        pin,
        code,
        initiator,
        stream: stream.try_clone()?,
        fast,
        bulk,
    };
    tx.send(Signal::New(Box::new(link)))
        .map_err(|_| "shutdown")?;
    // Keep disk and clipboard traffic behind the control stream. Neither direction
    // holds the Noise state lock while doing socket I/O.
    thread::spawn(move || {
        let mut plain = vec![0; LIMIT - 16];
        let mut buf = vec![0; LIMIT + 2];
        loop {
            let next = select_biased! {recv(priority)->m=>m,recv(background)->m=>m};
            let Ok(m) = next else { break };
            let Ok(bytes) = postcard::to_slice(&m, &mut plain) else {
                break;
            };
            let Ok(n) = writer.lock().unwrap().write_message(bytes, &mut buf[2..]) else {
                break;
            };
            buf[..2].copy_from_slice(&(n as u16).to_be_bytes());
            if outgoing.write_all(&buf[..2 + n]).is_err() {
                break;
            }
        }
        let _ = outgoing.shutdown(Shutdown::Both);
    });
    thread::spawn(move || {
        let mut buf = vec![0; LIMIT];
        let mut plain = vec![0; LIMIT];
        while let Ok(bytes) = read_frame(&mut stream, &mut buf) {
            let Ok(n) = cipher.lock().unwrap().read_message(bytes, &mut plain) else {
                break;
            };
            let Ok((m, [])) = postcard::take_from_bytes::<Msg>(&plain[..n]) else {
                break;
            };
            if tx
                .send_timeout(Signal::Data(id, m), Duration::from_millis(300))
                .is_err()
            {
                break;
            }
        }
        let _ = stream.shutdown(Shutdown::Both);
        let _ = tx.send(Signal::Lost(id));
    });
    Ok(())
}
pub fn connect(ip: Ipv4Addr, own: Identity, tx: Sender<Signal>) {
    thread::spawn(move || {
        let addr = SocketAddr::new(IpAddr::V4(ip), PORT);
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3));
        if stream
            .ok()
            .and_then(|s| attach(s, &own, true, tx.clone()).ok())
            .is_none()
        {
            let _ = tx.send(Signal::Failed);
        }
    });
}
pub fn listen(own: Identity, tx: Sender<Signal>) -> bool {
    let Ok(listener) = TcpListener::bind((Ipv4Addr::UNSPECIFIED, PORT)) else {
        return false;
    };
    thread::spawn(move || {
        let count = Arc::new(AtomicUsize::new(0));
        for s in listener.incoming().flatten() {
            if !matches!(s.peer_addr().map(|a|a.ip()),Ok(IpAddr::V4(v)) if lan(v))
                || count.load(Ordering::Relaxed) >= 4
            {
                continue;
            }
            let n = count.clone();
            n.fetch_add(1, Ordering::Relaxed);
            let tx = tx.clone();
            let key = own.clone();
            thread::spawn(move || {
                let _ = attach(s, &key, false, tx);
                n.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    true
}
pub fn discover(own: &Identity, label: &str, tx: Sender<Signal>) -> Result<ServiceDaemon> {
    let daemon = ServiceDaemon::new()?;
    let id = short(&own.public);
    let name = format!("Nodavo-{id}");
    let txt = [("os", OS), ("id", id.as_str()), ("label", label)];
    let info = ServiceInfo::new(
        SERVICE,
        &name,
        &format!("{name}.local."),
        "",
        PORT,
        &txt[..],
    )?
    .enable_addr_auto();
    daemon.register(info)?;
    let events = daemon.browse(SERVICE)?;
    thread::spawn(move || {
        while let Ok(e) = events.recv() {
            match e {
                ServiceEvent::ServiceResolved(info) if info.get_port() == PORT => {
                    let field = |name: &str| {
                        info.get_property_val_str(name)
                            .unwrap_or_default()
                            .to_owned()
                    };
                    let id = field("id");
                    let os = field("os");
                    if id.len() != 16
                        || !id.bytes().all(|c| c.is_ascii_hexdigit())
                        || os == OS
                        || !matches!(os.as_str(), "mac" | "win")
                    {
                        continue;
                    }
                    let Some(ip) = info.get_addresses_v4().into_iter().find(|ip| lan(*ip)) else {
                        continue;
                    };
                    let label = field("label")
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(50)
                        .collect();
                    let _ = tx.send(Signal::Found(Nearby { os, label, ip, id }));
                }
                ServiceEvent::ServiceRemoved(_, name) => {
                    if let Some(id) = name
                        .split('.')
                        .next()
                        .and_then(|n| n.strip_prefix("Nodavo-"))
                    {
                        let _ = tx.send(Signal::Gone(id.into()));
                    }
                }
                _ => {}
            }
        }
    });
    Ok(daemon)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn noise_transport_and_pins() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let a = Identity::generate();
        let b = Identity::generate();
        let peer = a.public.clone();
        let initiator = thread::spawn(move || {
            handshake(&mut TcpStream::connect(addr).unwrap(), &a, true).unwrap()
        });
        let (mut y, yp, yc) = handshake(&mut listener.accept().unwrap().0, &b, false).unwrap();
        let (mut x, xp, xc) = initiator.join().unwrap();
        assert_eq!(yp, peer);
        assert_eq!(xp, b.public);
        assert_eq!(xc, yc);
        let mut buf = [0; 64];
        let mut out = [0; 64];
        let n = x.write_message(b"ok", &mut buf).unwrap();
        assert_eq!(y.read_message(&buf[..n], &mut out).unwrap(), 2);
        assert_eq!(&out[..2], b"ok");
    }
    #[test]
    fn private_only() {
        assert!(!lan(Ipv4Addr::LOCALHOST));
        assert!(lan(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!lan(Ipv4Addr::new(8, 8, 8, 8)));
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use crossbeam_channel::Receiver;
    type Side = (Box<Connection>, Receiver<Signal>);

    fn pair() -> (Side, Side) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = |s, initiator| {
            let (tx, rx) = bounded(256);
            attach(s, &Identity::generate(), initiator, tx).unwrap();
            let Ok(Signal::New(c)) = rx.recv_timeout(Duration::from_secs(3)) else {
                panic!("missing connection")
            };
            (c, rx)
        };
        let a = thread::spawn(move || endpoint(TcpStream::connect(addr).unwrap(), true));
        let b = endpoint(listener.accept().unwrap().0, false);
        (a.join().unwrap(), b)
    }
    fn receive(side: &Side) -> Msg {
        let Ok(Signal::Data(id, m)) = side.1.recv_timeout(Duration::from_secs(3)) else {
            panic!("missing frame")
        };
        assert_eq!(side.0.id, id);
        m
    }
    #[test]
    fn encrypted_duplex_and_disconnect() {
        let (a, b) = pair();
        assert_eq!(a.0.code, b.0.code);
        a.0.fast
            .send(Msg::Hello(
                2,
                PeerInfo {
                    os: "mac".into(),
                    label: "Mac".into(),
                },
            ))
            .unwrap();
        assert!(matches!(receive(&b),Msg::Hello(2,p) if p.label=="Mac"));
        b.0.fast.send(Msg::Input(Input::Release(19))).unwrap();
        assert!(matches!(receive(&a), Msg::Input(Input::Release(19))));
        a.0.bulk
            .send(Msg::Bulk(Packet::Part(2, 0, vec![37; 32768])))
            .unwrap();
        assert!(matches!(receive(&b),Msg::Bulk(Packet::Part(2,0,v)) if v==vec![37;32768]));
        drop(a);
        assert!(
            matches!(b.1.recv_timeout(Duration::from_secs(3)),Ok(Signal::Lost(id)) if id==b.0.id)
        );
    }
    #[test]
    #[ignore = "local loopback timings depend on the host"]
    fn measure_encrypted_round_trips() {
        let (a, b) = pair();
        let mut samples = Vec::with_capacity(5000);
        for i in 0..5100 {
            let start = std::time::Instant::now();
            a.0.fast
                .send(Msg::Input(Input::Position(
                    i,
                    crate::layout::Point {
                        i: 1,
                        x: 100.,
                        y: 200.,
                    },
                )))
                .unwrap();
            assert!(matches!(receive(&b),Msg::Input(Input::Position(id,_)) if id==i));
            b.0.fast.send(Msg::Input(Input::Ack(i))).unwrap();
            assert!(matches!(receive(&a),Msg::Input(Input::Ack(id)) if id==i));
            if i >= 100 {
                samples.push(start.elapsed())
            }
        }
        samples.sort_unstable();
        println!(
            "5000 encrypted localhost round trips: p50={:?}, p95={:?}, p99={:?}",
            samples[2499], samples[4749], samples[4949]
        );
    }
}
