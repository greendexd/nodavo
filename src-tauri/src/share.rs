//! Clipboard decoding, dialog results and file I/O run outside the input owner.
use crate::{native, net::Msg};
use base64::{Engine, engine::general_purpose::STANDARD};
use clipboard_rs::{
    Clipboard, ClipboardContent as Content, ClipboardContext, ContentFormat, RustImageData,
    common::RustImage,
};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::PathBuf,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const MAX: usize = 16 * 1024 * 1024;
const CHUNK: usize = 32768;
const FILE_MAX: u64 = 2147483647;
#[derive(Serialize, Deserialize, Debug)]
pub enum Packet {
    Copy(u64, u32, u32, Vec<u8>),
    Offer(u64, String, u64),
    Accept(u64),
    Cancel(u64),
    Part(u64, u64, Vec<u8>),
    Finish(u64, [u8; 32]),
    Done(u64),
}
pub enum Job {
    Session(Option<(u64, Sender<Msg>)>, bool),
    Clear,
    Restore(String),
    Quit,
    Incoming(u64, Packet),
    Offer(u64, PathBuf),
    Save(u64, u64, PathBuf),
    Cancel(bool),
    Dialog(u64, String),
}
pub enum Report {
    View(Value, Value),
    Notice(&'static str),
    Overflow,
}
#[derive(Serialize, Deserialize, Default)]
struct CopyData {
    text: String,
    html: String,
    rtf: String,
    png: Vec<u8>,
}
impl CopyData {
    fn read(ctx: &ClipboardContext) -> Option<Self> {
        if native::sensitive() || ctx.has(ContentFormat::Files) {
            return None;
        }
        let mut data = Self::default();
        for item in ctx
            .get(&[
                ContentFormat::Text,
                ContentFormat::Html,
                ContentFormat::Rtf,
                ContentFormat::Image,
            ])
            .ok()?
        {
            match item {
                Content::Text(t) => data.text = t,
                Content::Html(t) => data.html = t,
                Content::Rtf(t) => data.rtf = t,
                Content::Image(i) => {
                    let (w, h) = i.get_size();
                    if w.saturating_mul(h) <= 16_000_000 {
                        data.png = i.to_png().ok()?.get_bytes().to_vec();
                    }
                }
                _ => {}
            }
        }
        data.valid().then_some(data)
    }
    fn valid(&self) -> bool {
        let size = self.text.len() + self.html.len() + self.rtf.len() + self.png.len();
        if !(1..=MAX).contains(&size) {
            return false;
        }
        if self.png.is_empty() {
            return true;
        }
        if self.png.len() < 33 || !self.png.starts_with(b"\x89PNG\r\n\x1a\n") {
            return false;
        }
        let w = u32::from_be_bytes(self.png[16..20].try_into().unwrap());
        let h = u32::from_be_bytes(self.png[20..24].try_into().unwrap());
        (1..=16_000_000).contains(&w.saturating_mul(h))
    }
    fn write(&self, ctx: &ClipboardContext) -> Option<()> {
        if !self.valid() {
            return None;
        }
        let mut formats = vec![];
        // The Windows bitmap writer empties the clipboard. Add text formats afterwards.
        if !self.png.is_empty() {
            formats.push(Content::Image(RustImageData::from_bytes(&self.png).ok()?))
        }
        if !self.text.is_empty() {
            formats.push(Content::Text(self.text.clone()))
        }
        if !self.rtf.is_empty() {
            formats.push(Content::Rtf(self.rtf.clone()))
        }
        if !self.html.is_empty() {
            formats.push(Content::Html(self.html.clone()))
        }
        ctx.set(formats).ok()
    }
    fn preview(&self, id: u64, remote: bool, size: usize) -> Value {
        let thumb = if self.png.is_empty() {
            None
        } else {
            RustImageData::from_bytes(&self.png)
                .ok()
                .and_then(|i| i.thumbnail(90, 90).ok())
                .and_then(|i| i.to_png().ok())
                .map(|p| format!("data:image/png;base64,{}", STANDARD.encode(p.get_bytes())))
        };
        let kind = if !self.png.is_empty() {
            "image"
        } else if !self.html.is_empty() {
            "html"
        } else if !self.rtf.is_empty() {
            "rtf"
        } else {
            "text"
        };
        json!({"id":id.to_string(),"at":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()as u64,"remote":remote,
 "size":size,"thumb":thumb,"kind":kind,"preview":self.text.chars().take(240).collect::<String>()})
    }
}
struct Transfer {
    id: u64,
    name: String,
    size: u64,
    pos: u64,
    path: PathBuf,
    tmp: Option<PathBuf>,
    file: Option<File>,
    hash: blake3::Hasher,
    sent: bool,
}
impl Transfer {
    fn new(id: u64, name: String, size: u64, path: PathBuf) -> Self {
        Self {
            id,
            name,
            size,
            pos: 0,
            path,
            tmp: None,
            file: None,
            hash: blake3::Hasher::new(),
            sent: false,
        }
    }
    fn view(&self, dir: &str) -> Value {
        json!({"id":self.id.to_string(),"name":self.name,"size":self.size,"pos":self.pos,"accepted":self.file.is_some(),"dir":dir})
    }
    fn save(&mut self, path: PathBuf) -> std::io::Result<()> {
        if path.exists() {
            return Err(std::io::ErrorKind::AlreadyExists.into());
        }
        let tmp = path.with_file_name(format!(".nodavo-{:032x}.part", rand::random::<u128>()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        self.file = Some(options.open(&tmp)?);
        self.path = path;
        self.tmp = Some(tmp);
        Ok(())
    }
    fn finish(&mut self, digest: [u8; 32]) -> bool {
        if self.size != self.pos || self.hash.finalize().as_bytes() != &digest {
            return false;
        }
        let (Some(f), Some(tmp)) = (self.file.take(), self.tmp.as_ref()) else {
            return false;
        };
        if f.sync_all().is_err() {
            return false;
        }
        drop(f);
        fs::hard_link(tmp, &self.path).is_ok()
    }
}
impl Drop for Transfer {
    fn drop(&mut self) {
        drop(self.file.take());
        if let Some(p) = self.tmp.take() {
            let _ = fs::remove_file(p);
        }
    }
}
fn sanitize(name: &str) -> String {
    let s: String = name
        .chars()
        .filter(|c| !c.is_control() && !"<>:\"/\\|?*\u{202e}".contains(*c))
        .take(120)
        .collect();
    let s = s.trim_matches([' ', '.']);
    let base = s.split('.').next().unwrap_or_default().to_ascii_uppercase();
    if s.is_empty()
        || matches!(base.as_str(), "NUL" | "CON" | "PRN" | "AUX")
        || base.starts_with("COM") && base.len() == 4
        || base.starts_with("LPT") && base.len() == 4
    {
        "Nodavo-file".into()
    } else {
        s.into()
    }
}
#[derive(Default)]
struct ChunkBuffer {
    id: u64,
    total: usize,
    data: Vec<u8>,
}
impl ChunkBuffer {
    fn push(&mut self, id: u64, total: usize, offset: usize, bytes: Vec<u8>) -> Option<Vec<u8>> {
        if total > MAX || bytes.len() > CHUNK || bytes.is_empty() {
            return None;
        }
        if offset == 0 {
            *self = Self {
                id,
                total,
                data: vec![],
            }
        }
        if self.id != id
            || self.total != total
            || offset != self.data.len()
            || offset + bytes.len() > total
        {
            return None;
        }
        self.data.extend_from_slice(&bytes);
        (self.data.len() == total).then(|| std::mem::take(&mut self.data))
    }
}
struct Worker {
    ctx: Option<ClipboardContext>,
    seq: i32,
    enabled: bool,
    session: u64,
    sender: Option<Sender<Msg>>,
    incoming: ChunkBuffer,
    copy: Option<(u64, usize, Vec<u8>)>,
    history: VecDeque<(Value, Vec<u8>)>,
    outgoing: Option<Transfer>,
    receiving: Option<Transfer>,
    report: Sender<Report>,
    jobs: Sender<Job>,
    pending: Option<Packet>,
    last: Instant,
}
impl Worker {
    fn notice(&self, s: &'static str) {
        let _ = self.report.send(Report::Notice(s));
    }
    fn refresh(&mut self) {
        let files: Vec<Value> = self
            .outgoing
            .iter()
            .map(|s| s.view("out"))
            .chain(self.receiving.iter().map(|s| s.view("in")))
            .collect();
        let history: Vec<_> = self.history.iter().map(|(item, _)| item).collect();
        let _ = self.report.send(Report::View(json!(history), json!(files)));
        self.last = Instant::now();
    }
    fn current(&mut self) {
        if !self.enabled {
            return;
        }
        let seq = native::seq();
        if seq == self.seq {
            return;
        }
        self.seq = seq;
        let Some(data) = self.ctx.as_ref().and_then(CopyData::read) else {
            return;
        };
        if native::seq() != seq {
            return;
        }
        if let Ok(bytes) = postcard::to_allocvec(&data)
            && bytes.len() <= MAX
        {
            let id = rand::random();
            self.copy = Some((id, 0, bytes.clone()));
            self.remember(id, bytes, data, false)
        }
    }
    fn remember(&mut self, id: u64, bytes: Vec<u8>, data: CopyData, remote: bool) {
        self.history
            .push_front((data.preview(id, remote, bytes.len()), bytes));
        while self.history.len() > 30
            || self.history.iter().map(|v| v.1.len()).sum::<usize>() > 2 * MAX
        {
            self.history.pop_back();
        }
        self.refresh()
    }
    fn send(&self, p: Packet) {
        if let Some(tx) = &self.sender
            && tx
                .send_timeout(Msg::Bulk(p), Duration::from_millis(500))
                .is_err()
        {
            let _ = self.report.send(Report::Overflow);
        }
    }
    fn cancel(&mut self, out: bool, tell: bool) {
        let f = if out {
            self.outgoing.take()
        } else {
            self.receiving.take()
        };
        if let Some(f) = f {
            if out && matches!(self.pending, Some(Packet::Part(..) | Packet::Finish(..))) {
                self.pending = None
            }
            if tell {
                self.send(Packet::Cancel(f.id))
            }
            self.refresh();
        }
    }
    fn pump(&mut self) {
        let Some(tx) = self.sender.clone() else {
            return;
        };
        if tx.is_full() {
            return;
        }
        let p = if let Some(p) = self.pending.take() {
            p
        } else if let Some((id, pos, data)) = &mut self.copy {
            let end = (*pos + CHUNK).min(data.len());
            let p = Packet::Copy(
                *id,
                data.len() as u32,
                *pos as u32,
                data[*pos..end].to_vec(),
            );
            *pos = end;
            if end == data.len() {
                self.copy = None
            }
            p
        } else if let Some(f) = &mut self.outgoing {
            let Some(file) = &mut f.file else { return };
            if f.sent {
                return;
            }
            if f.pos == f.size {
                f.sent = true;
                Packet::Finish(f.id, *f.hash.finalize().as_bytes())
            } else {
                let mut buf = vec![0; (f.size - f.pos).min(CHUNK as u64) as usize];
                if file.read_exact(&mut buf).is_err() {
                    self.cancel(true, true);
                    self.notice("file");
                    return;
                }
                let pos = f.pos;
                f.pos += buf.len() as u64;
                f.hash.update(&buf);
                Packet::Part(f.id, pos, buf)
            }
        } else {
            return;
        };
        if let Err(TrySendError::Full(Msg::Bulk(p))) = tx.try_send(Msg::Bulk(p)) {
            self.pending = Some(p)
        }
        if self.last.elapsed() > Duration::from_millis(250) && self.outgoing.is_some() {
            self.refresh()
        }
    }
    fn packet(&mut self, p: Packet) {
        match p {
            Packet::Copy(id, total, offset, buf) if self.enabled => {
                if let Some(bytes) = self.incoming.push(id, total as usize, offset as usize, buf)
                    && let Ok(data) = postcard::from_bytes::<CopyData>(&bytes)
                    && let Some(ctx) = &self.ctx
                    && data.write(ctx).is_some()
                {
                    self.seq = native::seq();
                    self.remember(id, bytes, data, true)
                }
            }
            Packet::Offer(id, name, size) => {
                if self.receiving.is_some() || name.len() > 512 || size > FILE_MAX {
                    self.send(Packet::Cancel(id));
                    return;
                }
                self.receiving = Some(Transfer::new(id, sanitize(&name), size, PathBuf::new()));
                self.refresh();
                self.notice("offer")
            }
            Packet::Accept(id) => {
                if let Some(f) = &mut self.outgoing
                    && f.id == id
                    && f.file.is_none()
                {
                    if let Ok(file) = File::open(&f.path)
                        && file
                            .metadata()
                            .is_ok_and(|m| m.is_file() && m.len() == f.size)
                    {
                        f.file = Some(file);
                        self.refresh()
                    } else {
                        self.cancel(true, true);
                        self.notice("file")
                    }
                }
            }
            Packet::Cancel(id) => {
                if self.outgoing.as_ref().is_some_and(|f| f.id == id) {
                    self.cancel(true, false)
                }
                if self.receiving.as_ref().is_some_and(|f| f.id == id) {
                    self.cancel(false, false)
                }
            }
            Packet::Part(id, pos, bytes) => {
                if let Some(f) = &mut self.receiving
                    && f.id == id
                    && let Some(file) = &mut f.file
                {
                    if pos != f.pos
                        || bytes.is_empty()
                        || bytes.len() > CHUNK
                        || pos + bytes.len() as u64 > f.size
                        || file.write_all(&bytes).is_err()
                    {
                        self.cancel(false, true);
                        self.notice("save");
                        return;
                    }
                    f.hash.update(&bytes);
                    f.pos += bytes.len() as u64;
                    if self.last.elapsed() > Duration::from_millis(250) {
                        self.refresh()
                    }
                }
            }
            Packet::Finish(id, digest) => {
                if let Some(f) = &mut self.receiving
                    && f.id == id
                    && f.file.is_some()
                {
                    if f.finish(digest) {
                        self.send(Packet::Done(id));
                        self.cancel(false, false);
                        self.notice("saved")
                    } else {
                        self.cancel(false, true);
                        self.notice("save")
                    }
                }
            }
            Packet::Done(id) if self.outgoing.as_ref().is_some_and(|f| f.sent && f.id == id) => {
                self.cancel(true, false);
                self.notice("sent")
            }
            _ => {}
        }
    }
    fn handle(&mut self, j: Job) {
        match j {
            Job::Session(connection, enable) => {
                let id = connection.as_ref().map(|v| v.0).unwrap_or(0);
                if self.session != id {
                    self.pending = None;
                    self.outgoing = None;
                    self.receiving = None;
                    self.copy = None;
                    self.incoming = ChunkBuffer::default()
                }
                self.session = id;
                self.sender = connection.map(|v| v.1);
                if enable != self.enabled {
                    self.copy = None;
                    self.incoming = ChunkBuffer::default();
                    self.enabled = enable;
                    if matches!(self.pending, Some(Packet::Copy(..))) {
                        self.pending = None
                    }
                    if enable {
                        self.ctx = ClipboardContext::new().ok();
                        self.seq = native::seq()
                    } else {
                        self.ctx = None
                    }
                }
                self.refresh()
            }
            Job::Clear => {
                self.history.clear();
                self.copy = None;
                self.refresh()
            }
            Job::Restore(id) => {
                if let Some((_, bytes)) = self.history.iter().find(|(v, _)| v["id"] == id)
                    && let Ok(data) = postcard::from_bytes::<CopyData>(bytes)
                    && let Ok(ctx) = ClipboardContext::new()
                    && data.write(&ctx).is_some()
                {
                    self.seq = native::seq();
                    if self.enabled {
                        self.copy = Some((rand::random(), 0, bytes.clone()))
                    }
                    self.notice("copied")
                } else {
                    self.notice("clipError")
                }
            }
            Job::Incoming(id, p) if self.session == id && self.sender.is_some() => self.packet(p),
            Job::Cancel(out) => self.cancel(out, true),
            Job::Offer(session, path) if self.session == session && self.outgoing.is_none() => {
                if let Ok(meta) = fs::symlink_metadata(&path)
                    && meta.is_file()
                    && meta.len() <= FILE_MAX
                {
                    let id = rand::random();
                    let name = sanitize(&path.file_name().unwrap_or_default().to_string_lossy());
                    self.send(Packet::Offer(id, name.clone(), meta.len()));
                    self.outgoing = Some(Transfer::new(id, name, meta.len(), path));
                    self.refresh()
                } else {
                    self.notice("size")
                }
            }
            Job::Save(session, id, path) if self.session == session => {
                if let Some(f) = &mut self.receiving
                    && f.id == id
                    && f.file.is_none()
                {
                    if f.save(path).is_ok() {
                        self.send(Packet::Accept(id));
                        self.refresh()
                    } else {
                        self.notice("save")
                    }
                }
            }
            Job::Dialog(session, action) if self.session == session && session != 0 => {
                let jobs = self.jobs.clone();
                let report = self.report.clone();
                let incoming = self.receiving.as_ref().map(|f| (f.id, f.name.clone()));
                thread::spawn(move || {
                    if action == "offer" {
                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                            let _ = jobs.send(Job::Offer(session, p));
                        }
                    } else if action == "copiedFile" {
                        if let Some(p) = native::copied_file() {
                            if rfd::MessageDialog::new()
                                .set_title("Nodavo")
                                .set_description(format!(
                                    "Отправить файл на второй компьютер?\n{}",
                                    p.display()
                                ))
                                .set_buttons(rfd::MessageButtons::YesNo)
                                .show()
                                == rfd::MessageDialogResult::Yes
                            {
                                let _ = jobs.send(Job::Offer(session, p));
                            }
                        } else {
                            let _ = report.send(Report::Notice("noFile"));
                        }
                    } else if let Some((id, name)) = incoming
                        && id.to_string() == action
                        && let Some(path) = rfd::FileDialog::new().set_file_name(name).save_file()
                    {
                        let _ = jobs.send(Job::Save(session, id, path));
                    }
                });
            }
            _ => {}
        }
    }
}
pub fn spawn() -> (Sender<Job>, Sender<Job>, Receiver<Report>) {
    // Session changes and cancellation must not sit behind a backlog of file chunks.
    let (tx, rx) = crossbeam_channel::unbounded();
    let (bulk, packets) = bounded(128);
    let jobs = tx.clone();
    let (report, out) = bounded(32);
    thread::spawn(move || {
        let mut w = Worker {
            ctx: None,
            seq: 0,
            enabled: false,
            session: 0,
            sender: None,
            incoming: ChunkBuffer::default(),
            copy: None,
            history: VecDeque::new(),
            outgoing: None,
            receiving: None,
            report,
            jobs,
            pending: None,
            last: Instant::now(),
        };
        let mut last = Instant::now();
        loop {
            let busy = w.copy.is_some()
                || w.pending.is_some()
                || w.outgoing
                    .as_ref()
                    .is_some_and(|f| f.file.is_some() && !f.sent);
            let timeout = if busy {
                Duration::from_millis(1)
            } else if w.enabled {
                Duration::from_millis(220)
            } else {
                Duration::from_secs(3600)
            };
            let job = crossbeam_channel::select_biased! {
                recv(rx) -> job => Some(job),
                recv(packets) -> job => Some(job),
                default(timeout) => None,
            };
            match job {
                Some(Ok(Job::Quit) | Err(_)) => break,
                Some(Ok(j)) => w.handle(j),
                None => {}
            }
            if last.elapsed() >= Duration::from_millis(210) {
                w.current();
                last = Instant::now()
            }
            if busy {
                for _ in 0..4 {
                    w.pump()
                }
            }
        }
    });
    (tx, bulk, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_clipboard_chunks_and_limits() {
        let mut buf = ChunkBuffer::default();
        assert!(buf.push(1, MAX + 1, 0, vec![1]).is_none());
        assert!(buf.push(1, 5, 0, vec![1, 2]).is_none());
        assert!(buf.push(2, 5, 2, vec![3, 4, 5]).is_none());
        assert!(buf.push(1, 5, 3, vec![4, 5]).is_none());
        assert_eq!(buf.push(1, 5, 2, vec![3, 4, 5]), Some(vec![1, 2, 3, 4, 5]));
        assert!(buf.push(1, 5, 2, vec![3, 4, 5]).is_none());
        let clip = CopyData {
            text: "Привіт 👋".into(),
            html: "<b>Привіт</b>".into(),
            rtf: "{\\rtf1}".into(),
            ..Default::default()
        };
        let encoded = postcard::to_allocvec(&clip).unwrap();
        let decoded: CopyData = postcard::from_bytes(&encoded).unwrap();
        assert!(decoded.valid());
        assert_eq!(decoded.text, clip.text);
        assert_eq!(decoded.preview(2, true, encoded.len())["kind"], "html");
        assert!(
            !CopyData {
                png: vec![0; 100],
                ..clip
            }
            .valid()
        );
    }
    #[test]
    fn staging_does_not_overwrite_or_publish_partial_files() {
        let dir = std::env::temp_dir().join(format!("nodavo-test-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("data.txt");
        let stage = || {
            let mut f = Transfer::new(71, "data.txt".into(), 3, PathBuf::new());
            f.save(path.clone()).unwrap();
            f.file.as_mut().unwrap().write_all(b"abc").unwrap();
            f.hash.update(b"abc");
            f.pos = 3;
            assert!(!path.exists());
            f
        };
        drop(stage());
        assert!(!stage().finish([0; 32]));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let digest = *blake3::hash(b"abc").as_bytes();
        let mut race = stage();
        fs::write(&path, b"existing").unwrap();
        assert!(!race.finish(digest));
        drop(race);
        assert_eq!(fs::read(&path).unwrap(), b"existing");
        fs::remove_file(&path).unwrap();
        assert!(stage().finish(digest));
        assert_eq!(fs::read(&path).unwrap(), b"abc");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn transfer_requires_approval_and_ignores_old_sessions() {
        let dir = std::env::temp_dir().join(format!("nodavo-pair-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir).unwrap();
        let source = dir.join("source.txt");
        let target = dir.join("target.txt");
        let contents: Vec<u8> = (0..(CHUNK * 8 + 23)).map(|n| n as u8).collect();
        fs::write(&source, &contents).unwrap();
        let (a, a_packets, a_view) = spawn();
        let (b, b_packets, b_view) = spawn();
        let (to_a, rx_a) = bounded(4);
        let (to_b, rx_b) = bounded(4);
        let wait = Duration::from_secs(5);
        a.send(Job::Session(Some((1, to_b)), false)).unwrap();
        b.send(Job::Session(Some((2, to_a)), false)).unwrap();
        a.send(Job::Offer(1, source.clone())).unwrap();
        let Msg::Bulk(offer @ Packet::Offer(id, _, _)) = rx_b.recv_timeout(wait).unwrap() else {
            panic!()
        };
        assert!(rx_b.is_empty());
        assert!(!target.exists());
        b_packets.send(Job::Incoming(2, offer)).unwrap();
        // Wait for the native worker to register the offer before approving.
        loop {
            if matches!(b_view.recv_timeout(wait).unwrap(), Report::Notice("offer")) {
                break;
            }
        }
        b.send(Job::Save(2, id, target.clone())).unwrap();
        let Msg::Bulk(accept @ Packet::Accept(_)) = rx_a.recv_timeout(wait).unwrap() else {
            panic!()
        };
        a_packets.send(Job::Incoming(1, accept)).unwrap();
        b_packets
            .send(Job::Incoming(999, Packet::Cancel(id)))
            .unwrap();
        loop {
            let Msg::Bulk(packet) = rx_b.recv_timeout(wait).unwrap() else {
                panic!()
            };
            let done = matches!(packet, Packet::Finish(..));
            b_packets.send(Job::Incoming(2, packet)).unwrap();
            if done {
                break;
            }
        }
        let Msg::Bulk(done @ Packet::Done(_)) = rx_a.recv_timeout(wait).unwrap() else {
            panic!()
        };
        a_packets.send(Job::Incoming(1, done)).unwrap();
        loop {
            if matches!(b_view.recv_timeout(wait).unwrap(), Report::Notice("saved")) {
                break;
            }
        }
        loop {
            if matches!(a_view.recv_timeout(wait).unwrap(), Report::Notice("sent")) {
                break;
            }
        }
        assert_eq!(fs::read(&target).unwrap(), contents);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        a.send(Job::Quit).unwrap();
        b.send(Job::Quit).unwrap();
        fs::remove_file(source).unwrap();
        fs::remove_file(target).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn filenames_are_suggestions_only() {
        assert_eq!(sanitize("NUL.txt"), "Nodavo-file");
        assert_eq!(sanitize("../../report.txt"), "report.txt");
        assert_eq!(sanitize("знімок.png"), "знімок.png");
    }
}
