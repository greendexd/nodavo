use crate::{
    OS, PeerInfo, identify,
    input::{Focus, Input, Mode},
    layout::{self, Placement, Screen},
    native::{self, Desktop, Event},
    net::{self, Connection, Identity, Msg, Nearby, Signal},
    share::{self, Job, Report},
    show,
    updates::{Phase, Progress, Updates},
};
use crossbeam_channel::{Receiver, Sender, bounded, select};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager, Theme};
use tauri_plugin_autostart::ManagerExt;

pub enum Command {
    User(String, Value),
    Update(Progress),
    InstallOnExit,
    Quit,
}
#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
struct Settings {
    control: bool,
    clipboard: bool,
    shortcuts: bool,
    updates_disabled: bool,
    paused: bool,
    speed: f64,
    theme: String,
    positions: Vec<Placement>,
}
#[derive(Serialize, Deserialize, Clone)]
struct Peer {
    info: PeerInfo,
    ip: Ipv4Addr,
    pin: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct Trust {
    key: Identity,
    peer: Peer,
}
fn credential() -> keyring::Result<keyring::Entry> {
    keyring::Entry::new("app.nodavo.desktop.v2", "paired")
}
struct Session {
    app: AppHandle,
    view: Arc<Mutex<Value>>,
    path: PathBuf,
    smoke: bool,
    prefs: Settings,
    key: Identity,
    me: PeerInfo,
    peer: Option<Peer>,
    nearby: Vec<Nearby>,
    link: Option<Box<Connection>>,
    remote: Option<PeerInfo>,
    online: bool,
    yes: bool,
    theirs: bool,
    dialing: bool,
    stored: bool,
    network: Sender<Signal>,
    share: Sender<Job>,
    packets: Sender<Job>,
    local: Vec<Screen>,
    other: Vec<Screen>,
    focus: Focus<Desktop>,
    hooks: bool,
    permission: bool,
    advertised: bool,
    cap: (bool, bool),
    sync: bool,
    locked: bool,
    history: Value,
    files: Value,
    auto: bool,
    updates: Updates,
    can_update: bool,
    dirty: bool,
    error: &'static str,
    start: Instant,
    last: Instant,
    ping: Instant,
    retry: Instant,
    hook_start: Instant,
    ident: Instant,
}
impl Session {
    fn blocked(&self) -> bool {
        self.locked || self.prefs.paused || self.smoke || self.updates.phase == Phase::Installing
    }
    fn install_safe(&self) -> bool {
        self.can_update
            && !self.locked
            && self.focus.mode == Mode::Idle
            && self.files.as_array().is_some_and(Vec::is_empty)
            && !self.dialing
            && (self.online || self.link.is_none())
    }
    fn install(&mut self, quitting: bool) {
        if self.updates.phase == Phase::Installing {
            return;
        }
        if !self.install_safe()
            || self.updates.phase != Phase::Ready
            || (quitting && self.prefs.updates_disabled)
        {
            if quitting {
                self.app.exit(0);
            } else {
                self.notify("updateBusy");
            }
            return;
        }
        self.disconnect();
        self.updates.install(self.app.clone(), quitting);
    }
    fn notify(&self, key: &str) {
        let _ = self.app.emit_to("main", "notice", key);
    }
    fn update(&mut self) {
        self.dirty = false;
        let code = self.link.as_ref().map(|l| &l.code);
        let pending = if !self.online && self.peer.is_none() {
            self.remote
                .as_ref()
                .map(|p| json!({"label":p.label,"os":p.os,"code":code}))
        } else {
            None
        };
        let mode = match self.focus.mode {
            Mode::Idle => "idle",
            Mode::Source => "source",
            Mode::Target => "target",
            Mode::Pending => "pending",
        };
        let v = json!({
            "platform": OS, "version": env!("CARGO_PKG_VERSION"), "label": self.me.label,
            "updatesAuto": !self.prefs.updates_disabled, "canUpdate": self.can_update,
            "updatePhase": self.updates.phase, "newVersion": self.updates.version(),
            "installSafe": self.install_safe(),
            "theme": self.prefs.theme, "control": self.prefs.control, "speed": self.prefs.speed,
            "shortcuts": self.prefs.shortcuts, "clipboard": self.prefs.clipboard, "paused": self.prefs.paused,
            "mode": mode, "armed": self.focus.armed, "permission": self.permission,
            "layout": self.focus.screens, "pending": pending, "waiting": self.yes,
            "peer": self.peer.as_ref().map(|p| &p.info),
            "connected": if self.online { self.remote.as_ref() } else { None },
            "connecting": self.dialing, "addresses": net::addresses(), "nearby": self.nearby,
            "files": self.files, "history": self.history, "installed": !self.smoke, "stored": self.stored,
            "clipActive": self.online && self.cap.1 && self.prefs.clipboard,
            "auto": self.auto, "error": self.error, "cap":{"input": self.cap.0, "clip": self.cap.1}
        });
        *self.view.lock().unwrap() = v.clone();
        let _ = self.app.emit_to("main", "snapshot", v);
    }
    fn save(&self) {
        if self.smoke {
            return;
        }
        let path = self.path.join("settings.json");
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, serde_json::to_vec(&self.prefs).unwrap())
            .and_then(|_| fs::rename(tmp, path))
            .is_err()
        {
            self.notify("save")
        }
    }
    fn appearance(&self) {
        if let Some(win) = self.app.get_webview_window("main") {
            let _ = win.set_theme(match self.prefs.theme.as_str() {
                "light" => Some(Theme::Light),
                "dark" => Some(Theme::Dark),
                _ => None,
            });
        }
    }
    fn send(&mut self, m: Msg) {
        if self
            .link
            .as_ref()
            .is_some_and(|l| l.fast.try_send(m).is_err())
        {
            self.disconnect()
        }
    }
    fn send_input(&mut self, m: Option<Input>) {
        if let Some(input) = m
            && self.online
        {
            self.send(Msg::Input(input))
        }
    }
    fn release(&mut self) {
        let reply = self.focus.release(None);
        self.send_input(reply);
        self.dirty = true
    }
    fn disconnect(&mut self) {
        self.link = None;
        self.online = false;
        self.yes = false;
        self.theirs = false;
        self.cap = (false, false);
        self.sync = false;
        self.remote = None;
        self.other.clear();
        self.focus.release(None);
        self.focus.armed = false;
        if self.hooks {
            native::stop();
            self.hooks = false
        }
        self.advertised = false;

        let _ = self.share.send(Job::Session(None, false));
        self.focus.screens = layout::arrange(&self.local, &[]);
        self.dirty = true;
        self.retry = Instant::now();
    }
    fn share_state(&self) {
        let session = self
            .link
            .as_ref()
            .filter(|_| self.online)
            .map(|l| (l.id, l.bulk.clone()));
        let _ = self.share.send(Job::Session(
            session,
            self.online && self.cap.1 && self.prefs.clipboard,
        ));
    }
    fn hooks(&mut self, force: bool) {
        let wanted = self.online && self.prefs.control && self.permission && !self.blocked();
        if wanted != self.hooks {
            if wanted {
                native::start();
                self.hook_start = Instant::now()
            } else {
                self.release();
                native::stop()
            }
            self.hooks = wanted;
            self.dirty = true;
        }
        let ready = wanted && native::ready();
        if self.online && (force || ready != self.advertised) {
            self.advertised = ready;
            self.send(Msg::Capabilities(ready, self.prefs.clipboard));
            self.dirty = true;
        }
        let control_ready = ready && self.online && self.cap.0;
        let next = control_ready
            && self.sync
            && !self.other.is_empty()
            && layout::valid(&self.focus.screens);
        if !next && self.focus.armed {
            self.release()
        }
        if next != self.focus.armed {
            self.focus.armed = next;
            self.dirty = true
        }
    }
    fn rebuild(&mut self, positions: Option<Vec<Placement>>, publish: bool) {
        self.release();
        self.sync = false;
        self.focus.armed = false;
        let list = [self.local.clone(), self.other.clone()].concat();
        let new = layout::arrange(&list, positions.as_ref().unwrap_or(&self.prefs.positions));
        self.focus.screens = new;
        if self.other.is_empty() || !self.online {
            return;
        }
        if positions.is_some() || publish {
            self.prefs.positions = layout::positions(&self.focus.screens);
            self.save()
        }
        if publish {
            self.send(Msg::Layout(self.prefs.positions.clone()))
        }
        self.send(Msg::Sync(layout::signature(&self.focus.screens)));
    }
    fn begin(&mut self, link: Box<Connection>) {
        if link.initiator {
            self.dialing = false;
            self.dirty = true
        }
        if self.blocked() || self.peer.as_ref().is_some_and(|p| p.pin != link.pin) {
            return;
        }
        if let Some(current) = self.link.as_ref() {
            // If both machines reconnect simultaneously, keep the connection initiated by the smaller key.
            if self.online
                || current.pin != link.pin
                || current.initiator == link.initiator
                || link.initiator != (self.key.public < link.pin)
            {
                return;
            }
            self.disconnect()
        }
        self.link = Some(link);
        self.start = Instant::now();
        self.last = self.start;
        self.error = "";
        self.send(Msg::Hello(2, self.me.clone()));
    }
    fn activate(&mut self) {
        if !self.yes || !self.theirs || self.online {
            return;
        }
        let (Some(link), Some(info)) = (&self.link, &self.remote) else {
            return;
        };
        let peer = Peer {
            ip: link.ip,
            info: info.clone(),
            pin: link.pin.clone(),
        };
        if self
            .peer
            .as_ref()
            .is_none_or(|p| p.ip != peer.ip || p.pin != peer.pin)
        {
            let trust = Trust {
                key: self.key.clone(),
                peer: peer.clone(),
            };
            self.stored = credential()
                .and_then(|e| e.set_password(&serde_json::to_string(&trust).unwrap()))
                .is_ok();
            if self.stored {
                self.stored = fs::write(self.path.join("paired"), b"2").is_ok()
            }
            if !self.stored {
                self.notify("storage")
            }
        }
        self.peer = Some(peer);
        self.online = true;
        self.dirty = true;
        self.send(Msg::Displays(self.local.clone()));
        self.hooks(true);
        self.share_state()
    }
    fn packet(&mut self, msg: Msg) {
        self.last = Instant::now();
        if matches!(msg, Msg::Ping) {
            return;
        }
        if !self.online {
            match msg {
                Msg::Hello(2, mut p)
                    if self.remote.is_none()
                        && p.os != OS
                        && matches!(p.os.as_str(), "mac" | "win")
                        && p.label.len() <= 180 =>
                {
                    p.label.retain(|c| !c.is_control());
                    self.remote = Some(p);
                    if self.peer.is_some() {
                        self.yes = true;
                        self.send(Msg::Yes)
                    } else {
                        show(&self.app)
                    }
                    self.dirty = true;
                }
                Msg::Yes if self.remote.is_some() && !self.theirs => {
                    self.theirs = true;
                    self.activate()
                }
                _ => self.disconnect(),
            }
            return;
        }
        match msg {
            Msg::Input(m) => {
                let cmd = self.focus.receive(m);
                self.send_input(cmd)
            }
            Msg::Capabilities(input, clip) => {
                let changed = self.cap.1 != clip;
                self.cap = (input, clip);
                self.hooks(false);
                if changed {
                    self.share_state();
                }
                self.dirty = true
            }
            Msg::Displays(items) => {
                if items.is_empty()
                    || items.len() > 16
                    || items.iter().any(|s| {
                        s.os == OS || !s.valid() || !matches!(s.os.as_str(), "mac" | "win")
                    })
                {
                    return self.disconnect();
                }
                self.other = items;
                self.rebuild(None, OS == "mac");
            }
            Msg::Layout(saved) => {
                if self.other.is_empty() || layout::restore(&self.focus.screens, &saved).is_none() {
                    return;
                }
                self.rebuild(Some(saved), false)
            }
            Msg::Sync(hash) => {
                let ours = layout::signature(&self.focus.screens);
                let ok = hash == ours && !self.other.is_empty();
                if ok && !self.sync {
                    self.send(Msg::Sync(ours))
                }
                self.sync = ok;
                self.hooks(false);
            }
            Msg::Identify => {
                if self.ident.elapsed() >= Duration::from_secs(2) {
                    self.ident = Instant::now();
                    identify(&self.app, &self.focus.screens)
                }
            }
            Msg::Bulk(p) => {
                if let Some(l) = &self.link
                    && self.packets.try_send(Job::Incoming(l.id, p)).is_err()
                {
                    self.disconnect()
                }
            }
            _ => self.disconnect(),
        }
    }
    fn signal(&mut self, sig: Signal) {
        match sig {
            Signal::New(l) => self.begin(l),
            Signal::Data(id, m) if self.link.as_ref().is_some_and(|l| l.id == id) => self.packet(m),
            Signal::Lost(id) if self.link.as_ref().is_some_and(|l| l.id == id) => self.disconnect(),
            Signal::Failed => {
                self.dialing = false;
                self.retry = Instant::now();
                if !self.online {
                    self.error = "connect"
                }
                self.dirty = true
            }
            Signal::Found(p) => {
                self.nearby.retain(|n| n.id != p.id);
                if self.nearby.len() < 32 {
                    self.nearby.push(p);
                    self.dirty = true
                }
            }
            Signal::Gone(id) => {
                self.nearby.retain(|p| p.id != id);
                self.dirty = true
            }

            _ => {}
        }
    }
    fn dial(&mut self, ip: Ipv4Addr) {
        if !net::lan(ip) || net::addresses().contains(&ip) {
            self.notify("address");
            return;
        }
        if self.dialing || self.link.is_some() || self.blocked() {
            return;
        }
        self.dialing = true;
        self.error = "";
        self.dirty = true;
        net::connect(ip, self.key.clone(), self.network.clone());
    }
    fn action(&mut self, name: String, arg: Value) {
        let text = arg.as_str().unwrap_or_default();
        let flag = arg.as_bool().unwrap_or_default();
        let session = self
            .link
            .as_ref()
            .filter(|_| self.online)
            .map(|l| l.id)
            .unwrap_or(0);
        self.dirty = true;
        match name.as_str() {
            "updatesAuto" if self.can_update && arg.is_boolean() => {
                self.prefs.updates_disabled = !flag;
                self.updates.schedule(flag);
                self.save()
            }
            "checkUpdate" if self.can_update => self.updates.check(self.app.clone()),
            "installUpdate" if self.can_update => self.install(false),
            "theme" if matches!(text, "system" | "dark" | "light") => {
                self.prefs.theme = text.into();
                self.appearance();
                self.save()
            }
            "pause" => {
                self.prefs.paused = !self.prefs.paused;
                if self.prefs.paused {
                    self.disconnect()
                }
                self.save()
            }
            "connect" => {
                if let Ok(ip) = text.parse() {
                    self.dial(ip)
                } else {
                    self.notify("address")
                }
            }
            "approve"
                if !self.yes
                    && self.remote.is_some()
                    && self.link.as_ref().is_some_and(|l| l.code == text) =>
            {
                self.yes = true;
                self.send(Msg::Yes);
                self.activate()
            }
            "reject" => self.disconnect(),
            "forget-confirmed" => {
                self.disconnect();
                self.peer = None;
                let _ = fs::remove_file(self.path.join("paired"));
                self.prefs.positions.clear();
                self.save();
                if let Ok(entry) = credential()
                    && entry.delete_credential().is_err()
                {
                    self.notify("storage")
                }
                let _ = self.share.send(Job::Clear);
            }
            "release" => self.release(),
            "access" if !self.smoke => {
                native::permission(true);
            }
            "auto" if !self.smoke => {
                let a = self.app.autolaunch();
                let res = if flag { a.enable() } else { a.disable() };
                if res.is_ok() {
                    self.auto = flag
                } else {
                    self.notify("operation")
                }
            }
            "speed" => {
                self.focus.speed = arg.as_f64().unwrap_or(1.).clamp(0.4, 2.5);
                self.prefs.speed = self.focus.speed;
                self.save()
            }
            "control" | "shortcuts" | "clipboard" => {
                match name.as_str() {
                    "control" => {
                        self.release();
                        self.prefs.control = flag
                    }
                    "shortcuts" => {
                        self.release();
                        self.prefs.shortcuts = flag;
                        self.focus.shortcuts = flag
                    }
                    _ => {
                        self.prefs.clipboard = flag;
                        if !flag {
                            let _ = self.share.send(Job::Clear);
                        }
                    }
                }
                self.hooks(true);
                self.share_state();
                self.save()
            }
            "layout" if self.online => {
                if let Ok(saved) = serde_json::from_value::<Vec<Placement>>(arg.clone())
                    && layout::restore(&self.focus.screens, &saved).is_some()
                {
                    self.rebuild(Some(saved), true)
                }
            }
            "reset" if self.online => self.rebuild(Some(vec![]), true),
            "refresh" => self.retry = Instant::now() - Duration::from_secs(10),
            "identify" => {
                identify(&self.app, &self.focus.screens);
                if self.online {
                    self.send(Msg::Identify)
                }
            }
            "clear" => {
                let _ = self.share.send(Job::Clear);
            }
            "restore" => {
                let _ = self.share.send(Job::Restore(text.into()));
            }
            "cancel" => {
                let _ = self.share.send(Job::Cancel(text == "out"));
            }
            "offer" | "accept" | "copiedFile"
                if session != 0 && (name != "copiedFile" || self.prefs.clipboard) =>
            {
                let _ = self.share.send(Job::Dialog(
                    session,
                    if name == "accept" { text.into() } else { name },
                ));
            }
            _ => {}
        }
    }
    fn periodic(&mut self) {
        if self.link.is_some() {
            let limit = if self.online { 1600 } else { 5000 };
            if self.last.elapsed() > Duration::from_millis(limit)
                || (!self.online && self.start.elapsed() > Duration::from_secs(90))
            {
                self.disconnect()
            } else if self.ping.elapsed() >= Duration::from_millis(350) {
                self.ping = Instant::now();
                self.send(Msg::Ping)
            }
        }
        if !self.blocked()
            && self.link.is_none()
            && !self.dialing
            && self.retry.elapsed() >= Duration::from_millis(if OS == "mac" { 2500 } else { 3900 })
            && let Some(peer) = &self.peer
        {
            let id = net::short(&peer.pin);
            let ip = self
                .nearby
                .iter()
                .find(|n| n.id == id)
                .map(|n| n.ip)
                .unwrap_or(peer.ip);
            self.retry = Instant::now();
            self.dial(ip)
        }
        let cmd = self.focus.tick();
        self.send_input(cmd);
        if self.hooks && !native::ready() && self.hook_start.elapsed() > Duration::from_secs(4) {
            native::stop();
            self.hooks = false;
        }
        if self.online {
            self.hooks(false)
        }
    }
    fn system(&mut self) {
        if self.can_update && !self.prefs.updates_disabled && self.updates.due() {
            self.updates.check(self.app.clone());
            self.dirty = true;
        }
        let locked = !self.smoke && !native::unlocked();
        if locked != self.locked {
            self.locked = locked;
            self.dirty = true;
            if locked {
                self.disconnect();
                let _ = self.share.send(Job::Clear);
                if let Some(w) = self.app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }
        }
        let permission = native::permission(false);
        if self.permission != permission {
            self.permission = permission;
            self.hooks(false);
            self.dirty = true
        }
        let displays = native::displays();
        if displays != self.local {
            self.local = displays;
            if self.online {
                self.send(Msg::Displays(self.local.clone()))
            }
            self.rebuild(None, self.online && OS == "mac");
        }
    }
}
pub fn run(
    app: AppHandle,
    view: Arc<Mutex<Value>>,
    commands: Receiver<Command>,
    smoke: bool,
    updates: Updates,
) {
    let path = app.path().app_config_dir().unwrap();
    let mut trust = None;
    let mut prefs = Settings {
        control: true,
        clipboard: true,
        shortcuts: true,
        theme: "system".into(),
        speed: 1.,
        ..Default::default()
    };
    if !smoke {
        let _ = fs::create_dir_all(&path);
        if let Ok(data) = fs::read(path.join("settings.json"))
            && let Ok(saved) = serde_json::from_slice::<Settings>(&data)
        {
            prefs = saved;
        }
        if path.join("paired").exists() {
            trust = credential()
                .ok()
                .and_then(|entry| entry.get_password().ok())
                .and_then(|s| serde_json::from_str::<Trust>(&s).ok());
        }
    }
    let stored = smoke || trust.is_some() || !path.join("paired").exists();
    let (key, peer) = match trust {
        Some(t) => (t.key, Some(t.peer)),
        None => (Identity::generate(), None),
    };
    let local = native::displays();
    let mut focus = Focus::new(OS, Desktop);
    focus.screens = layout::arrange(&local, &[]);
    focus.shortcuts = prefs.shortcuts;
    focus.speed = prefs.speed.clamp(0.4, 2.5);
    let me = PeerInfo {
        label: hostname::get()
            .unwrap_or_default()
            .to_string_lossy()
            .trim_end_matches(".local")
            .chars()
            .take(45)
            .collect(),
        os: OS.into(),
    };
    let (tx, network) = bounded(256);
    let (share, packets, reports) = share::spawn();
    let now = Instant::now();
    let mut s = Session {
        updates,
        can_update: !smoke && crate::updates::supported(),
        auto: !smoke && app.autolaunch().is_enabled().unwrap_or(false),
        app,
        view,
        path,
        smoke,
        prefs,
        key,
        me,
        peer,
        nearby: vec![],
        link: None,
        remote: None,
        online: false,
        yes: false,
        theirs: false,
        dialing: false,
        stored,
        network: tx.clone(),
        share,
        packets,
        local,
        other: vec![],
        focus,
        hooks: false,
        permission: native::permission(false),
        advertised: false,
        cap: (false, false),
        sync: false,
        locked: !smoke && !native::unlocked(),
        history: json!([]),
        files: json!([]),
        dirty: true,
        error: "",
        start: now,
        last: now,
        ping: now,
        retry: now - Duration::from_secs(6),
        hook_start: now,
        ident: now - Duration::from_secs(3),
    };
    let daemon = if !smoke {
        if !net::listen(s.key.clone(), tx.clone()) {
            s.error = "listen"
        }
        net::discover(&s.key, &s.me.label, tx.clone())
            .map_err(|_| s.error = "discover")
            .ok()
    } else {
        None
    };
    let wake = native::wakeups();
    let mut events = [Event::default(); 1024];
    let mut interval = Instant::now();
    let mut system = Instant::now();
    s.appearance();
    s.update();
    loop {
        let old = s.focus.mode;
        let period = if s.link.is_some() {
            Duration::from_millis(65)
        } else {
            Duration::from_millis(500)
        };
        select! {
            recv(commands) -> cmd => match cmd {
                Ok(Command::User(k, a)) => s.action(k, a),
                Ok(Command::Update(progress)) => {
                    s.updates.progress(progress, !s.prefs.updates_disabled);
                    s.dirty = true;
                },
                Ok(Command::InstallOnExit) => s.install(true),
                _ => break,
            },
            recv(network) -> msg => if let Ok(sig) = msg { s.signal(sig) },
            recv(reports) -> msg => match msg {
                Ok(Report::View(history, files)) => {
                    s.history = if s.locked || !s.prefs.clipboard { json!([]) } else { history };
                    s.files = files;
                    s.dirty = true;
                }
                Ok(Report::Notice(key)) => {
                    if key == "offer" && !s.blocked() { show(&s.app) }
                    s.notify(key);
                }
                Ok(Report::Overflow) => s.disconnect(),
                Err(_) => { s.disconnect(); break; }
            },
            recv(wake) -> _ => {},
            default(period.saturating_sub(interval.elapsed())) => {}
        }
        if s.hooks {
            let n = native::drain(&mut events);
            for e in &mut events[..n] {
                for next in s.focus.dispatch(std::mem::take(e)) {
                    s.send_input(Some(next));
                }
            }
        }
        if interval.elapsed() >= period {
            interval = Instant::now();
            s.periodic()
        }
        if system.elapsed() > Duration::from_millis(800) {
            system = Instant::now();
            s.system()
        }
        if old != s.focus.mode || s.dirty {
            s.update()
        }
    }
    s.disconnect();
    let _ = s.share.send(Job::Quit);
    if let Some(d) = daemon {
        let _ = d.shutdown();
    }
}
