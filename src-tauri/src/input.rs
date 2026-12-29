//! Only the engine owns focus. No input events pass through the webview.
use crate::{
    keys,
    layout::{Point, Screen, advance},
    native::{Driver, Event},
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum Input {
    Enter(u64, Point),
    Ack(u64),
    Position(u64, Point),
    Event(u64, u8, i32, i32),
    Release(u64),
}
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Mode {
    Idle,
    Pending,
    Source,
    Target,
}
pub struct Focus<D> {
    pub driver: D,
    pub mode: Mode,
    pub armed: bool,
    pub speed: f64,
    pub shortcuts: bool,
    pub screens: Vec<Screen>,
    local: &'static str,
    token: u64,
    pos: Point,
    anchor: Point,
    last: Option<Point>,
    factor: f64,
    held: [bool; 520],
    down: usize,
    // Some(true) while Globe is down on its own, Some(false) after a chord.
    globe: Option<bool>,
    until: Instant,
}
impl<D: Driver> Focus<D> {
    pub fn new(local: &'static str, driver: D) -> Self {
        Self {
            driver,
            local,
            mode: Mode::Idle,
            armed: false,
            speed: 1.,
            shortcuts: true,
            screens: vec![],
            token: 0,
            pos: Point::default(),
            anchor: Point::default(),
            factor: 1.,
            last: None,
            held: [false; 520],
            down: 0,
            globe: None,
            until: Instant::now(),
        }
    }
    pub fn release(&mut self, back: Option<Point>) -> Option<Input> {
        let old = self.mode;
        self.mode = Mode::Idle;
        self.globe = None;
        self.last = None;
        if old == Mode::Idle {
            return None;
        }
        self.driver.mode(0);
        if old == Mode::Source {
            let p = back.unwrap_or(self.anchor);
            if let Some(d) = self
                .screens
                .get(p.i as usize)
                .filter(|d| d.os == self.local)
            {
                let (x, y) = d.native(d.at(
                    p.i as usize,
                    p.x.clamp((d.x + 3) as f64, (d.x + d.w - 4) as f64),
                    p.y.clamp((d.y + 3) as f64, (d.y + d.h - 4) as f64),
                ));
                self.driver.warp(x, y);
            }
        }
        self.held.fill(false);
        self.down = 0;
        self.until = Instant::now() + Duration::from_millis(120);
        Some(Input::Release(self.token))
    }
    pub fn tick(&mut self) -> Option<Input> {
        if self.mode == Mode::Pending && Instant::now() >= self.until {
            self.release(None)
        } else {
            None
        }
    }
    fn sample(&mut self, x: i32, y: i32, dx: i32, dy: i32) -> Option<Input> {
        let here = self
            .screens
            .iter()
            .enumerate()
            .find(|(_, s)| {
                s.os == self.local && x >= s.nx && x < s.nx + s.nw && y >= s.ny && y < s.ny + s.nh
            })
            .map(|(i, s)| {
                s.at(
                    i,
                    s.x as f64 + (x - s.nx) as f64 * s.w as f64 / s.nw as f64,
                    s.y as f64 + (y - s.ny) as f64 * s.h as f64 / s.nh as f64,
                )
            });
        let previous = self.last;
        self.last = here;
        let changed = previous.is_some() && previous.map(|p| p.i) != here.map(|p| p.i);
        let base = if changed { previous } else { here }?;
        let d = &self.screens[base.i as usize];
        let factor = d.nw as f64 / d.w as f64;
        let edge = |value: i32, start: i32, size: i32, delta: i32| {
            if changed {
                delta as f64 / factor
            } else if delta < 0 && value <= start {
                -2.
            } else if delta > 0 && value >= start + size - 1 {
                2.
            } else {
                0.
            }
        };
        let vx = edge(x, d.nx, d.nw, dx);
        let vy = edge(y, d.ny, d.nh, dy);
        if vx == 0. && vy == 0. {
            return None;
        }
        let p = advance(&self.screens, base, vx, vy);
        if p.i == base.i {
            return None;
        }
        let next = &self.screens[p.i as usize];
        if next.os == self.local {
            if Some(p.i) != here.map(|h| h.i) {
                let (x, y) = next.native(p);
                self.driver.warp(x, y);
                self.last = None
            }
            return None;
        }
        // Keep local input enabled until the peer acknowledges. The adapter can
        // veto a late acknowledgment if a physical click or key came first.
        if !self.driver.mode(3) {
            return None;
        }
        self.factor = factor;
        self.anchor = base;
        self.pos = p;
        self.mode = Mode::Pending;
        self.token = rand::random();
        self.until = Instant::now() + Duration::from_millis(450);
        Some(Input::Enter(self.token, p))
    }
    pub fn dispatch(&mut self, e: Event) -> impl Iterator<Item = Input> + use<D> {
        let mut shortcut = None;
        let single = if self.armed
            && self.mode == Mode::Source
            && self.local == "mac"
            && e.kind == 5
            && e.a == 63
        {
            if e.b != 0 {
                self.globe.get_or_insert(self.down == 0);
            } else if self.globe.take() == Some(true) && self.down == 0 {
                // Send ordinary key events so an alpha.1 PC also understands the tap.
                let win = if self.shortcuts { 59 } else { 55 };
                let key = |code, down| Input::Event(self.token, 5, code, down);
                shortcut = Some([key(win, 1), key(49, 1), key(49, 0), key(win, 0)]);
            }
            None
        } else {
            if matches!(e.kind, 3..=5) && self.globe.is_some() {
                self.globe = Some(false);
            }
            self.local_event(e)
        };
        single.into_iter().chain(shortcut.into_iter().flatten())
    }
    pub fn local_event(&mut self, e: Event) -> Option<Input> {
        if e.kind == 6 {
            return self.release(None);
        }
        if !self.armed {
            return None;
        }
        if self.mode == Mode::Idle && e.kind == 1 && Instant::now() >= self.until {
            return self.sample(e.a, e.b, e.dx, e.dy);
        }
        if self.mode == Mode::Pending && e.kind == 1 {
            let home = &self.screens[self.anchor.i as usize];
            let away = &self.screens[self.pos.i as usize];
            let retreated = (home.x + home.w == away.x && e.a < home.nx + home.nw - 4)
                || (away.x + away.w == home.x && e.a > home.nx + 3)
                || (home.y + home.h == away.y && e.b < home.ny + home.nh - 4)
                || (away.y + away.h == home.y && e.b > home.ny + 3);
            if retreated {
                return self.release(None);
            }
        }
        if self.mode != Mode::Source {
            return None;
        }
        match e.kind {
            2 => {
                let k = self.speed / self.factor;
                let p = advance(&self.screens, self.pos, e.a as f64 * k, e.b as f64 * k);
                if self.screens[p.i as usize].os == self.local {
                    if self.down == 0 {
                        return self.release(Some(p));
                    }
                    let i = self.pos.i as usize;
                    self.pos = self.screens[i].at(
                        i,
                        self.pos.x + e.a as f64 * k,
                        self.pos.y + e.b as f64 * k,
                    );
                } else {
                    self.pos = p
                }
                Some(Input::Position(self.token, self.pos))
            }
            3..=5 => {
                if e.kind == 5 {
                    keys::translate(self.local == "mac", e.a, self.shortcuts)?;
                }
                if e.kind == 3 && !(0..=4).contains(&e.a) {
                    return None;
                }
                if e.kind != 4 {
                    let n = (if e.kind == 3 { 512 } else { 0 }) + e.a as usize;
                    let held = self.held.get_mut(n)?;
                    if *held != (e.b != 0) {
                        *held = e.b != 0;
                        if *held {
                            self.down += 1
                        } else {
                            self.down = self.down.saturating_sub(1);
                        }
                    }
                }
                Some(Input::Event(self.token, e.kind as u8, e.a, e.b))
            }
            _ => None,
        }
    }
    fn target(&self, p: Point) -> Option<(i32, i32)> {
        self.screens
            .get(p.i as usize)
            .filter(|d| d.os == self.local && d.has(p))
            .map(|s| s.native(p))
    }
    pub fn receive(&mut self, m: Input) -> Option<Input> {
        match m {
            Input::Enter(t, p) => {
                if self.mode == Mode::Pending && self.local == "win" {
                    self.release(None);
                }
                let Some((x, y)) = self.target(p) else {
                    return Some(Input::Release(t));
                };
                if !self.armed || self.mode != Mode::Idle || !self.driver.mode(2) {
                    return Some(Input::Release(t));
                }
                self.mode = Mode::Target;
                self.token = t;
                if !self.driver.post(2, x, y) {
                    return self.release(None);
                }
                Some(Input::Ack(t))
            }
            Input::Ack(t) if t == self.token && self.mode == Mode::Pending => {
                if !self.armed || Instant::now() >= self.until || !self.driver.mode(1) {
                    return self.release(None);
                }
                self.mode = Mode::Source;
                None
            }
            Input::Position(t, p) if t == self.token && self.mode == Mode::Target => {
                if let Some((x, y)) = self.target(p)
                    && self.driver.post(2, x, y)
                {
                    return None;
                }
                self.release(None)
            }
            Input::Event(t, k, a, b) if t == self.token && self.mode == Mode::Target => {
                let code = match k {
                    3 if (0..=4).contains(&a) && (0..=1).contains(&b) => Some(a),
                    4 if a.unsigned_abs() <= 32768 && b.unsigned_abs() <= 32768 => Some(a),
                    5 if (0..=1).contains(&b) => {
                        keys::translate(self.local == "win", a, self.shortcuts)
                    }
                    _ => None,
                };
                if let Some(code) = code
                    && self.driver.post(k.into(), code, b)
                {
                    None
                } else {
                    self.release(None)
                }
            }
            Input::Release(t) if t == self.token => {
                self.release(None);
                None
            }
            _ => None,
        }
    }
}
