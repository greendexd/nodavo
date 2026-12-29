use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct Screen {
    pub id: String,
    pub os: String,
    pub label: String,
    pub primary: bool,
    pub nx: i32,
    pub ny: i32,
    pub nw: i32,
    pub nh: i32,
    pub pw: i32,
    pub ph: i32,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Placement {
    pub id: String,
    pub x: i32,
    pub y: i32,
}
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Default)]
pub struct Point {
    pub i: u8,
    pub x: f64,
    pub y: f64,
}
impl Screen {
    pub fn valid(&self) -> bool {
        self.id
            .strip_prefix(&format!("{}:", self.os))
            .is_some_and(|n| n.parse::<i32>().is_ok())
            && self.label.len() <= 256
            && [self.x, self.y, self.nx, self.ny]
                .iter()
                .all(|v| v.unsigned_abs() <= 1_000_000)
            && [self.w, self.h, self.pw, self.ph, self.nw, self.nh]
                .iter()
                .all(|v| (64..=65536).contains(v))
    }
    pub fn has(&self, p: Point) -> bool {
        p.x >= self.x as f64
            && p.x < (self.x + self.w) as f64
            && p.y >= self.y as f64
            && p.y < (self.y + self.h) as f64
    }
    pub fn at(&self, i: usize, x: f64, y: f64) -> Point {
        Point {
            i: i as u8,
            x: x.clamp(self.x as f64, (self.x + self.w - 1) as f64),
            y: y.clamp(self.y as f64, (self.y + self.h - 1) as f64),
        }
    }
    pub fn native(&self, p: Point) -> (i32, i32) {
        let convert = |n: i32, v: f64, origin: i32, size: i32| {
            ((v - origin as f64) * n as f64 / size as f64)
                .round()
                .clamp(0., (n - 1) as f64) as i32
        };
        (
            self.nx + convert(self.nw, p.x, self.x, self.w),
            self.ny + convert(self.nh, p.y, self.y, self.h),
        )
    }
    pub fn overlaps(&self, b: &Screen) -> (i32, i32) {
        (
            (self.x + self.w).min(b.x + b.w) - self.x.max(b.x),
            (self.y + self.h).min(b.y + b.h) - self.y.max(b.y),
        )
    }
}
pub fn valid(items: &[Screen]) -> bool {
    if items.is_empty() || items.len() > 32 || !items.iter().all(Screen::valid) {
        return false;
    }
    let mut seen = 1u64;
    for i in 0..items.len() {
        for j in 0..i {
            let (a, b) = items[i].overlaps(&items[j]);
            if items[i].id == items[j].id || a > 0 && b > 0 {
                return false;
            }
        }
    }
    loop {
        let prev = seen;
        for (i, s) in items.iter().enumerate() {
            if seen & (1 << i) == 0 {
                continue;
            }
            for (j, other) in items.iter().enumerate() {
                let (a, b) = s.overlaps(other);
                if a == 0 && b >= 16 || b == 0 && a >= 16 {
                    seen |= 1 << j;
                }
            }
        }
        if prev == seen {
            break;
        }
    }
    seen.count_ones() as usize == items.len()
}
pub fn positions(list: &[Screen]) -> Vec<Placement> {
    list.iter()
        .map(|s| Placement {
            id: s.id.clone(),
            x: s.x,
            y: s.y,
        })
        .collect()
}
pub fn restore(list: &[Screen], saved: &[Placement]) -> Option<Vec<Screen>> {
    if saved.len() != list.len() {
        return None;
    }
    let mut out = Vec::new();
    for p in saved {
        let mut m = list.iter().find(|s| s.id == p.id)?.clone();
        m.x = p.x;
        m.y = p.y;
        out.push(m)
    }
    valid(&out).then_some(out)
}
pub fn arrange(list: &[Screen], saved: &[Placement]) -> Vec<Screen> {
    if let Some(v) = restore(list, saved) {
        return v;
    }
    let mut out = Vec::<Screen>::new();
    for os in ["mac", "win"] {
        let mut group: Vec<_> = list.iter().filter(|m| m.os == os).cloned().collect();
        if group.is_empty() {
            continue;
        }
        group.sort_by_key(|m| (!m.primary, m.id.clone()));
        let mut current = Vec::<Screen>::new();
        for mut s in group {
            let mut best = i64::MAX;
            let mut next = (s.x, s.y);
            for t in &current {
                let ax = s.x.clamp(t.x - s.w + 16, t.x + t.w - 16);
                let ay = s.y.clamp(t.y - s.h + 16, t.y + t.h - 16);
                for (x, y) in [
                    (t.x - s.w, ay),
                    (t.x + t.w, ay),
                    (ax, t.y - s.h),
                    (ax, t.y + t.h),
                    (t.x + t.w, t.y),
                    (t.x, t.y + t.h),
                ] {
                    let d = (i64::from(x) - s.x as i64).pow(2) + (i64::from(y) - s.y as i64).pow(2);
                    if d < best
                        && current.iter().all(|b| {
                            x + s.w <= b.x || b.x + b.w <= x || y + s.h <= b.y || b.y + b.h <= y
                        })
                    {
                        best = d;
                        next = (x, y)
                    }
                }
            }
            (s.x, s.y) = next;
            current.push(s)
        }
        let r = out.iter().max_by_key(|s| s.x + s.w);
        let l = current.iter().min_by_key(|s| s.x).unwrap();
        let dx = r.map_or(0, |s| s.x + s.w) - l.x;
        let dy = r.map_or(0, |s| s.y) - l.y;
        for mut s in current {
            s.x += dx;
            s.y += dy;
            out.push(s)
        }
    }
    out
}
pub fn advance(list: &[Screen], p: Point, dx: f64, dy: f64) -> Point {
    let a = &list[p.i as usize];
    let x = p.x + dx;
    let y = p.y + dy;
    let mut best = (2.0, p.i as usize);
    for (i, b) in list.iter().enumerate() {
        if i == p.i as usize {
            continue;
        }
        let edge = if dx > 0. { a.x + a.w } else { a.x };
        if dx != 0. && (if dx > 0. { b.x } else { b.x + b.w }) == edge {
            let f = (edge as f64 - p.x) / dx;
            let v = p.y + dy * f;
            if (0.0..=1.0).contains(&f)
                && (dx > 0. || f < 1.)
                && v >= a.y.max(b.y) as f64
                && v < (a.y + a.h).min(b.y + b.h) as f64
                && f < best.0
            {
                best = (f, i)
            }
        }
        let edge = if dy > 0. { a.y + a.h } else { a.y };
        if dy != 0. && (if dy > 0. { b.y } else { b.y + b.h }) == edge {
            let f = (edge as f64 - p.y) / dy;
            let v = p.x + dx * f;
            if (0.0..=1.0).contains(&f)
                && (dy > 0. || f < 1.)
                && v >= a.x.max(b.x) as f64
                && v < (a.x + a.w).min(b.x + b.w) as f64
                && f < best.0
            {
                best = (f, i)
            }
        }
    }
    list[best.1].at(best.1, x, y)
}
pub fn signature(list: &[Screen]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for s in list {
        h.update(s.id.as_bytes());
        for value in [s.x, s.y, s.w, s.h] {
            h.update(&value.to_le_bytes());
        }
    }
    *h.finalize().as_bytes()
}
