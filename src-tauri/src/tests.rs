//! Exercises the same state machine as the desktop without installing system hooks.
use super::{
    input::{Focus, Input, Mode},
    layout::{self, Point, Screen},
    native::{Driver, Event},
};
#[derive(Default)]
struct Sim {
    mode: i32,
    posts: Vec<(i32, i32, i32)>,
    warp: Option<(i32, i32)>,
    reject: bool,
}
impl Driver for Sim {
    fn mode(&mut self, n: i32) -> bool {
        if self.reject && n != 0 {
            return false;
        }
        self.mode = n;
        true
    }
    fn post(&mut self, k: i32, a: i32, b: i32) -> bool {
        self.posts.push((k, a, b));
        !self.reject
    }
    fn warp(&mut self, x: i32, y: i32) {
        self.warp = Some((x, y))
    }
}
fn desktop() -> Vec<Screen> {
    let mac = Screen {
        id: "mac:1".into(),
        os: "mac".into(),
        primary: true,
        pw: 3024,
        ph: 1964,
        nw: 1512,
        nh: 982,
        w: 1512,
        h: 982,
        ..Default::default()
    };
    let pc = Screen {
        id: "win:1".into(),
        os: "win".into(),
        primary: true,
        pw: 2560,
        ph: 1440,
        nw: 2560,
        nh: 1440,
        w: 1280,
        h: 720,
        ..Default::default()
    };
    let portrait = Screen {
        id: "win:2".into(),
        os: "win".into(),
        pw: 1080,
        ph: 1920,
        nw: 1080,
        nh: 1920,
        w: 1080,
        h: 1920,
        x: 1280,
        nx: 2560,
        ..Default::default()
    };
    layout::arrange(&[portrait, mac, pc], &[])
}
fn machine(os: &'static str) -> Focus<Sim> {
    let mut f = Focus::new(os, Sim::default());
    f.screens = desktop();
    f.armed = true;
    f
}
fn event(kind: i32, a: i32, b: i32) -> Event {
    Event {
        kind,
        a,
        b,
        ..Default::default()
    }
}
fn edge(mac: bool) -> Event {
    Event {
        dx: if mac { 1 } else { -1 },
        ..event(1, if mac { 1511 } else { 0 }, if mac { 250 } else { 500 })
    }
}
fn start(source: &mut Focus<Sim>, target: &mut Focus<Sim>, mac: bool) -> u64 {
    let enter = source.local_event(edge(mac)).unwrap();
    let Input::Enter(token, _) = enter else {
        panic!()
    };
    assert_eq!(source.mode, Mode::Pending);
    assert_eq!(source.driver.mode, 3);
    let ack = target.receive(enter).unwrap();
    assert_eq!(target.driver.mode, 2);
    assert_eq!(ack, Input::Ack(token));
    assert!(source.receive(ack).is_none());
    assert_eq!(source.driver.mode, 1);
    token
}
#[test]
fn focus_crosses_in_both_directions_and_releases() {
    for mac in [true, false] {
        let (mut a, mut b) = if mac {
            (machine("mac"), machine("win"))
        } else {
            (machine("win"), machine("mac"))
        };
        let token = start(&mut a, &mut b, mac);
        assert_eq!(
            b.driver.posts[0],
            if mac { (2, 2, 500) } else { (2, 1510, 250) }
        );
        let (src, dst) = if mac { (55, 29) } else { (29, 55) };
        for pressed in [1, 0] {
            let msg = a.local_event(event(5, src, pressed)).unwrap();
            assert!(b.receive(msg).is_none());
            assert_eq!(b.driver.posts.last(), Some(&(5, dst, pressed)));
        }
        let back = a
            .local_event(event(2, if mac { -10 } else { 10 }, 0))
            .unwrap();
        assert_eq!(back, Input::Release(token));
        b.receive(back);
        assert_eq!((a.driver.mode, b.driver.mode), (0, 0));
        assert!(a.driver.warp.is_some());
        assert!(a.local_event(edge(mac)).is_none());
        assert!(a.local_event(event(5, src, 1)).is_none());
    }
}
#[test]
fn drag_stays_on_peer_until_button_up() {
    let (mut a, mut b) = (machine("mac"), machine("win"));
    let t = start(&mut a, &mut b, true);
    for e in [
        event(3, 0, 1),
        event(2, 1400, 0),
        event(2, -1450, 0),
        event(2, -25, 0),
        event(3, 0, 0),
    ] {
        let m = a.local_event(e).unwrap();
        b.receive(m);
        assert_eq!(a.mode, Mode::Source);
    }
    assert_eq!(b.driver.posts[2], (2, 2681, 250));
    assert_eq!(a.local_event(event(2, -10, 0)), Some(Input::Release(t)));
}
#[test]
fn emergency_and_target_override_release_exclusive_mode() {
    for target in [false, true] {
        let (mut a, mut b) = (machine("win"), machine("mac"));
        let t = start(&mut a, &mut b, false);
        let (s, r) = if target {
            (&mut b, &mut a)
        } else {
            (&mut a, &mut b)
        };
        let cancel = s.local_event(event(6, 0, 0)).unwrap();
        assert_eq!(cancel, Input::Release(t));
        r.receive(cancel);
        assert_eq!((a.mode, b.mode), (Mode::Idle, Mode::Idle));
    }
}
#[test]
fn concurrent_crossings_resolve_to_one_source() {
    let (mut a, mut b) = (machine("mac"), machine("win"));
    let ma = a.local_event(edge(true)).unwrap();
    let mb = b.local_event(edge(false)).unwrap();
    let reject = a.receive(mb).unwrap();
    let ack = b.receive(ma).unwrap();
    b.receive(reject);
    a.receive(ack);
    assert_eq!((a.mode, b.mode), (Mode::Source, Mode::Target));
}
#[test]
fn reject_bad_positions_stale_packets_and_unavailable_drivers() {
    let (mut a, mut b) = (machine("mac"), machine("win"));
    let t = start(&mut a, &mut b, true);
    b.receive(Input::Event(t.wrapping_add(1), 5, 55, 1));
    assert_eq!(b.driver.posts.len(), 1);
    let bad = Point {
        i: 1,
        x: f64::NAN,
        y: 0.,
    };
    assert_eq!(b.receive(Input::Position(t, bad)), Some(Input::Release(t)));
    assert_eq!(b.driver.mode, 0);
    assert_eq!(b.receive(Input::Enter(1, bad)), Some(Input::Release(1)));
    b.driver.reject = true;
    assert_eq!(
        b.receive(Input::Enter(
            1,
            Point {
                i: 1,
                x: 1515.,
                y: 50.
            }
        )),
        Some(Input::Release(1))
    );
    assert_eq!(b.mode, Mode::Idle);
}
#[test]
fn layout_requires_a_shared_edge_and_preserves_monitor_order() {
    let screens = desktop();
    assert!(layout::valid(&screens));
    let mut swapped = screens.clone();
    swapped.reverse();
    let mut p = layout::positions(&screens);
    let restored = layout::restore(&swapped, &p).unwrap();
    assert_eq!(layout::signature(&restored), layout::signature(&screens));
    for x in [1511, 1513, i32::MAX] {
        p[1].x = x;
        assert!(layout::restore(&screens, &p).is_none());
    }
    let mut a = machine("mac");
    assert!(
        a.local_event(Event {
            b: 800,
            ..edge(true)
        })
        .is_none()
    );
    let mut stacked = screens[..2].to_vec();
    stacked[1].x = 0;
    stacked[1].y = -720;
    stacked[1].nx = -2560;
    assert!(layout::valid(&stacked));
    let p = layout::advance(
        &stacked,
        Point {
            i: 0,
            x: 24.,
            y: 2.,
        },
        0.,
        -7.,
    );
    assert_eq!(stacked[1].native(p), (-2512, 1430));
}
#[test]
fn pending_timeout_does_not_grab_local_input() {
    let mut a = machine("mac");
    let Some(Input::Enter(t, _)) = a.local_event(edge(true)) else {
        panic!()
    };
    std::thread::sleep(std::time::Duration::from_millis(470));
    assert_eq!(a.tick(), Some(Input::Release(t)));
    a.receive(Input::Ack(t));
    assert_eq!(a.driver.mode, 0);
}
#[test]
#[ignore = "local throughput measurement, not a latency assertion"]
fn measure_pointer_path() {
    use std::hint::black_box;
    let (mut a, mut b) = (machine("mac"), machine("win"));
    start(&mut a, &mut b, true);
    let now = std::time::Instant::now();
    let mut buffer = [0u8; 128];
    let count = 1_000_000;
    for i in 0..count {
        let msg = a
            .local_event(black_box(event(2, if i % 2 == 0 { 1 } else { -1 }, 0)))
            .unwrap();
        let frame = postcard::to_slice(&msg, &mut buffer).unwrap();
        let decoded = postcard::from_bytes(black_box(frame)).unwrap();
        black_box(b.receive(decoded));
        black_box(&b.driver.posts);
        b.driver.posts.clear();
    }
    println!(
        "{count} synthetic movement events, layout + encode + decode + mock injection in {:?}",
        now.elapsed()
    );
}

#[test]
fn turning_back_before_ack_keeps_input_local() {
    for local in [true, false] {
        let mut a = machine("mac");
        let Some(Input::Enter(t, _)) = a.local_event(edge(true)) else {
            panic!()
        };
        let interrupt = if local {
            event(6, 0, 0)
        } else {
            event(1, 1490, 250)
        };
        assert_eq!(a.local_event(interrupt), Some(Input::Release(t)));
        a.receive(Input::Ack(t));
        assert_eq!(a.driver.mode, 0);
        assert_eq!(a.mode, Mode::Idle);
    }
}

#[test]
fn globe_tap_cycles_windows_layout_once_on_release() {
    for shortcuts in [true, false] {
        let (mut mac, mut pc) = (machine("mac"), machine("win"));
        mac.shortcuts = shortcuts;
        pc.shortcuts = shortcuts;
        assert_eq!(mac.dispatch(event(5, 63, 1)).count(), 0);
        start(&mut mac, &mut pc, true);
        assert_eq!(mac.dispatch(event(5, 63, 0)).count(), 0);
        for _ in 0..2 {
            assert_eq!(mac.dispatch(event(5, 63, 1)).count(), 0);
        }
        for key in mac.dispatch(event(5, 63, 0)) {
            assert_eq!(pc.receive(key), None);
        }
        assert_eq!(mac.dispatch(event(5, 63, 0)).count(), 0);
        assert_eq!(
            pc.driver.posts[1..],
            [(5, 347, 1), (5, 57, 1), (5, 57, 0), (5, 347, 0)]
        );
    }
}

#[test]
fn globe_is_not_a_tap_during_chords_or_after_a_release() {
    let (mut mac, mut pc) = (machine("mac"), machine("win"));
    start(&mut mac, &mut pc, true);
    for (kind, code) in [(5, 122), (5, 256), (5, 400), (5, 56), (3, 0), (4, 1)] {
        for e in [
            event(5, 63, 1),
            event(kind, code, 1),
            event(kind, code, 0),
            event(5, 63, 1),
        ] {
            assert!(mac.dispatch(e).count() <= 1);
        }
        assert_eq!(mac.dispatch(event(5, 63, 0)).count(), 0);
    }
    for e in [
        event(5, 56, 1),
        event(5, 63, 1),
        event(5, 56, 0),
        event(5, 63, 0),
        event(5, 63, 1),
        event(6, 0, 0),
        event(5, 63, 0),
    ] {
        assert!(mac.dispatch(e).count() <= 1);
    }
    assert_eq!(mac.mode, Mode::Idle);
    let (mut mac, mut pc) = (machine("mac"), machine("win"));
    start(&mut pc, &mut mac, false);
    for key in pc.dispatch(event(5, 63, 1)) {
        mac.receive(key);
    }
    assert_eq!(mac.driver.posts.last(), Some(&(5, 96, 1))); // Windows F5
}
