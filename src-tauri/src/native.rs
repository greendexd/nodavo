//! Platform ABI. The native thread wakes the engine on the first queued event.
//! The wake is nonblocking and never calls a window or network API.
use crate::{OS, layout::Screen};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::sync::OnceLock;

#[repr(C)]
#[derive(Default, Copy, Clone, Debug)]
pub struct Event {
    pub kind: i32,
    pub a: i32,
    pub b: i32,
    pub dx: i32,
    pub dy: i32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct NativeScreen {
    id: i32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    pw: i32,
    ph: i32,
    scale: i32,
    primary: i32,
    name: [u8; 256],
}
unsafe extern "C" {
    fn nd_signal(cb: extern "C" fn());
    fn nd_start();
    fn nd_stop();
    fn nd_ready() -> i32;
    fn nd_mode(mode: i32) -> i32;
    fn nd_poll(out: *mut Event) -> i32;
    fn nd_post(k: i32, a: i32, b: i32) -> i32;
    fn nd_warp(x: i32, y: i32);
    fn nd_permission(prompt: i32) -> i32;
    fn nd_unlocked() -> i32;
    fn nd_displays(out: *mut NativeScreen) -> i32;
    fn nd_clip_seq() -> i32;
    fn nd_clip_private() -> i32;
    fn nd_clip_file(out: *mut u8, size: i32) -> i32;
}
static WAKE: OnceLock<Sender<()>> = OnceLock::new();
extern "C" fn signal() {
    if let Some(tx) = WAKE.get() {
        let _ = tx.try_send(());
    }
}
pub fn wakeups() -> Receiver<()> {
    let (tx, rx) = bounded(1);
    let _ = WAKE.set(tx);
    // SAFETY: callback is static, never blocks or unwinds, and outlives the native thread.
    unsafe { nd_signal(signal) };
    rx
}
// All control calls are serialized by the session owner. nd_stop joins the hook thread.
pub fn start() {
    unsafe { nd_start() }
}
pub fn stop() {
    unsafe { nd_stop() }
}
pub fn ready() -> bool {
    unsafe { nd_ready() != 0 }
}
pub fn permission(prompt: bool) -> bool {
    unsafe { nd_permission(prompt.into()) != 0 }
}
pub fn unlocked() -> bool {
    unsafe { nd_unlocked() != 0 }
}
pub fn seq() -> i32 {
    unsafe { nd_clip_seq() }
}
pub fn sensitive() -> bool {
    unsafe { nd_clip_private() != 0 }
}
pub fn copied_file() -> Option<std::path::PathBuf> {
    let mut buf = vec![0; 131072];
    // SAFETY: buffer is writable for the supplied capacity. Only a single local URL is accepted.
    if unsafe { nd_clip_file(buf.as_mut_ptr(), buf.len() as i32) } == 0 {
        return None;
    }
    Some(
        std::str::from_utf8(&buf[..buf.iter().position(|b| *b == 0)?])
            .ok()?
            .into(),
    )
}
pub fn drain(buf: &mut [Event; 1024]) -> usize {
    // SAFETY: the ABI queue is statically bounded to 1024 repr(C) events.
    unsafe { nd_poll(buf.as_mut_ptr()).clamp(0, 1024) as usize }
}
pub trait Driver {
    fn mode(&mut self, next: i32) -> bool;
    fn post(&mut self, kind: i32, a: i32, b: i32) -> bool;
    fn warp(&mut self, x: i32, y: i32);
}
pub struct Desktop;
impl Driver for Desktop {
    fn mode(&mut self, next: i32) -> bool {
        unsafe { nd_mode(next) != 0 }
    }
    fn post(&mut self, k: i32, a: i32, b: i32) -> bool {
        unsafe { nd_post(k, a, b) != 0 }
    }
    fn warp(&mut self, x: i32, y: i32) {
        unsafe { nd_warp(x, y) }
    }
}
pub fn displays() -> Vec<Screen> {
    // SAFETY: repr(C) struct is all integers, all-zero is valid. Both adapters cap output at 16.
    let mut out: [NativeScreen; 16] = unsafe { std::mem::zeroed() };
    let n = unsafe { nd_displays(out.as_mut_ptr()) }.clamp(0, 16) as usize;
    out[..n]
        .iter()
        .filter(|v| v.w > 0 && v.h > 0)
        .map(|v| {
            let label = String::from_utf8_lossy(
                &v.name[..v.name.iter().position(|b| *b == 0).unwrap_or(256)],
            )
            .to_string();
            let scale = if OS == "mac" {
                1.0
            } else {
                f64::from(v.scale.max(500)) / 1000.0
            };
            let dip = |a: i32| (f64::from(a) / scale).round() as i32;
            Screen {
                id: format!("{OS}:{}", v.id),
                os: OS.into(),
                label: if label.is_empty() {
                    "Дисплей".into()
                } else {
                    label
                },
                primary: v.primary != 0,
                nx: v.x,
                ny: v.y,
                nw: v.w,
                nh: v.h,
                pw: v.pw,
                ph: v.ph,
                x: dip(v.x),
                y: dip(v.y),
                w: dip(v.w),
                h: dip(v.h),
            }
        })
        .collect()
}
