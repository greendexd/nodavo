#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![recursion_limit = "512"]
mod input;
mod keys;
mod layout;
mod native;
mod net;
mod session;
mod share;
mod updates;
use crossbeam_channel::{Receiver, Sender, bounded};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use session::Command;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use tauri::{
    AppHandle, Manager, WebviewUrl, WebviewWindowBuilder,
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
};
const OS: &str = if cfg!(target_os = "macos") {
    "mac"
} else {
    "win"
};
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PeerInfo {
    label: String,
    os: String,
}
struct Bridge {
    tx: Sender<Command>,
    view: Arc<Mutex<Value>>,
    done: Receiver<()>,
    smoke: bool,
    update_on_quit: Arc<AtomicBool>,
}
fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}
fn identify(app: &AppHandle, screens: &[layout::Screen]) {
    let mut windows = vec![];
    for (i, s) in screens.iter().enumerate().filter(|(_, s)| s.os == OS) {
        let label = format!("number-{i}");
        if app.get_webview_window(&label).is_some() {
            continue;
        }
        let Ok(win) = WebviewWindowBuilder::new(app, &label, WebviewUrl::App("number.html".into()))
            .initialization_script(format!("window.ndNumber={}", i + 1))
            .inner_size(128., 104.)
            .decorations(false)
            .visible(false)
            .focused(false)
            .focusable(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .build()
        else {
            continue;
        };
        let scale = if OS == "mac" {
            1.
        } else {
            s.nw as f64 / s.w as f64
        };
        let x = s.nx + s.nw / 2 - (64. * scale) as i32;
        let y = s.ny + s.nh / 2 - (52. * scale) as i32;
        if OS == "mac" {
            let _ = win.set_position(tauri::LogicalPosition::new(x, y));
        } else {
            let _ = win.set_position(tauri::PhysicalPosition::new(x, y));
        }
        let _ = win.set_ignore_cursor_events(true);
        let _ = win.show();
        windows.push(win);
    }
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(2200));
        for w in windows {
            let _ = w.close();
        }
    });
}
#[tauri::command]
fn snapshot(window: tauri::WebviewWindow, state: tauri::State<'_, Bridge>) -> Value {
    if window.label() != "main" {
        return Value::Null;
    }
    state.view.lock().unwrap().clone()
}
#[tauri::command]
fn action(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Bridge>,
    name: String,
    arg: Option<Value>,
) -> Result<(), String> {
    if window.label() != "main" || name == "forget-confirmed" {
        return Err("Unavailable".into());
    }
    if name == "rendered" {
        if state.smoke && arg.as_ref().and_then(Value::as_u64).is_some_and(|n| n > 0) {
            let app = window.app_handle().clone();
            thread::spawn(move || {
                if std::fs::write("nodavo-smoke.ok", b"ready").is_ok() {
                    app.exit(0)
                } else {
                    app.exit(2)
                }
            });
        }
        return Ok(());
    }
    let tx = state.tx.clone();
    if name == "forget" {
        thread::spawn(move || {
            let question = "Забыть компьютер и очистить историю обмена? Для подключения потребуется снова сверить код.";
            let reply = rfd::MessageDialog::new()
                .set_title("Nodavo")
                .set_description(question)
                .set_buttons(rfd::MessageButtons::YesNo)
                .show();
            if reply == rfd::MessageDialogResult::Yes {
                let _ = tx.send(Command::User("forget-confirmed".into(), Value::Null));
            }
        });
        return Ok(());
    }
    tx.try_send(Command::User(name, arg.unwrap_or_default()))
        .map_err(|_| "Busy".into())
}
fn tray(app: &tauri::App) -> tauri::Result<()> {
    let item = |id, title| MenuItem::with_id(app, id, title, true, None::<&str>);
    let open = item("show", "Открыть Nodavo")?;
    let release = item("release", "Вернуть управление")?;
    let pause = item("pause", "Пауза / продолжить")?;
    let quit = item("quit", "Выйти")?;
    let menu = Menu::with_items(app, &[&open, &release, &pause, &quit])?;
    #[cfg(target_os = "macos")]
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))?;
    #[cfg(target_os = "windows")]
    let icon = app.default_window_icon().unwrap().clone();
    TrayIconBuilder::new()
        .icon_templated(icon)
        .tooltip("Nodavo")
        .menu(&menu)
        .on_menu_event(|app, e| match e.id.as_ref() {
            "show" => show(app),
            "quit" => app.exit(0),
            id @ ("release" | "pause") => {
                let _ = app
                    .state::<Bridge>()
                    .tx
                    .try_send(Command::User(id.into(), Value::Null));
            }
            _ => {}
        })
        .build(app)?;
    Ok(())
}
fn main() {
    let smoke = std::env::args().any(|a| a == "--smoke");
    let offline = smoke || std::env::args().any(|a| a == "--preview");
    let mut builder = tauri::Builder::default();
    if !offline {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| show(app)));
    }
    builder
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_autostart::Builder::new().build())
        .invoke_handler(tauri::generate_handler![snapshot, action])
        .setup(move |app| {
            let (tx, commands) = bounded(64);
            let (exit, done) = bounded(1);
            let view = Arc::new(Mutex::new(Value::Null));
            let update_on_quit = Arc::new(AtomicBool::new(false));
            app.manage(Bridge {
                tx: tx.clone(),
                update_on_quit: update_on_quit.clone(),
                view: view.clone(),
                done,
                smoke,
            });
            if !offline {
                tray(app)?
            }
            let handle = app.handle().clone();
            thread::spawn(move || {
                session::run(
                    handle,
                    view,
                    commands,
                    offline,
                    updates::Updates::new(tx, update_on_quit),
                );
                let _ = exit.send(());
            });
            show(app.handle());
            Ok(())
        })
        .on_window_event(move |win, event| {
            if !offline
                && win.label() == "main"
                && let tauri::WindowEvent::CloseRequested { api, .. } = event
            {
                api.prevent_close();
                let _ = win.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("Could not initialize Nodavo")
        .run(|app, event| match event {
            // Keep the main event loop running for the installer, including
            // any native macOS authorization prompt. Never intercept restart.
            tauri::RunEvent::ExitRequested { api, code, .. }
                if code.is_none() || code == Some(0) =>
            {
                if let Some(s) = app.try_state::<Bridge>()
                    && s.update_on_quit.swap(false, Ordering::AcqRel)
                    && s.tx.try_send(Command::InstallOnExit).is_ok()
                {
                    api.prevent_exit();
                }
            }
            tauri::RunEvent::Exit => {
                if let Some(s) = app.try_state::<Bridge>() {
                    let _ = s.tx.try_send(Command::Quit);
                    let _ = s.done.recv_timeout(Duration::from_millis(900));
                }
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => show(app),
            _ => {}
        });
}

#[cfg(test)]
mod tests;
