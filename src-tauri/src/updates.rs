//! GitHub checks run outside the input loop. Only the session owner may start
//! installation, after checking focus and transfers and stopping native hooks.
use crate::session::Command;
use crossbeam_channel::Sender;
use serde::Serialize;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tauri::AppHandle;
use tauri_plugin_updater::{Update, UpdaterExt};

#[derive(Serialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    Idle,
    Checking,
    Downloading,
    Latest,
    Ready,
    Installing,
    Failed,
}

pub enum Progress {
    Downloading,
    Ready(Box<(Update, Vec<u8>)>),
    Latest,
    Failed,
}

pub struct Updates {
    pub phase: Phase,
    package: Option<Box<(Update, Vec<u8>)>>,
    next: Instant,
    commands: Sender<Command>,
    on_quit: Arc<AtomicBool>,
}

fn package_url(version: &str) -> String {
    let name = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "Nodavo-Windows-x64-Setup.exe",
        ("macos", "aarch64") => "Nodavo-macOS-arm64.app.tar.gz",
        ("macos", "x86_64") => "Nodavo-macOS-x86_64.app.tar.gz",
        _ => return String::new(),
    };
    format!("https://github.com/greendexd/nodavo/releases/download/v{version}/{name}")
}

async fn fetch(
    app: AppHandle,
    commands: &Sender<Command>,
) -> tauri_plugin_updater::Result<Progress> {
    let updater = app
        .updater_builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    let Some(mut update) = updater.check().await? else {
        return Ok(Progress::Latest);
    };
    if update.download_url.as_str() != package_url(&update.version) {
        return Ok(Progress::Failed);
    }
    let _ = commands.send(Command::Update(Progress::Downloading));
    update.timeout = Some(Duration::from_secs(180));
    // Tauri verifies the package and its signed version both here and at install.
    let bytes = update.download(|_, _| {}, || {}).await?;
    Ok(Progress::Ready(Box::new((update, bytes))))
}

impl Updates {
    pub fn new(commands: Sender<Command>, on_quit: Arc<AtomicBool>) -> Self {
        Self {
            phase: Phase::Idle,
            package: None,
            next: Instant::now() + Duration::from_secs(10),
            commands,
            on_quit,
        }
    }

    pub fn version(&self) -> Option<&str> {
        self.package.as_ref().map(|p| p.0.version.as_str())
    }

    pub fn schedule(&mut self, auto: bool) {
        self.on_quit
            .store(auto && self.phase == Phase::Ready, Ordering::Release);
    }

    pub fn due(&self) -> bool {
        Instant::now() >= self.next && self.can_check()
    }

    fn can_check(&self) -> bool {
        matches!(self.phase, Phase::Idle | Phase::Latest | Phase::Failed)
    }

    pub fn check(&mut self, app: AppHandle) {
        if !self.can_check() {
            return;
        }
        self.phase = Phase::Checking;
        let commands = self.commands.clone();
        tauri::async_runtime::spawn(async move {
            let result = fetch(app, &commands).await.unwrap_or(Progress::Failed);
            let _ = commands.send(Command::Update(result));
        });
    }

    pub fn progress(&mut self, result: Progress, auto: bool) {
        self.phase = match result {
            Progress::Downloading => Phase::Downloading,
            Progress::Ready(pair) => {
                self.package = Some(pair);
                Phase::Ready
            }
            Progress::Latest => Phase::Latest,
            Progress::Failed => Phase::Failed,
        };
        let hours = if self.phase == Phase::Failed { 1 } else { 6 };
        self.next = Instant::now() + Duration::from_secs(3600 * hours);
        self.schedule(auto);
    }

    pub fn install(&mut self, app: AppHandle, quitting: bool) {
        let Some(pair) = self.package.take() else {
            return;
        };
        self.phase = Phase::Installing;
        self.schedule(false);
        let commands = self.commands.clone();
        std::thread::spawn(move || {
            let (update, bytes) = *pair;
            // The Windows plugin launches NSIS and exits the process itself.
            let installed = update.restart_after_install(!quitting).install(bytes);
            if quitting {
                app.exit(0);
            } else if installed.is_ok() {
                app.restart();
            } else {
                let _ = commands.send(Command::Update(Progress::Failed));
            }
        });
    }
}

// Never let a bare development executable replace its containing directory.
pub fn supported() -> bool {
    if !cfg!(feature = "custom-protocol") || package_url("0").is_empty() {
        return false;
    }
    #[cfg(target_os = "macos")]
    return std::env::current_exe().is_ok_and(|exe| {
        exe.parent().is_some_and(|dir| {
            dir.ends_with("Contents/MacOS")
                && dir
                    .ancestors()
                    .nth(2)
                    .is_some_and(|app| app.extension().is_some_and(|ext| ext == "app"))
        })
    });
    #[cfg(not(target_os = "macos"))]
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_install_verified_updates_on_opted_in_exit() {
        let flag = Arc::new(AtomicBool::new(false));
        let (tx, _) = crossbeam_channel::bounded(1);
        let mut updates = Updates::new(tx, flag.clone());
        assert!(!updates.due());
        updates.next = Instant::now();
        assert!(updates.due());
        for phase in [
            Phase::Checking,
            Phase::Downloading,
            Phase::Installing,
            Phase::Ready,
        ] {
            updates.phase = phase;
            updates.schedule(true);
            assert!(!updates.due());
            assert_eq!(flag.load(Ordering::Acquire), phase == Phase::Ready);
        }
        updates.schedule(false);
        assert!(!flag.load(Ordering::Acquire));
        updates.progress(Progress::Failed, true);
        assert!(updates.can_check());
        assert!(!updates.due());
        assert!(!flag.load(Ordering::Acquire));
    }

    // Run against the exact release files before publishing. The optional live
    // pass exercises GitHub redirects and TLS after publishing the feed.
    #[cfg(feature = "release-tests")]
    #[test]
    fn validate_release() {
        use std::{fs, path::Path};
        use tauri::test::{mock_builder, mock_context, noop_assets};
        let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../dist");
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(dist.join("latest.json")).unwrap()).unwrap();
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(config["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(config["plugins"]["updater"]["requireSignedVersion"], true);
        assert_eq!(manifest["version"], config["version"]);
        let mut ctx = mock_context(noop_assets());
        ctx.config_mut().plugins = serde_json::from_value(config["plugins"].clone()).unwrap();
        ctx.package_info_mut().version = "0.0.0".parse().unwrap();
        let app = mock_builder()
            .plugin(tauri_plugin_updater::Builder::new().build())
            .build(ctx)
            .unwrap();
        let live = std::env::var_os("NODAVO_TEST_LIVE").is_some();
        for target in ["darwin-aarch64", "darwin-x86_64", "windows-x86_64"] {
            let temp = tempfile::tempdir().unwrap();
            let bundle = temp.path().join("Nodavo.app");
            let exe = bundle.join("Contents/MacOS/nodavo");
            fs::create_dir_all(exe.parent().unwrap()).unwrap();
            fs::write(&exe, b"previous version").unwrap();
            let updater = app
                .updater_builder()
                .executable_path(&exe)
                .target(target)
                .timeout(Duration::from_secs(60))
                .build()
                .unwrap();
            let release = updater.restore_update(manifest.clone()).unwrap().unwrap();
            let name = release
                .download_url
                .path_segments()
                .unwrap()
                .next_back()
                .unwrap();
            let bytes = fs::read(dist.join(name)).unwrap();
            release.verify(&bytes).unwrap();
            if live {
                tauri::async_runtime::block_on(async {
                    let mut remote = updater.check().await.unwrap().unwrap();
                    assert_eq!(remote.raw_json, manifest);
                    remote.timeout = Some(Duration::from_secs(120));
                    let payload = remote.download(|_, _| {}, || {}).await.unwrap();
                    assert!(payload == bytes);
                });
            }
            if Some(target) == tauri_plugin_updater::target().as_deref() {
                assert_eq!(release.download_url.as_str(), package_url(&release.version));
            }
            #[cfg(target_os = "macos")]
            if target.starts_with("darwin-") {
                // Exercise the real plugin's update swap on a disposable bundle.
                release.install(bytes).unwrap();
                assert!(
                    std::process::Command::new("codesign")
                        .args(["--verify", "--strict", "--deep"])
                        .arg(&bundle)
                        .status()
                        .unwrap()
                        .success()
                );
                assert!(fs::metadata(&exe).unwrap().len() > 1024);
            }
            println!("Verified {target} {name} (live: {live})");
        }
    }
}
