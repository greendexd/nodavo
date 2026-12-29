"""Prepare an already built release on macOS. The signing key stays outside Git."""
from datetime import datetime, timezone
from pathlib import Path
from subprocess import run
import hashlib
import json
import os
import platform

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
config = json.loads((ROOT / "src-tauri/tauri.conf.json").read_text())
version = config["version"]
key = Path(os.environ.get("TAURI_SIGNING_PRIVATE_KEY_PATH", "~/.tauri/nodavo.key")).expanduser()
if not key.is_file() or Path(str(key) + ".pub").read_text().strip() != config["plugins"]["updater"]["pubkey"]:
    raise SystemExit("Expected the private key and matching .pub for the embedded updater key")
if key.stat().st_mode & 0o077:
    raise SystemExit("Restrict the private key to its owner first")
packages = {"windows-x86_64": DIST / "Nodavo-Windows-x64-Setup.exe"}
assets = []
for arch, target in [("arm64", "aarch64"), ("x86_64", "x86_64")]:
    out = ROOT / "src-tauri/target"
    if arch != platform.machine():
        out /= f"{target}-apple-darwin"
    bundle = out / "release/bundle/macos"
    app = bundle / "Nodavo.app"
    run(["codesign", "--verify", "--deep", "--strict", app], check=True)
    run(["lipo", app / "Contents/MacOS/nodavo", "-verify_arch", arch], check=True)
    package = DIST / f"Nodavo-macOS-{arch}.app.tar.gz"
    run(["tar", "-czf", package, "-C", bundle, app.name], check=True,
        env={**os.environ, "COPYFILE_DISABLE": "1"})
    packages[f"darwin-{target}"] = package
    assets.append(DIST / f"Nodavo-macOS-{arch}.dmg")

manifest = {
    "version": version,
    "pub_date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "platforms": {},
}
for target, package in packages.items():
    run([ROOT / "node_modules/.bin/tauri", "signer", "sign", "-f", key,
         "--app-version", version, package], check=True, cwd=ROOT,
        env={**os.environ, "TAURI_SIGNING_PRIVATE_KEY_PASSWORD": os.environ.get("TAURI_SIGNING_PRIVATE_KEY_PASSWORD", "")})
    signature = Path(str(package) + ".sig")
    manifest["platforms"][target] = {
        "signature": signature.read_text().strip(),
        "url": f"https://github.com/greendexd/nodavo/releases/download/v{version}/{package.name}",
    }
    assets.extend([package, signature])

feed = DIST / "latest.json"
feed.write_text(json.dumps(manifest, indent=2) + "\n")
assets.append(feed)
(DIST / "SHA256SUMS.txt").write_text("".join(
    f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(assets)
))
run(["cargo", "test", "--locked", "--features", "release-tests", "validate_release",
     "--", "--nocapture"], check=True, cwd=ROOT / "src-tauri")
