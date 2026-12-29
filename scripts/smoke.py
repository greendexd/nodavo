"""Verify the real, offline, packaged WebView rendered a native monitor."""
from pathlib import Path
import subprocess
import sys
import tempfile

app = Path(sys.argv[1]).resolve(strict=True)
with tempfile.TemporaryDirectory(prefix="nodavo-") as profile:
    subprocess.run([str(app), "--smoke"], cwd=profile, timeout=45, check=True)
    if (Path(profile) / "nodavo-smoke.ok").read_bytes() != b"ready":
        raise RuntimeError("The desktop window did not render a display")
    print("Nodavo WebView, Rust IPC and native display enumeration passed.")
