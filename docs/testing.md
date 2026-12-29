# Verification

## Local checks

Install the [build requirements](../README.md#develop) and run

```sh
npm ci
npx playwright install chromium
npm test
cargo fmt --check --manifest-path src-tauri/Cargo.toml
```

Use `npx playwright install webkit` and `ND_BROWSER=webkit npm run test:ui` for a second browser engine. The fixture uses simulated displays. The Rust suite uses isolated loopback sockets for Noise and simulated input drivers. No hardware interaction is needed to run these tests.

On Mac, run `bash scripts/package-mac.sh`. For Intel on Apple silicon install the target with `rustup target add x86_64-apple-darwin` then run `bash scripts/package-mac.sh x86_64`. Disk images go to `dist/`. The native architecture build runs the packaged smoke test. Without an Apple signing identity the local bundle has an ad hoc signature.

On Windows x64 run `npm run pack -- --bundles nsis`. Install the generated setup file from `src-tauri/target/release/bundle/nsis/` and run `python scripts/smoke.py "$env:LOCALAPPDATA\Nodavo\nodavo.exe"` in PowerShell.

The smoke test launches the packaged app offline and waits for a display rectangle rendered using a Rust snapshot and the host monitor inventory. It starts no network listener, pairing, clipboard synchronization or input hook.

## CPU and loopback measurements

Run `cargo test --manifest-path src-tauri/Cargo.toml --release --locked --features custom-protocol -- --ignored --nocapture --test-threads=1`. One test drives a million synthetic pointer samples through movement, encoding, decoding and a simulated driver. The other collects 5,000 round trips over the actual encrypted transport on localhost after warming up. Neither result measures delay between a real keyboard and the other computer’s screen. Record hardware, power mode and idle load when comparing runs.

## Physical acceptance matrix

Use two test accounts on a private network. Have a physical keyboard available on each device. Run each direction independently. Record OS builds, input hardware, scaling, result and recovery without recording keys or clipboard payloads.

- [ ] Fresh install, clean launch, private firewall prompt, denied then granted macOS Accessibility, discovery and manual IP.
- [ ] Reject a mismatched code, pair correctly, reboot, reconnect after DHCP changes, forget and re-pair.
- [ ] Test a laptop and two PC displays at 100%, 125%, 150% and 200%, including negative origins, stacking, portrait orientation and partial seams. Identify numbers on both sides, swap positions and hot-unplug a display.
- [ ] Move across each seam 100 times at low and high speed. Confirm one active pointer, no local clicks while away, no immediate bounce and no loss of focus at corners.
- [ ] Test left and right modifiers, Shift selection, Cmd/Ctrl shortcuts, AltGr, Ukrainian and English layouts, key repeat, navigation, F keys, keypad, media keys, trackpad scroll and side buttons. Check release after an interrupted drag.
- [ ] During active control press the emergency chord, use the receiving mouse, disconnect Wi-Fi, suspend, lock, quit and force quit in separate runs. Verify local control and release of held inputs on both devices. Check elevated and protected windows fail safely.
- [ ] Check history, recopy, rich text, emoji and images from multiple applications. Confirm privacy hints and clipboard disablement. Test cancellation, existing paths, loss during a transfer and unsupported file systems.
- [ ] Test a congested network while moving and typing. Record p50/p95/p99 latency with a camera or synthetic timing fixture. Check idle CPU, power use, cold start and a full working day.
- [ ] Validate signing and notarization, fresh installation, update and uninstall before recommending the app for everyday use.

Passing automated tests does not complete these checks.

## Updater release checks

1. Bump the npm, Cargo and Tauri versions together. Build both Mac architectures on one Mac with the packaging script. Put the tested Windows installer from the same commit in `dist/Nodavo-Windows-x64-Setup.exe`. Check the versions and build provenance before signing.
2. Run `python3 scripts/sign-updates.py` on that Mac. The key and its .pub must be outside the checkout. Set `TAURI_SIGNING_PRIVATE_KEY_PATH` or use the default `~/.tauri/nodavo.key`. Keep a secure backup. The script generates signed archives, a feed and checksums, validates all three packages with Tauri and exercises the macOS bundle swap in temporary directories.
3. Publish the files listed in `dist/SHA256SUMS.txt` plus that checksum file under the matching GitHub release tag. Verify public downloads before copying `dist/latest.json` and `dist/SHA256SUMS.txt` into `updates/` on main. The Windows update workflow installs alpha.1, runs the new installer in passive update mode, and launches the upgraded app. Only advance this feed to a newer version.
4. Run `NODAVO_TEST_LIVE=1 cargo test --locked --manifest-path src-tauri/Cargo.toml --features release-tests validate_release -- --nocapture`. This checks the public feed and compares downloads with local bytes. It never launches the Windows installer.
5. On real devices, confirm the app stays active during a file transfer or remote input, installs on a normal idle quit, and supports manual restart with automatic checks disabled. Check that pairing and settings survive. Verify that Globe on a Mac cycles installed Windows layouts once per tap and that Fn + F1 does not change the layout.
