# Verification

## Local checks

```sh
npm ci
npm test
npm run native
npx playwright install chromium
npm run test:desktop
npm run pack
```

The protocol suite uses real loopback TLS sockets with ephemeral certificates and simulated desktop input. It exercises first pairing, pin mismatch, reconnect and oversized frames. Other tests cover display geometry, DPI, held buttons, stale messages, simultaneous handoffs, clipboard echo prevention and transactional file delivery. The browser check exercises placement, settings, search, pairing and manual IP entry. Desktop smoke mode starts the real window and loads the native library using a temporary profile without starting discovery, opening a listener or installing hooks.

On macOS, build for Apple silicon with `npm run pack -- darwin arm64` or Intel with `npm run pack -- darwin x64`. Running `npm run native` restores the development binary for the host architecture. Use `npm run pack -- win32 x64` on Windows with the Visual Studio x64 developer shell and NSIS, or on Mac with Zig and NSIS. The cross-build uses Zig cc with x86_64-windows-gnu. The environment variable ZIG can point to a specific binary. Run target builds sequentially in a checkout.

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
