<p align="center"><img src="src/ui/mark.svg" width="76" alt=""></p>

# Nodavo

One mouse and keyboard for a Mac and a Windows PC. Put the displays in the same order as on your desk, then cross a shared edge to switch computers. Either machine can drive. No account, relay or screen streaming.

[Русский](README.ru.md) · [Architecture](docs/architecture.md) · [Testing](docs/testing.md) · [Contributing](CONTRIBUTING.md)

**0.2.0-alpha.2** · The current desktop UI is in Russian. Use a trusted private network and two computers you control. Hardware validation of a Mac paired with a PC is still pending. Development installers do not have verified publisher signatures.

![Nodavo with one Mac display and two simulated PC displays](docs/screens.png)

*Desktop UI test with simulated displays, including a portrait monitor.* [Dark theme](docs/dark.png) · [Compact sidebar](docs/compact.png)

Use the bottom selector to follow the system or choose a light or dark appearance on each computer. Search for a display or action with **Cmd+K** on Mac or **Ctrl+K** on Windows. Use the sidebar button beside search to collapse the panel.

## Try it

1. Get a matching pair of alpha builds from [GitHub Releases](https://github.com/greendexd/nodavo/releases) or build locally. On macOS, copy Nodavo to Applications. Run the per-user setup on Windows x64. Neither requires installing a separate service.
2. Open both apps on the same private LAN. Allow local network access. On the Mac, use **Открыть** to grant Nodavo Accessibility access. If needed, quit and reopen after granting permission. Allow the Windows app through the firewall on **private networks only**.
3. Choose **Связать** on one machine. If discovery is blocked, use **По IP** with the address under **Настройки** on the other machine. Compare all eight digits in person before confirming on both screens.
4. Click **Определить** to flash the screen numbers. Drag the rectangles to place each monitor. Connected edges switch focus. The keyboard follows the pointer. Release keys and mouse buttons before crossing.
5. Press **Ctrl + Alt + Esc** (Control + Option + Escape on Mac) on the controlling keyboard to return locally. Clicking or typing on the receiving machine also cancels remote control. Use **Приостановить** to disconnect. Closing the window keeps Nodavo in the menu bar or tray.

**Switch the Windows layout from a Mac.** With the pointer on Windows, tap and release Globe (Fn) by itself. Nodavo sends Win + Space to cycle through installed Windows keyboard layouts. Set **Адаптировать сочетания** the same way on both devices (on by default). With adaptation enabled on the PC, Control + Space on the Mac also works.

## Updates

Install alpha.2 manually on both machines once. Packaged builds check GitHub shortly after launch and then every six hours. The app downloads a newer signed release in the background and installs it on **Выйти** when idle. Closing the window only hides it. While controlling another device, pairing or transferring files, finish first. **Настройки → Обновления** lets you disable automatic updates, check manually or restart to install now. Local sharing works offline. See [release checks](docs/testing.md#updater-release-checks).

## Scope

| Area | Available in the alpha | Limits |
| --- | --- | --- |
| Displays | Automatic enumeration, scale, orientation through display bounds, partial edges, individual placement, saved layout and hot-plug refresh | One Mac and one PC. Up to 16 displays per device. The map does not change the OS display settings |
| Input | Native event capture and injection, acknowledged handoff, movement, five buttons, two-axis scrolling and 117 key mappings | Destination layout and IME apply. Hardware Fn layers, protected input, games, UAC and elevated windows can differ or reject input |
| Clipboard | New text, HTML, RTF and PNG copies in both directions, searchable in-memory history and recopy | 16 MiB encoded per item, 16 MP images, 30 entries or 32 MiB. No arbitrary app-private formats. Copied passwords can sync |
| Files | Offer a single file from a picker or the file clipboard, explicit receive and save, BLAKE3 verification, cancellation | Under 2 GiB, local destination supporting hard links. No folder sync, drop-through dragging, overwrite or resume |
| Pairing | LAN discovery, manual IPv4, Noise XX, visual code and pinned reconnect | Private IPv4 only. Both devices are trusted to control each other. Forget on both to reset |

## Develop

Use stable Rust 1.96+ and Node.js 22.12+ (24 recommended) with npm. Node is a development tool. The app uses Rust and Tauri 2 with the system WebView. Use macOS 14.5+ or Windows 10/11 x64 with WebView2. Install Xcode Command Line Tools on macOS or Visual Studio C++ Build Tools with the Windows SDK on Windows. Use the MSVC toolchain on Windows.

```sh
npm ci
npx playwright install chromium
npm test
npm start
```

Create the DMG with `bash scripts/package-mac.sh` or the Windows installer with `npm run pack -- --bundles nsis`. See [testing](docs/testing.md) for outputs, the desktop smoke test and Intel Mac builds.

## Privacy and contributions

Clipboard sharing is enabled for new copies after pairing when both endpoints allow it. Disable **Общий буфер** before copying sensitive content. See [security](SECURITY.md) for trust boundaries and reporting. Contributions are welcome under [Apache-2.0](LICENSE). [Third-party notices](THIRD_PARTY.md).
