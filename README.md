<p align="center"><img src="src/ui/mark.svg" width="76" alt=""></p>

# Nodavo

One mouse and keyboard for a Mac and a Windows PC. Put the displays in the same order as on your desk, then cross a shared edge to switch computers. Either machine can drive. No account, relay or screen streaming.

[Русский](README.ru.md) · [Architecture](docs/architecture.md) · [Testing](docs/testing.md) · [Contributing](CONTRIBUTING.md)

**0.1.0 alpha** · The current desktop UI is in Russian. Use a trusted private network and two computers you control. Hardware validation of a Mac paired with a PC is still pending. Development installers do not have verified publisher signatures.

![Nodavo with one Mac display and two simulated PC displays](docs/screens.png)

*Desktop UI test with simulated displays, including a portrait monitor.* [Dark theme](docs/dark.png) · [Compact sidebar](docs/compact.png)

Use the bottom selector to follow the system or choose a light or dark appearance on each computer. Search for a display or action with **Cmd+K** on Mac or **Ctrl+K** on Windows. Use the sidebar button beside search to collapse the panel.

## Try it

1. Get a matching pair of alpha builds from a successful [Desktop workflow](https://github.com/greendexd/nodavo/actions/workflows/desktop.yml) or build locally. On macOS, copy Nodavo to Applications. Run the per-user setup on Windows x64. Neither requires installing a separate service.
2. Open both apps on the same private LAN. Allow local network access. On the Mac, use **Открыть** to grant Nodavo Accessibility access. If needed, quit and reopen after granting permission. Allow the Windows app through the firewall on **private networks only**.
3. Choose **Связать** on one machine. If discovery is blocked, use **По IP** with the address under **Настройки** on the other machine. Compare all eight digits in person before confirming on both screens.
4. Click **Определить** to flash the screen numbers. Drag the rectangles to place each monitor. Connected edges switch focus. The keyboard follows the pointer. Release keys and mouse buttons before crossing.
5. Press **Ctrl + Alt + Esc** (Control + Option + Escape on Mac) on the controlling keyboard to return locally. Clicking or typing on the receiving machine also cancels remote control. Use **Приостановить** to disconnect. Closing the window keeps Nodavo in the menu bar or tray.

## Scope

| Area | Available in the alpha | Limits |
| --- | --- | --- |
| Displays | Automatic enumeration, scale, orientation through display bounds, partial edges, individual placement, saved layout and hot-plug refresh | One Mac and one PC. Up to 16 displays per device. The map does not change the OS display settings |
| Input | Native event capture and injection, acknowledged handoff, movement, five buttons, two-axis scrolling and 117 key mappings | Destination layout and IME apply. Hardware Fn layers, protected input, games, UAC and elevated windows can differ or reject input |
| Clipboard | New text, HTML, RTF and PNG copies in both directions, searchable in-memory history and recopy | 16 MiB encoded per item, 16 MP images, 30 entries or 32 MiB. No arbitrary app-private formats. Copied passwords can sync |
| Files | Offer a single file from a picker or the file clipboard, explicit receive and save, SHA-256 verification, cancellation | Under 2 GiB, local destination supporting hard links. No folder sync, drop-through dragging, overwrite or resume |
| Pairing | LAN discovery, manual IPv4, TLS 1.3, visual code and pinned reconnect | Private IPv4 only. Both devices are trusted to control each other. Forget on both to reset |

## Develop

Use Node.js 22.12+ (24 recommended) and npm. Install Xcode Command Line Tools on macOS or Visual Studio C++ Build Tools with the Windows SDK on Windows. Run Windows commands in an x64 developer shell. Packaging Windows also requires NSIS on PATH.

```sh
npm ci
npm test
npm start
```

For the UI and native startup check, run `npx playwright install chromium`, `npm run native`, then `npm run test:desktop`. Build installers with `npm run pack` on the target OS. Local outputs go to `dist/`. See [testing](docs/testing.md) for Intel Mac and cross-build instructions.

## Privacy and contributions

Clipboard sharing is enabled for new copies after pairing when both endpoints allow it. Disable **Общий буфер** before copying sensitive content. See [security](SECURITY.md) for trust boundaries and reporting. Contributions are welcome under [Apache-2.0](LICENSE). [Third-party notices](THIRD_PARTY.md).
