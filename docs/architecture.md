# Architecture

Nodavo is a desktop app with two equal peers. One process tree per user owns the visible window, tray, peer connection and native input thread. Both systems run the same map, protocol, focus state machine and clipboard logic. No root service or remote desktop video is involved.

```mermaid
flowchart LR
  UI["Sandboxed window"] <-->|"preload actions / snapshots"| Main["Electron main"]
  Main <--> Session["Focus and display graph"]
  Session <-->|"bounded events"| Hook["Quartz or Win32 thread"]
  Main <--> Share["Clipboard and file offers"]
  Session <--> Link["TLS 1.3 on the LAN"]
  Share <--> Link
  Link <--> Other["Other desktop"]
```

## Ownership

- [Main process](../src/main.cjs) owns permissions, desktop lifecycle, pairing UI, discovery, login settings and the two local capability switches. Each endpoint can disable control or clipboard. Lock and sleep are independent blockers. Reconnection is possible only when both clear.
- [Link](../src/core/link.cjs) accepts private IPv4 connections with ALPN nodavo/1. Both sides present a device certificate. Pairing requires a shared visual code derived with the [TLS exporter](https://nodejs.org/api/tls.html#tlssocketexportkeyingmateriallength-label-context). Only hello, approval and heartbeat messages are accepted before authorization. Identity and pin use [safeStorage](https://www.electronjs.org/docs/latest/api/safe-storage).
- Frames use a 4-byte big-endian length and UTF-8 JSON up to 96 KiB. Payload chunks are 32 KiB before base64. The sender checks the TLS write queue and gives clipboard data priority over file chunks. Input bypasses the bulk scheduler. TCP ordering simplifies release and key events. Congestion can still delay motion, particularly on Wi-Fi.
- [Display geometry](../src/core/layout.js) uses logical rectangles, separate from OS injection coordinates. Each native rectangle stays on its owning machine. macOS uses Quartz points. Windows uses physical desktop pixels. A segment must cross an overlapping edge. Corners alone never connect. Snap candidates must keep the graph connected and free of overlaps. The Mac publishes the initial shared placement. Either side may subsequently move a display. Both peers must agree on the geometry digest to arm input.
- [Focus](../src/core/input.cjs) has idle, pending, source and target states. A fresh UUID binds entry, acknowledgement, motion, key events and release. The source switches to exclusive capture only after the target has placed the pointer and acknowledged the request within 450 ms. Concurrent entry favors the Mac. Key/button holds prevent accidental exits during a remote drag. Return, pause, layout changes, transport failure or local intervention release the session.
- [Native bridge](../native/bridge.h) owns a bounded 1024-event queue and pressed-state tables. Local keyboard events are never queued in idle mode. Source motion can coalesce, keys stay ordered. The app polls at a target interval of 4 ms during a connection. The native watchdog exits remote mode if polling stalls for over 1.1 seconds. Heartbeats run every 350 ms. A silent link expires after roughly 1.6–2 seconds. These are timer settings, not measured latency guarantees.
- [macOS](../native/mac.m) uses a [Quartz event tap](https://developer.apple.com/documentation/coregraphics/cgevent/tapcreate%28tap%3Aplace%3Aoptions%3Aeventsofinterest%3Acallback%3Auserinfo%3A%29), tagged CGEvents and Secure Event Input checks. [Windows](../native/windows.c) uses low-level hooks, a short message loop and [SendInput](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput) with scan codes and virtual-desktop coordinates. Protected desktops and higher-integrity windows are outside scope. Input injection failures cancel the lease.
- [Clipboard](../src/core/clipboard.cjs) samples the native sequence number only while both sides allow sync. It ignores pre-existing data at connection and its own writes. Each new item can supersede an unfinished item. This is a live clipboard, not a durable archive. The history stays local and may differ between endpoints.
- [Files](../src/core/files.cjs) allows one outgoing and one incoming file. The sender opens the chosen path only after acceptance. Sequential chunk offsets, size and SHA-256 must match. A private temporary file in the chosen folder is hard-linked to an unused destination and removed. Cancellation removes the temporary file. A process crash can leave a .part file.

## Outstanding engineering work

Measure real input latency and cursor acceleration across hardware, especially Windows edge clipping, Retina scaling, modifier recovery and trackpad scrolling. Exercise simultaneous edits, network changes and unattended reconnects. Evaluate a separate bulk channel if congestion measurements warrant it. Preserve the explicit pair and input grants when extending the protocol.
