# Desktop architecture

Nodavo pairs one Mac and one Windows PC over a private IPv4 network. Both processes run in the signed-in user session. There is no central server. Either device can be the source of input.

## Ownership

- [main.rs](../src-tauri/src/main.rs) owns Tauri 2, the tray, local display-number overlays and the command boundary. The system WebView renders [static assets](../src/ui). It can request actions and read status, display geometry, transfer progress and clipboard previews. It never handles the stream of captured keys and pointer motion.
- [session.rs](../src-tauri/src/session.rs) serializes pairing, capabilities, layout changes, focus, hot-plugging and pause. The native callback wakes this thread via a bounded channel. A timer checks liveness even without input. Only changes to visible state trigger WebView snapshots.
- [net.rs](../src-tauri/src/net.rs) runs discovery, handshakes, reading and writing. The writer selects the control queue before each bulk chunk. Each session has a random local identifier so events from a closed connection are discarded. Both streams share TCP congestion and retransmission delays.
- [share.rs](../src-tauri/src/share.rs) owns clipboard processing and file transfers on a separate thread. Native file dialogs return results tagged with the session that opened them. The 32 KiB chunks have their own bounded queue.
- [native.rs](../src-tauri/src/native.rs) wraps the statically linked [macOS and Windows adapters](../native). They enumerate displays and implement the platform event tap or low-level hooks, cursor control, input injection, clipboard privacy checks and watchdog. No service or elevated helper is installed.

## Pairing and liveness

Discovery publishes `_nodavo._tcp.local.` over mDNS. Manual entry uses the same TCP 48419 listener. The application protocol is version 2. Each side creates a Noise XX connection using `snow`, X25519, ChaChaPoly and BLAKE2s. Length-prefixed frames contain Postcard messages. Both sides must approve the eight-digit transcript code on first use. A saved peer is compared against the complete remote static public key. Local key material and the peer record go through `keyring`. See [trust and privacy](../SECURITY.md).

After both confirmations, peers exchange capabilities and display inventories. The Mac publishes the initial placement. Either peer can publish edits. Input requires both devices to report readiness and agree on the ordered layout signature. A missing heartbeat, a lock, or a pause cancels the session.

## Input path

[layout.rs](../src-tauri/src/layout.rs) uses logical coordinates for the desktop and per-screen native bounds for injection. Layouts must form one connected graph with no overlap and at least 16 shared units for each connecting edge. Dragging previews snap in the WebView. Rust validates the final placement. An outgoing motion segment intersects the first shared edge and is clamped elsewhere.

[input.rs](../src-tauri/src/input.rs) uses four states. Local motion can request entry into the peer. The pending owner waits up to 450 ms for acknowledgment. Only a matching acknowledgment enables local suppression. The target posts native events and the source tracks the virtual position. Physical input on the target, the emergency chord or crossing back releases control. Tokens distinguish handoffs. A native watchdog also cancels if the owner stops polling. Held keys and buttons are released by the adapter. [keys.rs](../src-tauri/src/keys.rs) translates physical codes. Character layout remains an OS decision.

## Shared data

The clipboard worker compares native change counters, skips known private formats and marks its own writes. History lives in memory and contains bounded encoded items. A clipboard file requires an explicit offer. After acceptance, a transfer writes into a new staging file in the selected directory. The receiver checks offsets, size and BLAKE3 digest before creating a hard link at the selected, unused final name. The staging file is removed on normal cleanup. A crash may leave a partial file.
