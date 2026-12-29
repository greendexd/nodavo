# Trust and privacy

Nodavo grants the paired computer substantial control over the signed-in desktop. Only pair computers and local networks you personally trust. Compare the full displayed code on both screens. Reject unexpected requests. A device name or discovery record proves nothing about identity.

- Discovery advertises a host label, OS and short certificate identifier over mDNS. Pausing drops the session and refuses new sessions. Quit to stop discovery entirely.
- The two peers exchange self-signed certificates over TLS 1.3. The system CA store is not used for peer trust. Before the first session, both users confirm the same TLS exporter value displayed as eight decimal digits. Reconnect checks the complete pinned certificate fingerprint. The control port is TCP 48419. Do not expose it to the Internet.
- Pairing allows bidirectional control and clipboard sharing when both local switches permit them. Files require a deliberate offer and receiver action. Use the pause button or quit before handling sensitive data. The app cannot establish whether the peer itself is compromised.
- Keys and clipboard entries are not intentionally logged. Clipboard history is in process memory. Lock, suspension, disabling clipboard sharing, forgetting a device or quitting clears that history. Operating system clipboard history, crash dumps, swap and copied files are independent. Native privacy markers are best effort. Unmarked passwords and rich clipboard content may travel to the paired device.
- Electron safeStorage protects the stored identity and peer record. Preferences, display placement and device IDs are stored locally in the app data directory. If secure storage fails, the session can continue without a saved pair. Forget both endpoints before transferring a machine to a different person. Uninstalling does not erase the per-user data directory.
- No analytics, update server, remote relay or background system service. The renderer runs sandboxed with an isolated preload API. This alpha has no independent security audit, code-signing identity or notarization.

For a suspected vulnerability, use GitHub private vulnerability reporting if enabled. Otherwise open an issue containing only a request for a private contact. Never attach secrets, personal clipboard content, private keys or input logs.
