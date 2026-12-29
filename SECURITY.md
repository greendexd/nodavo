# Trust and privacy

Nodavo grants the paired computer substantial control over the signed-in desktop. Only pair computers and local networks you personally trust. Compare the full displayed code on both screens. Reject unexpected requests. A device name or discovery record proves nothing about identity.

- Discovery advertises a host label, OS and short public key identifier over mDNS. Pausing drops the session and refuses new sessions. Quit to stop discovery entirely.
- The peers use Noise XX via the snow crate. Compare the eight digits derived from the handshake transcript before both sides confirm. Reconnection requires the stored full peer public key. The control port is TCP 48419. Do not expose it to the Internet.
- Pairing allows bidirectional control and clipboard sharing when both local switches permit them. Files require a deliberate offer and receiver action. Use the pause button or quit before handling sensitive data. The app cannot establish whether the peer itself is compromised.
- Keys and clipboard entries are not intentionally logged. Clipboard history is in process memory. Detected lock, disabling clipboard sharing, forgetting a device or quitting clears that history. Operating system clipboard history, crash dumps, swap and copied files are independent. Native privacy markers are best effort. Unmarked passwords and rich clipboard content may travel to the paired device.
- The Rust keyring crate stores the identity and peer record in macOS Keychain or Windows Credential Manager. Preferences, display placement and device IDs are stored locally in the app data directory. If secure storage fails, the session can continue without a saved pair. Forget both endpoints before transferring a machine to a different person. Uninstalling does not erase the per-user data directory.
- No analytics, update server, remote relay or background system service. The system WebView loads local UI assets. The main window receives status and clipboard previews through a narrow command and event interface. This alpha has no independent security audit, code-signing identity or notarization.

For a suspected vulnerability, use GitHub private vulnerability reporting if enabled. Otherwise open an issue containing only a request for a private contact. Never attach secrets, personal clipboard content, private keys or input logs.
