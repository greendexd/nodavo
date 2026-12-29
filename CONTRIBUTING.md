# Contributing to Nodavo

A good first change fixes a reproducible edge transition, improves keyboard mapping for a real layout, adds a clipboard format with strict limits, or improves accessibility. Issues and pull requests in English or Russian are welcome.

1. Follow the [development setup](README.md#develop). Keep generated installers, machine settings, personal screenshots and credentials out of Git.
2. Describe the failure with OS versions, display sizes, scaling, topology, direction and a short synthetic example. Never share pairing codes, private addresses, copied text, user paths or real key sequences.
3. Change the smallest relevant module. Keep high-frequency callbacks native, bounded and free of network and disk I/O. Preserve explicit consent, peer key pinning, emergency return and local control on failure.
4. Run `npm test`. Run the [packaged app checks](docs/testing.md) for desktop changes. Format Rust with cargo fmt, JS with Prettier and native sources with clang-format. Regenerate icons with `node scripts/icons.cjs` after changing the icon list. Edit `src/ui/mark.svg` for the brand and run `node scripts/brand.cjs` on macOS to export the tray, Windows, and Mac icons.
5. Include what you tested and what still needs hardware. Update the relevant docs. Submit under Apache-2.0.

See [SECURITY.md](SECURITY.md) for private reporting. Do not post security-sensitive reproductions in public issues.
