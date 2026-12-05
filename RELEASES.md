# Building Kiri Offline

The version in the workspace manifest matches the GitHub release tag.
On Apple silicon with macOS 14 or newer, install the Rust
`aarch64-unknown-linux-musl` target and have a working Docker context.
Prepare the guest kernel and disk, then build the macOS app and archive.

```sh
rustup target add aarch64-unknown-linux-musl
cargo xtask kernel
cargo xtask disk
KIRI_SIGN_IDENTITY=- cargo xtask release
```

The archive and its SHA-256 checksum are written to `target/`. Build tools
download pinned dependencies and verify bundled Docker tools by checksum.
Verify the archive before installation.

```sh
shasum -a 256 -c Kiri-Offline-0.3.0-1-arm64.tar.gz.sha256
```

Kiri Offline keeps its state in `~/.kiri-offline` and uses the
`kiri-offline` Docker context so it can run alongside the upstream app.
The release archive uses an ad-hoc code signature and is not notarized.
