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

With guest assets already prepared, `KIRI_SIGN_IDENTITY=- cargo xtask app`
builds `target/Kiri Offline.app` without making the release archive.

Builds use the workspace `Cargo.lock`. Build tools can access the network
for dependencies, including the pinned Docker CLI, Compose and buildx
binaries, which are verified by SHA-256 before bundling. This is separate
from the installed app, which does not check release feeds or self-update.

## Checking the release

The archive and its SHA-256 checksum are written to `target/`. Verify the
archive from that directory before extracting it (substitute your version):

```sh
cd target
shasum -a 256 -c Kiri-Offline-0.3.0-1-arm64.tar.gz.sha256
```

The release app uses an ad-hoc code signature and is not notarized. To
check the signature of the extracted bundle, run
`codesign --verify --deep --strict -v 'Kiri Offline.app'`.

Kiri Offline keeps its state in `~/.kiri-offline` and uses the
`kiri-offline` Docker context so it can run alongside the upstream app.

## Other packaging targets

The source tree also includes `cargo xtask msi` for Windows and
`scripts/ci/linux-build.sh` for Linux `.deb` and `.rpm` packaging (see
[`packaging/README.md`](packaging/README.md)). These are source build targets,
not a statement that the fork publishes those artifacts. Upstream's
SignPath signing workflow and update feeds do not apply to the fork's
macOS archive.

If a download doesn't match its checksum or signature, or you think a
release was tampered with, report it privately as [SECURITY.md](SECURITY.md)
describes.
