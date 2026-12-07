# Development

amfi is a single Rust binary with no dependencies. It runs as root and writes into `amfid`, so
every crate would be code inside that trust boundary; everything goes through raw FFI to
libSystem, the Objective-C runtime, Security and CoreFoundation instead. Keep it that way.

## Building

```sh
nix develop               # optional: cargo, rustc, clippy, rustfmt, rust-analyzer
cargo build --release     # target/release/amfi
```

Or `nix build` (the flake's package, `result/bin/amfi`). The flake builds for `aarch64-darwin`
only, and the code assumes arm64: it decodes arm64 instructions to find `amfid`'s singleton.

The linker ad-hoc signs the binary, which is all amfi needs: it runs itself (`amfi --nop`) to
make the kernel ask `amfid` about an ad-hoc signature, which starts `amfid` when it isn't running.
No separate `codesign` step is needed.

| `make` target | Runs |
| --- | --- |
| `build` (default) | `cargo build --release` |
| `install` | builds, then `sudo ./target/release/amfi install` |
| `uninstall` | `sudo ./target/release/amfi uninstall` |
| `status` | `./target/release/amfi status` |
| `check` | `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` |
| `fmt` | `cargo fmt` |
| `pkg` | `./scripts/build-pkg.sh`; see [Packaging](#packaging) |

## Source layout

| File | What's in it |
| --- | --- |
| `src/main.rs` | Command dispatch, usage, and the `probe`, `hashes` and `requirement` diagnostics |
| `src/cli.rs` | `allow`, `remove`, `list`, `status` |
| `src/config.rs` | The drop-in directory: reading every file's clauses, amfi's own `amfi.plist`, the ownership check, the one-time migration from the old preference domain |
| `src/apply.rs` | Reconciling: compile, write the preference file, make `amfid` adopt it, restart `amfid` if needed |
| `src/amfid.rs` | Finding `amfid`'s `AMFIRequirementsManager` and reading and writing its fields |
| `src/codesign.rs` | Security framework calls: cdhashes of a path, the stock requirement, compiling requirements |
| `src/prefs.rs` | Apple's preference file and its `ManagedBy` ownership |
| `src/daemon.rs` | The `kevent()` loop |
| `src/service.rs` | `install` and `uninstall`, and the LaunchDaemon plist |
| `src/cf.rs` | CoreFoundation property lists and preferences, dates |
| `src/sys.rs` | Raw FFI declarations; `find_amfid` |
| `src/util.rs` | Atomic root-owned file writes |
| `src/err.rs` | The string error type and the `bail!`/`ensure!` macros |
| `build.rs` | Links CoreFoundation, Security and libobjc. AppleMobileFileIntegrity is private and loaded at run time. |

[How it works](how-it-works.md) describes what these do together.

## Testing

There are no automated tests; the interesting parts only exist inside a live `amfid`. To try a
change on your own Mac (it replaces the installed amfi):

```sh
cargo build --release
sudo ./target/release/amfi probe          # can it find and read amfid's fields?
sudo ./target/release/amfi install        # replace /usr/local/bin/amfi and reload the daemon
sudo amfi status                          # policy live: yes
tail /Library/Logs/dev.andre4ik3.amfi.log
```

Then allow something and launch it. `amfi requirement` shows the stock requirement and a compiled
one without touching anything.

If Miri or Midori is your window manager or menu bar, a broken amfi keeps their next build (or
next boot) from starting. Keep a working build at hand.

## Packaging

```sh
make pkg
```

`scripts/build-pkg.sh` builds the release binary and makes:

| Output | What |
| --- | --- |
| `build/pkg/amfi-component.pkg` | The component package (identifier `dev.andre4ik3.amfi`), with the binary, the LaunchDaemon, an empty `/Library/AMFI/Exceptions`, and the install scripts |
| `build/pkg/amfi-<version>.pkg` | The product archive around it, from `pkg/distribution.xml`: Apple Silicon only, boot volume only |
| `build/pkg/amfi-<version>-signed.pkg` | Only with `PRODUCTSIGN_ID` set |

The version comes from `Cargo.toml`, as it does for the flake.

| Variable | Default | Does |
| --- | --- | --- |
| `CODESIGN_ID` | `-` (ad-hoc) | The identity `codesign` signs the binary with |
| `PRODUCTSIGN_ID` | unset | A "Developer ID Installer" identity; `productsign` makes the signed copy |

The package's scripts are in `pkg/scripts`:

- `preinstall` fails the install unless `csrutil status` says SIP, or its debugging
  restrictions, are disabled. During a GUI install it shows a dialog first.
- `postinstall` restarts the daemon if launchd has it loaded (`launchctl kickstart -k`), and
  bootstraps it if not.

`pkg/dev.andre4ik3.amfi.plist` is the LaunchDaemon the package installs. It has to match what
`write_job` in `src/service.rs` writes for `amfi install`; change both together.

`Miri.pkg` bundles `build/pkg/amfi-component.pkg`, scripts included, so build it here before
building the installer; see [Building Miri.pkg](installer:building.md).

## The book

These pages are an mdBook in `docs/`. `./docs.sh` serves it at <http://localhost:3000>, and
`./docs.sh build` writes it to `book/`.
