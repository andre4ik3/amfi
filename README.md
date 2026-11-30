# amfi

Allowlist ad-hoc signed binaries to carry Apple-private (`com.apple.private.*`)
entitlements on macOS, without patching any code.

An ad-hoc signed binary that claims a restricted entitlement is refused by
`amfid`, and the kernel kills it at `exec`. `amfi` adds that binary's cdhash to
the requirement `amfid` enforces, so Apple's own code lets it through — and
nothing else on the machine is loosened.

This is the reusable tool extracted from the System Preferences project, whose
AMFI helper is a patched [`Lakr233/amfi-allow`](https://github.com/Lakr233/amfi-allow).

## Requirements

- **Apple Silicon** (arm64).
- **SIP debugging restrictions off** — `csrutil disable`, or `csrutil enable --without debug`.
  Needed for `task_for_pid` and, in turn, for `amfid` to honour the preference
  at all. Check with `csrutil status`.
- **root** for everything that changes policy (`allow`, `remove`, `install`,
  `uninstall`). `list` and the read-only part of `status` need no root.

## How it works

`amfid` reads `/Library/Preferences/com.apple.security.coderequirements.plist`
and takes two keys from it: `Entitlements` (a code requirement that *replaces*
the requirement a binary must satisfy to carry restricted entitlements) and
`AllowUnsafeDynamicLinking` (which `amfi` pins to **false** — setting
`Entitlements` alone would silently turn it on and unrestrict every process on
the machine).

Reading that preference is gated on one BOOL in `amfid`'s heap
(`_isRunningInternalBuild`, the cached result of `csr_check(CSR_ALLOW_APPLE_INTERNAL)`,
which the kernel forces to 0 on production hardware). `amfi` writes that one
byte into the live `amfid` — a malloc'd object, not code, so
`vm.cs_system_enforcement` is irrelevant. The byte is ephemeral: `amfid` is
launch-on-demand and each fresh instance starts with it at zero, which is why a
daemon has to maintain it.

The requirement it compiles is `(<Apple's stock requirement>) or cdhash H"..."`
for each allowed hash — strictly more permissive than stock, never less. The
stock half is read live from `amfid`, and the whole thing is test-compiled (the
same check `amfid` applies) so a malformed or injected hash is rejected.

## Install

Either from a built `.pkg`:

```sh
make pkg                                         # build/pkg/amfi-<version>.pkg
sudo installer -pkg build/pkg/amfi-*.pkg -target /
```

or from source:

```sh
cargo build --release
sudo ./target/release/amfi install               # copies to /usr/local/bin/amfi, starts the daemon
amfi status
```

Either way it installs `/usr/local/bin/amfi`, a root LaunchDaemon, and the
drop-in directory `/Library/AMFI/Exceptions/`, then starts the daemon. The `.pkg`
refuses to install unless SIP debugging is off; `install` refuses if another
tool already owns Apple's preference file — remove that tool first.

## Usage

```sh
sudo amfi allow ./MyApp.app            # a bundle's main executable (cdhash)
sudo amfi allow ./MyApp.app/Contents/PlugIns/Thing.appex   # an extension: point at the nested bundle
sudo amfi allow ./some-mach-o-binary   # a plain Mach-O file
sudo amfi allow --hash <40-hex-cdhash> # a raw cdhash
sudo amfi allow --team <TEAMID> --identifier <bundle id>   # anything that team signs with that id
sudo amfi allow --requirement '<code requirement clause>'  # an arbitrary clause

amfi list                              # show entries (name, kind, when added, source path)
sudo amfi remove MyApp                 # by name, path, or cdhash
amfi status                            # policy state (add sudo for amfid's live state)

sudo amfi uninstall                    # stop the daemon, drop the policy
```

`allow` and `remove` apply the change to `amfid` synchronously and confirm it
adopted the policy before returning — so when the command succeeds, the binary
will launch. A bundle is identified by its `CFBundleIdentifier`; re-allowing a
rebuilt bundle refreshes it in place (matched on resolved path) rather than
stacking a stale entry.

## Config: a drop-in directory

The allowlist is `/Library/AMFI/Exceptions/*.plist` — a root-owned drop-in
directory (the `launchd`/`paths.d` model). Each file lists **code-requirement
clauses** that are OR'd into amfid's restricted requirement:

```xml
<dict>
  <key>Requirements</key>
  <array>
    <string>cdhash H"d7e9d76eb308d40a44d5e8d86d47cec808072ed1"</string>
    <string>identifier "com.example.app" and anchor apple generic and certificate leaf[subject.OU] = "AB12CD34EF"</string>
  </array>
  <key>Comment</key><string>Example.app, allowed by team ID</string>
</dict>
```

amfi's own `allow`/`remove` entries live in `amfi.plist`; the daemon reads the
`Requirements` of every file, validates each clause compiles (the same parse
amfid applies, which also blocks injection — a clause that does not compile is
skipped, not fatal), and recompiles the policy whenever the directory changes.
Files must be root-owned and not writable by others, same as `/Library/LaunchDaemons`.

### Extending amfi from another package

Any installer can allow its own code by dropping a file into `Exceptions/` — no
dependency on amfi's internals, just a plist with a `Requirements` array (ship
it in your own `.pkg` payload). A cdhash pins one build; a `team + identifier`
clause survives rebuilds. Clauses broader than a single cdhash are the
installer's call — they run as root — and `amfi list` flags them.

## Files

| Path | Purpose |
| --- | --- |
| `/usr/local/bin/amfi` | the binary |
| `/Library/LaunchDaemons/dev.andre4ik3.amfi.plist` | the root daemon job |
| `/Library/AMFI/Exceptions/*.plist` | the allowlist (`amfi.plist` + third-party drop-ins) |
| `/Library/Preferences/com.apple.security.coderequirements.plist` | Apple's file; owned via `ManagedBy` |
| `/Library/Logs/dev.andre4ik3.amfi.log` | daemon log |

## The daemon

It sleeps in `kevent()` — no polling — waking only when `amfid` exits or the
`Exceptions/` directory changes. amfid re-reads Apple's preference file only when
it (re)launches, so when a stably running amfid will not adopt a change the
daemon restarts it (`launchctl kickstart -k`) and re-asserts on the fresh
instance. There is a brief window after an amfid restart before a fresh app
launch is allowed; retry the launch.

## Build

```sh
cargo build --release          # produces a valid ad-hoc signed binary
nix build                      # or via the flake
```

No separate `codesign` step is needed: the linker ad-hoc-signs the binary,
which is all the `amfid` poke requires. Zero runtime dependencies; all OS
access is raw FFI to `libSystem`, `libobjc`, `Security`, and `CoreFoundation`.

## Limitations

- Allowlists only the slice/signature `SecStaticCode` reports for the given
  path (the native architecture of a bundle's main executable). Point at a
  nested bundle to allow an extension.
- `amfid` keeps cached verdicts after a hash is removed; `uninstall` does not
  terminate running apps.
- Requires SIP debugging off; this is not a way around code signing for
  software you do not control.
