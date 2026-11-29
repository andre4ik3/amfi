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

On a clean slate (no other tool managing the preference file):

```sh
cargo build --release
sudo ./target/release/amfi install     # copies to /usr/local/bin/amfi, starts the daemon
amfi status
```

`install` places the binary at `/usr/local/bin/amfi` and a root LaunchDaemon at
`/Library/LaunchDaemons/dev.andre4ik3.amfi.plist`, then starts it. It **refuses**
if another tool owns the preference file — remove that tool first.

## Usage

```sh
sudo amfi allow ./MyApp.app            # allow a bundle's main executable
sudo amfi allow ./MyApp.app/Contents/PlugIns/Thing.appex   # an extension: point at the nested bundle
sudo amfi allow ./some-mach-o-binary   # a plain Mach-O file
sudo amfi allow --hash <40-hex-cdhash> # a raw cdhash

amfi list                              # show entries (name, kind, when added, source path)
sudo amfi remove MyApp                 # by name, path, or cdhash
amfi status                            # policy state (add sudo for amfid's live state)

sudo amfi uninstall                    # stop the daemon, drop the policy
```

`allow` and `remove` apply the change to `amfid` synchronously and confirm it
adopted the policy before returning — so when the command succeeds, the binary
will launch. A bundle is identified by its `CFBundleIdentifier`; re-allowing a
rebuilt bundle refreshes its hashes in place (matched on resolved path) rather
than stacking a stale entry.

## Config: an ordinary preferences domain

The allowlist is the system domain `dev.andre4ik3.amfi`
(`/Library/Preferences/dev.andre4ik3.amfi.plist`), so `defaults` and nix-darwin
can manage it too. Two keys:

```xml
<key>AllowedCDHashes</key>            <!-- the only key the daemon reads -->
<dict>
    <key>com.example.myapp</key>
    <array><string>d7e9d76eb308d40a44d5e8d86d47cec808072ed1</string></array>
</dict>
<key>Metadata</key>                   <!-- CLI sidecar: Type / Path / Resolved / Added -->
<dict>…</dict>
```

The daemon treats `AllowedCDHashes` as untrusted input and revalidates every
hash, so a hand- or nix-written entry needs no `Metadata`. A nix-darwin example
for a **stable** signed binary:

```nix
system.defaults.CustomSystemPreferences."dev.andre4ik3.amfi".AllowedCDHashes = {
  "com.example.tool" = [ "d7e9d76eb308d40a44d5e8d86d47cec808072ed1" ];
};
```

Note that cdhashes change on every rebuild, so declarative management fits
stable binaries; use `amfi allow` for binaries you rebuild. Don't manage the
same entry both ways — a `darwin-rebuild` would reset an imperative addition.

## Files

| Path | Purpose |
| --- | --- |
| `/usr/local/bin/amfi` | the binary |
| `/Library/LaunchDaemons/dev.andre4ik3.amfi.plist` | the root daemon job |
| `/Library/Preferences/dev.andre4ik3.amfi.plist` | the allowlist (this tool's config) |
| `/Library/Preferences/com.apple.security.coderequirements.plist` | Apple's file; owned via `ManagedBy` |
| `/Library/Logs/dev.andre4ik3.amfi.log` | daemon log |

## The daemon

It sleeps in `kevent()` — no polling. It wakes only when `amfid` exits (to
re-poke the fresh instance, which effectively pins a poked `amfid`) or when the
config file changes (to apply edits). There is a brief window after an `amfid`
restart before a fresh app launch is allowed; retry the launch.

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
