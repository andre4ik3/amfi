# Installing

If you install Miri or Midori from `Miri.pkg` while AMFI is on, amfi is already part of it; see
[Installing Miri.pkg](installer:install.md). Install amfi yourself when you build Miri or Midori
from source ([Miri](miri:guide/install.md), [Midori](midori:guide/install.md)) or want it for
other software.

## Requirements

| | |
| --- | --- |
| Apple Silicon | amfi is built for arm64 only. Its package refuses other Macs. |
| SIP's debugging restrictions off | amfi attaches to `amfid`, which they forbid. |
| An administrator account | installing, allowing and removing need `sudo`. |

To turn the debugging restrictions off, start up in Recovery (hold the power button), open
Terminal, run one of these, and restart:

```sh
csrutil disable                  # SIP off entirely
csrutil enable --without debug   # only the debugging restrictions off
```

Check with `csrutil status`. It should say `disabled`, or list `Debugging Restrictions: disabled`.

amfi doesn't target a particular macOS version. It finds `amfid`'s internals at run time and stops
with `this macOS build is not supported (amfid layout changed)` if they've changed. Miri and
Midori themselves need the macOS version they were built for.

## From the package

The package is built from the source (see [Development](development.md#packaging)):

```sh
make pkg                                          # build/pkg/amfi-<version>.pkg
sudo installer -pkg build/pkg/amfi-*.pkg -target /
```

Opening the `.pkg` in Finder works too. It installs `/usr/local/bin/amfi`, the LaunchDaemon, and
an empty `/Library/AMFI/Exceptions`, then starts the daemon (or restarts it, if it was already
running).

Before installing anything, it checks `csrutil status`. If SIP's debugging restrictions are on,
the install fails; in Installer.app, a dialog shows the two `csrutil` commands first.

The package is unsigned unless it was built with `PRODUCTSIGN_ID` set.

## From source

You need a Rust toolchain (`nix develop` in the repo gives you one), then:

```sh
cargo build --release
sudo ./target/release/amfi install
```

`make install` does both. With Nix, `nix build` and then `sudo ./result/bin/amfi install`.

`amfi install` copies the binary it was run from to `/usr/local/bin/amfi` (as root:wheel, mode
755), writes the LaunchDaemon and loads it. The daemon creates `/Library/AMFI/Exceptions` when it
starts. `install` refuses if another tool already manages Apple's preference file
(`/Library/Preferences/com.apple.security.coderequirements.plist`); remove that tool first.

## Checking it

```sh
amfi status
```

```text
code-signing enforcement      yes
preference file               owned by amfi
daemon                        running
allowlist                     2 amfi entries, 1 drop-in files, 3 clauses

(run as root to read amfid's live state)
```

`sudo amfi status` adds `amfid`'s live state and a final `policy live` line, which should say
`yes`. [Commands](usage.md#status) explains each line.

## Updating

Install the new version the same way. Your entries in `/Library/AMFI/Exceptions` stay as they are.

- `amfi install` replaces the binary, rewrites the LaunchDaemon plist, and unloads and reloads the
  job, so a changed plist takes effect.
- The package replaces both files and restarts the running daemon (`launchctl kickstart -k`), which
  runs the new binary but keeps the job definition launchd already loaded. If a new version changes
  the LaunchDaemon plist, run `sudo amfi install` afterwards, or restart the Mac.

## Removing

```sh
sudo amfi uninstall
```

This stops the daemon, deletes its LaunchDaemon plist and deletes Apple's preference file. It
leaves `/usr/local/bin/amfi`, `/Library/AMFI/Exceptions` and the log, so reinstalling picks up the
same entries. To remove those too:

```sh
sudo rm /usr/local/bin/amfi /Library/Logs/dev.andre4ik3.amfi.log
sudo rm -r /Library/AMFI                   # also other packages' drop-ins
sudo pkgutil --forget dev.andre4ik3.amfi   # only if you installed the package
```

The running `amfid` keeps the policy it already adopted until it exits. The next `amfid` starts
with Apple's stock requirement. Restarting the Mac gets you there at once.

Removing Miri or Midori with `Miri.pkg`'s uninstaller leaves amfi in place; see
[Uninstalling](installer:uninstall.md).
