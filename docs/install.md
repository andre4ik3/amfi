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

You need a Rust toolchain (`nix develop` in the repo gives you one), then build and install the
package:

```sh
make pkg
sudo installer -pkg build/pkg/amfi-*.pkg -target /
```

The tool does not install itself: the package (or the nix-darwin module) places
`/usr/local/bin/amfi` and the LaunchDaemon, and the daemon creates `/Library/AMFI/Exceptions` when
it starts. If another tool already manages Apple's preference file
(`/Library/Preferences/com.apple.security.coderequirements.plist`), the daemon refuses to touch it;
remove that tool first.

## With nix-darwin

Add this flake's `darwinModules.amfi` and enable it:

```nix
services.amfi.enable = true;
```

The module installs the daemon and writes the exceptions from `services.amfi.requirements` and
`services.amfi.paths`.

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
The package replaces the binary and the LaunchDaemon plist and restarts the running daemon
(`launchctl kickstart -k`), which keeps the job definition launchd already loaded; if a new version
changes the LaunchDaemon plist, restart the Mac so the new definition loads. On nix-darwin, a
rebuild handles both.

## Removing

The tool has no uninstall command. Stop and remove the daemon and the policy by hand (or, on
nix-darwin, set `services.amfi.enable = false` and rebuild):

```sh
sudo launchctl bootout system/dev.andre4ik3.amfi
sudo rm /Library/LaunchDaemons/dev.andre4ik3.amfi.plist
sudo rm /Library/Preferences/com.apple.security.coderequirements.plist
```

This leaves `/usr/local/bin/amfi`, `/Library/AMFI/Exceptions` and the log, so reinstalling picks up
the same entries. To remove those too:

```sh
sudo rm /usr/local/bin/amfi /Library/Logs/dev.andre4ik3.amfi.log
sudo rm -r /Library/AMFI                   # also other packages' drop-ins
sudo pkgutil --forget dev.andre4ik3.amfi   # only if you installed the package
```

The running `amfid` keeps the policy it already adopted until it exits. The next `amfid` starts
with Apple's stock requirement. Restarting the Mac gets you there at once.

Removing Miri or Midori with `Miri.pkg`'s uninstaller leaves amfi in place; see
[Uninstalling](installer:uninstall.md).
