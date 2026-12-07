# amfi

amfi lets specific ad-hoc-signed programs carry Apple-private entitlements on a Mac. You give it a
program (or its code signature hash), and it adds that build to the code requirement macOS
enforces for restricted entitlements. Apple's own code keeps working as before, and nothing else
on the Mac is loosened.

It exists for [Miri](miri:guide/install.md), a replacement for macOS's WindowManager, and
[Midori](midori:guide/install.md), a replacement for MenuBarAgent. Both carry the same private
entitlements as the Apple agents they replace, and both are signed locally. Without amfi (or AMFI
turned off entirely), the kernel kills them the moment they start.

If you're installing Miri or Midori from `Miri.pkg`, amfi comes with it and you don't need to do
anything else; see [Installing Miri.pkg](installer:install.md). This book is for when you build
Miri or Midori yourself, install amfi on its own, or work on amfi.

## Why it's needed

A few pieces of macOS are involved:

| Term | What it is |
| --- | --- |
| Entitlement | A key in a program's code signature that grants it a capability. Keys like `com.apple.private.skylight.windowmanager` are *restricted*: macOS only honours them for code it trusts. |
| Ad-hoc signature | A code signature with no certificate behind it, only hashes of the code. `cargo build`, `swift build` and `codesign --sign -` make these. |
| cdhash | The hash of a signature's code directory. It identifies one exact build: rebuild the program and its cdhash changes. |
| AMFI | Apple Mobile File Integrity: the kernel's code-signing enforcement and its user-space helper, `amfid` (`/usr/libexec/amfid`). |
| SIP | System Integrity Protection. Its *debugging restrictions* stop even root from attaching to system processes like `amfid`. |

When a program claims a restricted entitlement, `amfid` checks its signature against a code
requirement. The stock requirement accepts only Apple's own code and code signed with an
Apple-issued certificate. An ad-hoc signature satisfies neither, so the launch is refused.

amfi makes that requirement `(<the stock requirement>) or cdhash H"<hash>" or …`, one clause per
allowed build. Changing it means writing to the running `amfid`, which SIP's debugging
restrictions forbid, so **amfi needs them off**: `csrutil disable`, or
`csrutil enable --without debug`, run from Recovery. SIP's filesystem protections and
code-signing enforcement can stay on.

The other way around the problem is turning AMFI off completely with the `amfi_get_out_of_my_way=1`
boot argument. Then nothing needs allowing, and amfi isn't needed. `Miri.pkg` checks for this and
skips amfi when AMFI is off.

## What it installs

| Path | What |
| --- | --- |
| `/usr/local/bin/amfi` | The command |
| `/Library/LaunchDaemons/dev.andre4ik3.amfi.plist` | The daemon that keeps `amfid` on the policy |
| `/Library/AMFI/Exceptions/*.plist` | The allowlist: `amfi.plist` (amfi's own entries) and other packages' [drop-in files](drop-ins.md) |
| `/Library/Preferences/com.apple.security.coderequirements.plist` | Apple's preference file that `amfid` reads; amfi writes it and marks it as its own |
| `/Library/Logs/dev.andre4ik3.amfi.log` | The daemon's log |

## In this book

- [Installing](install.md): requirements, the package, building from source, updating and
  removing amfi.
- [Commands](usage.md): every command, what it prints, and which need `sudo`.
- [Drop-in files](drop-ins.md): allowing code from another package without calling amfi.
- [Troubleshooting](troubleshooting.md): error messages, and programs that still won't start.
- [How it works](how-it-works.md): `amfid`, the preference file, the daemon, and boot.
- [Security](security.md): what amfi allows, what it doesn't, and what it relies on.
- [Development](development.md): building, checking and packaging amfi.
