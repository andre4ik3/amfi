# Drop-in files

The allowlist is a directory, `/Library/AMFI/Exceptions`, in the style of `/etc/paths.d`. Each
`.plist` file in it lists code-requirement clauses, and the daemon allows the union of all of
them. amfi's own entries live in `amfi.plist`; any other package can allow its own code by
installing a file next to it, without running amfi.

This is how `Miri.pkg` allows the builds it carries: it installs
`/Library/AMFI/Exceptions/dev.andre4ik3.miri.plist` and `dev.andre4ik3.midori.plist`, each with
the cdhash of the build in the package.

## The format

A property list (XML or binary) with a `Requirements` array of strings:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Requirements</key>
    <array>
        <string>cdhash H"d7e9d76eb308d40a44d5e8d86d47cec808072ed1"</string>
    </array>
    <key>Comment</key>
    <string>Example 1.0, the build in its .pkg</string>
</dict>
</plist>
```

| Key | |
| --- | --- |
| `Requirements` | The clauses. Each is OR'd into `amfid`'s requirement on its own. |
| `Comment` | Optional, for people reading the file. amfi ignores it. |

`plutil` makes one:

```sh
plutil -create xml1 example.plist
plutil -insert Requirements -array example.plist
plutil -insert Requirements.0 -string 'cdhash H"d7e9d76eb308d40a44d5e8d86d47cec808072ed1"' example.plist
```

A `cdhash H"…"` clause allows exactly one build; for ad-hoc-signed code, it's the clause to use. `codesign -dvvv <path>` prints the hash on its `CDHash=` line. A clause like
`identifier "…" and anchor apple generic and certificate leaf[subject.OU] = "<TEAMID>"` allows
every build that team signs with that identifier. Anything broader is your package's decision;
`amfi list` marks such clauses `⚠ broad:`.

## Rules the daemon applies

- Only files ending in `.plist` are read.
- A file must be a regular file (not a symlink), owned by root, and not writable by group or
  others. Anything else is skipped and logged. This is the same trust model as
  `/Library/LaunchDaemons`: only root can add to the allowlist.
- Each clause is checked on its own. One that doesn't compile is skipped and logged; the rest of
  the file, and the other files, still apply.
- Don't name a file `amfi.plist`. That one belongs to the `amfi` command, which rewrites it.

## Shipping one in a package

Put the file in your payload at `/Library/AMFI/Exceptions/<your-id>.plist`, owned by root:wheel
with mode 644 (`pkgbuild --ownership recommended` gives it root ownership). The daemon watches the
directory, so it applies a new file as soon as the installer creates it. If amfi isn't installed
yet, the file waits there; the daemon reads every file when it starts.

To withdraw it, delete the file. `amfi remove` only edits `amfi.plist`.

The daemon wakes when the directory itself changes: a file added, removed or renamed. Installing
or deleting a file does that. If you edit a file in place and the change doesn't show up, restart
the daemon:

```sh
sudo launchctl kickstart -k system/dev.andre4ik3.amfi
```

## Checking

```sh
amfi list                                          # your file, with its clauses
grep -i skipping /Library/Logs/dev.andre4ik3.amfi.log  # files or clauses the daemon skipped
```
