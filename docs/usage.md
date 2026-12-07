# Commands

| Command | Does | Needs `sudo` |
| --- | --- | --- |
| [`amfi allow <path>`](#allow) | Allows a bundle's main executable or a Mach-O file, by cdhash | yes |
| [`amfi allow --hash <cdhash>`](#allow-hash) | Allows a cdhash you already have | yes |
| [`amfi allow --team <TEAMID> --identifier <id>`](#allow-team) | Allows code with that identifier signed by that team | yes |
| [`amfi allow --requirement '<clause>'`](#allow-requirement) | Allows whatever a code-requirement clause matches | yes |
| [`amfi remove <key>`](#remove) | Removes one of amfi's entries | yes |
| [`amfi list`](#list) | Shows every entry and drop-in file | no |
| [`amfi status`](#status) | Shows the policy's state | no (more with) |
| [`amfi install`](#install-and-uninstall) | Installs and starts the daemon | yes |
| [`amfi uninstall`](#install-and-uninstall) | Stops the daemon and drops the policy | yes |
| [`amfi hashes <path>`](#diagnostics) | Prints a path's cdhashes | no |
| [`amfi requirement`](#diagnostics) | Prints the stock requirement and a sample compiled one | no |
| [`amfi probe`](#diagnostics) | Prints `amfid`'s internal state | yes |

`amfi`, `amfi help`, `-h` and `--help` print a short usage summary. A command that fails prints
`error: …` and exits with status 1; an unknown command exits with status 2.

The commands that change the policy (`allow`, `remove`) apply it before they return. When they
succeed, `amfid` has already adopted the new requirement, so the program can be launched right
away.

## allow

```sh
sudo amfi allow ~/Code/Miri/Miri.app
sudo amfi allow ./target/release/some-tool
```

Point it at a bundle or at a single Mach-O file. amfi checks that the signature is valid, reads
its cdhashes, and adds one `cdhash H"…"` clause for each. For a bundle, that's the bundle's main
executable. On success:

```text
allowed dev.andre4ik3.miri (1 clause); amfid adopted the policy (pid 412)
```

The entry's name is the bundle's `CFBundleIdentifier`, or the file name for a file without one.
Entries are keyed by that name and by the resolved path, so allowing a rebuilt program again
replaces its old entry instead of adding another. This is what Miri's and Midori's `./build.sh`
rely on: each build runs `sudo amfi allow` on the new bundle (see
[Development](miri:internals/development.md)).

Two consequences of that keying:

- Allowing a second copy with the same bundle identifier (or the same file name) replaces the
  first copy's entry. Use `--hash` to keep both.
- Allowing a rebuild drops the old build's cdhash with its old entry, so the old build is no
  longer allowed.

Only the code that path names is allowed. A helper, extension or XPC service inside a bundle that
claims restricted entitlements of its own needs its own `amfi allow`, pointed at that nested
bundle or executable:

```sh
sudo amfi allow ./MyApp.app/Contents/PlugIns/Thing.appex
```

For a universal binary, amfi allows the slice the Security framework picks for this Mac (the
native arm64 one).

### allow --hash

```sh
sudo amfi allow --hash 2fda187c201b1e9cdc4c5921c64fcfcfb6df779b
```

Allows one cdhash: exactly 40 hex characters, stored in lowercase. The entry is named after the
hash. Use it when you have the hash but not the file, or to allow two builds that would otherwise
share a name. `amfi hashes <path>` or `codesign -dvvv <path>` (its `CDHash=` line) gives you the
hash.

### allow --team

```sh
sudo amfi allow --team AB12CD34EF --identifier com.example.app
```

Allows anything with that signing identifier signed by that Apple developer team, so it keeps
working across rebuilds. It adds the clause:

```text
identifier "com.example.app" and anchor apple generic and certificate leaf[subject.OU] = "AB12CD34EF"
```

`--team` must come first. This needs a certificate Apple issued to the team; it doesn't match
ad-hoc signatures, so it's no use for Miri and Midori as they're built today. The entry is named
after the identifier.

### allow --requirement

```sh
sudo amfi allow --requirement 'cdhash H"2fda187c201b1e9cdc4c5921c64fcfcfb6df779b"' --name my-tool
```

Adds any [code requirement](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
clause as is. amfi refuses a clause that doesn't compile. `--name` names the entry; without it,
the name is `requirement:` followed by the clause's first 24 characters.

A clause can be as broad as you write it. See [Security](security.md#broad-clauses).

## remove

```sh
sudo amfi remove dev.andre4ik3.miri
```

Removes one entry from amfi's own list and applies the change:

```text
removed dev.andre4ik3.miri; amfid policy updated
```

The key can be:

- the entry's name, as `amfi list` shows it;
- the path it was allowed from, as typed then, or the resolved absolute path;
- a cdhash, or any text inside one of the entry's clauses.

amfi removes the first entry, in `list` order, that matches. Because any text inside a clause
matches, a short key can match an entry you didn't mean; use the full name or hash.

`remove` only touches amfi's own entries. A [drop-in file](drop-ins.md) from another package is
removed by deleting the file; `remove` reports `no amfi entry matches …` for it.

## list

```sh
amfi list
```

```text
dev.andre4ik3.miri  [bundle]  added 2026-12-07 21:30:00Z  /Users/you/Code/Miri/Miri.app
    cdhash H"…"
dev.andre4ik3.midori.plist  [drop-in]
    cdhash H"…"
```

amfi's own entries come first, sorted by name: the name, the kind (`bundle`, `file`, `hash`,
`team` or `requirement`), when it was added (in UTC), and the path as it was given (`-` for
entries without one). [Drop-in files](drop-ins.md) follow, by file name. Under each are its
clauses.

A clause that's anything other than a cdhash is marked `⚠ broad:`, since it can match more than
one build. With no entries at all, `list` prints `(no entries)`.

`list` shows drop-in files as they are on disk. If the daemon skips one (wrong ownership, or a
clause that doesn't compile), the [log](troubleshooting.md#logs) says so; `list` doesn't.

## status

```sh
amfi status         # the configuration
sudo amfi status    # also amfid's live state
```

| Line | Meaning |
| --- | --- |
| `code-signing enforcement` | `yes` when the `vm.cs_system_enforcement` sysctl is 1 |
| `preference file` | Apple's preference file: `absent`, `owned by amfi`, or `owned by <tool> (not amfi)` |
| `daemon` | `running` if launchd has the `dev.andre4ik3.amfi` job loaded, else `not installed` |
| `allowlist` | amfi's entries, drop-in files, and the total number of clauses |

As root it also attaches to `amfid` and adds:

| Line | Meaning |
| --- | --- |
| `amfid pid` | The running `amfid` (amfi starts it if none is running) |
| `amfid honouring policy` | `yes` when `amfid` reads the preference file (the gate amfi sets) |
| `unsafe dynamic linking` | `amfid`'s `AllowUnsafeDynamicLinking`, which amfi always sets off. `ON (unsafe!)` would unrestrict every process on the Mac |
| `policy live` | `yes` when the gate is set, unsafe linking is off, `amfid` holds a requirement, and amfi owns the preference file |

## install and uninstall

```sh
sudo amfi install
sudo amfi uninstall
```

[Installing](install.md#from-source) and [Removing](install.md#removing) cover both. Both refuse
to touch Apple's preference file if another tool manages it.

## Diagnostics

These only read.

`amfi hashes <path>` prints the cdhashes amfi would allow for a path, one per line. Compare them
with `amfi list` when a program won't start.

`amfi requirement` prints `amfid`'s stock requirement, as read from the AppleMobileFileIntegrity
framework, and the requirement amfi would compile from it, with amfi's own binary as the sample
allowed cdhash. It doesn't show your allowlist. On macOS 27.3:

```text
stock:    anchor apple or anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */
compiled: (anchor apple or anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */) or (cdhash H"…")
```

`sudo amfi probe` attaches to `amfid` and prints its pid and the three values amfi works with:
`_isRunningInternalBuild` (the gate, 1 when set), `_allowUnsafeDynamicLinking` (should be 0) and
`_restrictedRequirement` (a pointer, which changes whenever `amfid` adopts a new requirement). It
also checks that amfi can find these on this macOS build. Without root it fails at
`task_for_pid`.

`amfi daemon` is what the LaunchDaemon runs; you don't run it yourself.
