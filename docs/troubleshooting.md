# Troubleshooting

Start with:

```sh
sudo amfi status
```

The last line, `policy live`, should say `yes`. The lines above it say which part is missing; see
[Commands](usage.md#status).

## Logs

The daemon logs to `/Library/Logs/dev.andre4ik3.amfi.log`, which anyone can read:

```sh
tail -f /Library/Logs/dev.andre4ik3.amfi.log
```

| Message | Meaning |
| --- | --- |
| `daemon starting` | The daemon started (at boot, after an install, or after it exited) |
| `policy applied: N clauses, amfid pid P` | `amfid` adopted the policy |
| `amfid exited; re-asserting policy` | A new `amfid` is getting the policy |
| `config changed; re-asserting policy` | Something in `/Library/AMFI/Exceptions` changed |
| `amfi: skipping entry file not owned by root or writable by others: …` | A drop-in file is ignored; see [the rules](drop-ins.md#rules-the-daemon-applies) |
| `amfi: skipping requirement clause that does not compile: …` | One clause is ignored |
| `apply failed: …` | `amfid` didn't take the policy this time; the rest of the line says why |

`amfid`'s own messages are in the system log. In zsh, `log` is a shell builtin, so use the full
path:

```sh
/usr/bin/log show --last 5m --predicate 'process == "amfid"'
```

## An allowed program still won't start

- **It was rebuilt.** Every build has a new cdhash. Compare `amfi hashes <path>` with
  `amfi list`, and run `sudo amfi allow <path>` again.
- **The part that fails is nested.** A helper, extension or XPC service inside the bundle with
  restricted entitlements of its own needs its own `amfi allow`.
- **Another copy replaced its entry.** Allowing a second copy with the same bundle identifier
  replaces the first copy's entry. Check the path in `amfi list`.
- **It started during an `amfid` restart.** Right after a new `amfid` starts there's a short window
  in which allowed programs are refused. Launch it again.
- **It started before the daemon, at boot.** The policy is applied once the daemon runs. Check the
  log's timestamps.
- **The daemon isn't running.** `amfi status` says `daemon not installed`; reinstall the package
  (or, on nix-darwin, check `services.amfi.enable`).
- **It's a drop-in that's being skipped.** Check the log for `skipping`.

For Miri and Midori specifically, see their troubleshooting pages:
[Miri](miri:guide/troubleshooting.md), [Midori](midori:guide/troubleshooting.md).

## Error messages

| Error | What to do |
| --- | --- |
| `` `amfi <command>` needs root; run it with sudo `` | Run it with `sudo`. |
| `task_for_pid(<pid>): … needs root and SIP debugging restrictions off` | SIP's debugging restrictions are on. Turn them off from Recovery ([Installing](install.md#requirements)). Also seen running `amfi probe` without `sudo`. |
| `… — this macOS build is not supported (amfid layout changed)` | `amfid`'s internals aren't what amfi expects on this macOS build. amfi hasn't written anything. It needs updating for this version. |
| `… is managed by "<tool>", not this tool; refusing to replace it.` | Another tool owns Apple's preference file. Uninstall that tool, then install amfi. |
| `…coderequirements.plist: not a readable plist` | Apple's preference file is damaged. If you know nothing else uses it, delete it (`sudo rm`) and run the command again. |
| `amfid did not adopt the policy` | `amfid` didn't pick up the new requirement, even after a restart. Run the command again; if it keeps failing, check `sudo amfi probe` and the log. |
| `amfid is not running and could not be started` | launchd couldn't start `amfid`. Restart the Mac. |
| `no such path: …` | The path doesn't exist. |
| `…: not signed code (…)`, `…: signature invalid or unsigned (…)` | The program isn't signed, or was changed after signing. Sign it (its project's build does this) and allow it again. |
| `a cdhash is exactly 40 hex characters` | `--hash` takes the 40-character hash `codesign -dvvv` prints as `CDHash=`. |
| `requirement clause does not compile (…)` | The clause in `--requirement` (or made from `--team`/`--identifier`) isn't valid requirement syntax. |
| `no amfi entry matches "…"` | `remove` didn't find it among amfi's own entries. Use the name from `amfi list`. A drop-in is removed by deleting its file. |
| `launchctl bootstrap system … failed` | launchd refused the job. Check `/Library/LaunchDaemons/dev.andre4ik3.amfi.plist` exists and is owned by root. |

If `amfi remove` fails while applying, the entry is already gone from the list. The daemon also
sees the edit to `amfi.plist` and tries again on its own.

## The package won't install

amfi's package stops before installing anything if SIP's debugging restrictions are on. Run
`csrutil status`, turn them off from Recovery ([Installing](install.md#requirements)), and run
the package again. It's also refused on a Mac that isn't Apple Silicon.

For `Miri.pkg`'s own checks, see [Installing Miri.pkg](installer:install.md).
