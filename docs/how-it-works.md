# How it works

amfi doesn't patch any code. It uses a policy mechanism already in `amfid`, and keeps `amfid`
on it. There are three parts: a preference file `amfid` can read, one byte in `amfid`'s memory
that makes it read that file, and a daemon that re-sets the byte whenever `amfid` restarts.

## amfid's requirement

`amfid` keeps its policy in an `AMFIRequirementsManager` object, part of the private
AppleMobileFileIntegrity framework. Its `_restrictedRequirement` is the code requirement a program
must satisfy to carry restricted entitlements. On macOS 27.3 the stock one is:

```text
anchor apple or anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */
```

`amfid` can replace it from `/Library/Preferences/com.apple.security.coderequirements.plist`,
which has two keys it reads:

| Key | amfi writes |
| --- | --- |
| `Entitlements` | `(<stock requirement>) or (<clause>) or …` |
| `AllowUnsafeDynamicLinking` | Always `false`. Setting `Entitlements` alone turns unsafe dynamic linking on and unrestricts every process, so this key is required. |

amfi adds a third, `ManagedBy` = `dev.andre4ik3.amfi`, to mark the file as its own. If
`ManagedBy` names another tool, amfi refuses to overwrite or delete the file. A file without
`ManagedBy` counts as nobody's, and amfi replaces it.

The stock half is read at run time from the framework, not hardcoded, so the result is always
the stock requirement plus your clauses: strictly more permissive than stock, never less.

## The gate

`amfid` only honours that file when its `_isRunningInternalBuild` flag is set. That flag is the
cached answer to whether this is an Apple-internal build, and on a production Mac it's 0. amfi
writes a 1 into it, in the running `amfid`. It's a field in an object on `amfid`'s heap, not
code, so code-signing enforcement (`vm.cs_system_enforcement`) doesn't stand in the way.

To find it, amfi:

1. loads the AppleMobileFileIntegrity framework into its own process and reads the offsets of
   `_restrictedRequirement`, `_allowUnsafeDynamicLinking` and `_isRunningInternalBuild` from the
   Objective-C runtime;
2. decodes `+[AMFIRequirementsManager sharedManager]` to find the static slot holding the shared
   object. The slot is in the dyld shared cache, at the same address in every process;
3. takes `amfid`'s task port with `task_for_pid` (root, with SIP's debugging restrictions off),
   reads the object pointer from that slot, and checks that it really is an
   `AMFIRequirementsManager` and that both flags read as booleans.

If any step fails, amfi stops with `this macOS build is not supported (amfid layout changed)`
rather than writing anywhere. The write is one byte, read back afterwards to confirm it took.

If `amfid` isn't running, amfi starts it by running its own binary with the hidden `--nop`
argument: checking an ad-hoc signature makes the kernel ask `amfid`, which launches it. If that's
not enough, it asks launchd (`launchctl kickstart system/com.apple.MobileFileIntegrity`).

## Applying the policy

`amfi allow`, `amfi remove` and the daemon all apply the policy the same way:

1. Read every clause from `/Library/AMFI/Exceptions`, skipping files and clauses that fail the
   [rules](drop-ins.md#rules-the-daemon-applies). Compile the combined requirement and check it
   compiles, the same parse `amfid` does.
2. Write the preference file (atomically, root:wheel, mode 644).
3. Attach to `amfid`, set the gate, and touch the preference file, which launchd watches for
   `amfid`'s job.
4. Wait up to 3 seconds for `amfid` to adopt it: `_restrictedRequirement` changes, unsafe linking
   stays off, the gate stays set.
5. If it hasn't, restart `amfid` (`launchctl kickstart -k system/com.apple.MobileFileIntegrity`)
   and wait up to 10 seconds for the new one to adopt it. A long-running `amfid` doesn't re-read
   the file; a new one does.

If that fails too, the command reports `amfid did not adopt the policy`. `amfi allow` then removes
the entry it just added. (If that entry had replaced an older one for the same program, the older
one isn't restored.)

## The daemon

`amfid` starts on demand and exits when idle or under memory pressure. Every new `amfid` starts
with the gate at 0 and Apple's stock requirement, so a one-time write isn't enough. The daemon,
`/usr/local/bin/amfi daemon`, keeps it set:

| Event | What it does |
| --- | --- |
| Start | Creates `/Library/AMFI/Exceptions` if missing and applies the policy |
| `amfid` exits | Applies the policy to the new `amfid`, without restarting it |
| `/Library/AMFI/Exceptions` changes | Applies the policy, restarting `amfid` if needed |

It sleeps in `kevent()` between events and doesn't poll. Before applying, it compares the
compiled requirement and `amfid`'s pid with what it last applied, and does nothing if both match.

Its job, `/Library/LaunchDaemons/dev.andre4ik3.amfi.plist`:

| Key | Value |
| --- | --- |
| `Label` | `dev.andre4ik3.amfi` |
| `ProgramArguments` | `/usr/local/bin/amfi daemon` |
| `RunAtLoad`, `KeepAlive` | `true`: started at boot, restarted if it exits |
| `ProcessType` | `Interactive` |
| `StandardOutPath`, `StandardErrorPath` | `/Library/Logs/dev.andre4ik3.amfi.log` |

## At boot

The policy lives in `amfid`'s memory, so it's gone after every restart. At boot, launchd starts
the daemon (`RunAtLoad`) and it applies the policy. Until then, `amfid` uses the stock
requirement and refuses allowed programs.

`ProcessType` is `Interactive` so the daemon isn't held back while the system starts. With
`Background`, as in earlier versions, it applied the policy about 27 seconds late.

## After an amfid restart

Between a new `amfid` starting and the daemon setting its gate there's a short window in which
allowed programs are refused. A program launched in that window fails once; launching it again
works.

## Older versions

Before the drop-in directory, amfi kept its entries in the `dev.andre4ik3.amfi` preference
domain. If `/Library/AMFI/Exceptions/amfi.plist` doesn't exist, amfi moves any entries from there
into it, once, when the daemon starts.
