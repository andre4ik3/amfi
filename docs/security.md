# Security

amfi lets chosen programs past one check: the one `amfid` makes before a program may carry
restricted entitlements. This page is what that does and doesn't open up.

## What it relies on

| Setting | Needed | Why |
| --- | --- | --- |
| SIP's debugging restrictions | **off** | amfi writes into `amfid` through `task_for_pid`, which they forbid even to root. |
| SIP's filesystem protections | either | amfi writes only under `/Library` and `/usr/local`, which they don't cover. |
| Code-signing enforcement | either | The write goes to data on `amfid`'s heap, not to code. |
| AMFI | on | With AMFI off (`amfi_get_out_of_my_way=1`) there's nothing for amfi to do. |

Turning SIP's debugging restrictions off is the biggest change here, and it's yours, not amfi's:
it lets any root process attach to any other process, system ones included. amfi needs it on
every Mac it runs on. If you only want Miri or Midori, compare it with turning AMFI off, which
[Installing Miri.pkg](installer:install.md) covers.

## What amfi changes

- **One requirement, only ever widened.** The requirement `amfid` enforces becomes
  `(<Apple's stock requirement>) or (<your clauses>)`. Everything Apple's requirement allowed is
  still allowed, and nothing it refused is allowed unless one of your clauses matches it.
- **Only for restricted entitlements.** This is the requirement for carrying restricted
  entitlements. Code signing itself still applies: a program must still be validly signed, and
  an allowed build that's changed and signed again has a new cdhash, which isn't allowed.
- **Unsafe dynamic linking stays off.** amfi always writes `AllowUnsafeDynamicLinking` as `false`.
  Leaving it out would switch it on for every process. `sudo amfi status` shows it.
- **One byte in `amfid`.** amfi finds `amfid`'s internals from the Objective-C runtime on each run
  and checks what it finds before writing; on an unfamiliar layout it stops instead of guessing.
  It writes one flag, and reads it back.

## What an entry allows

| Clause | Allows |
| --- | --- |
| `cdhash H"…"` (`amfi allow <path>`, `--hash`) | Exactly one build of one program. |
| Team and identifier (`--team … --identifier …`) | Every build that team signs, with an Apple-issued certificate, under that identifier. |
| Anything else (`--requirement`, drop-ins) | Whatever it matches. |

Allowing a bundle allows its main executable, not everything in it.

### Broad clauses

A raw clause can be as wide as you write it, up to matching every program on the Mac. amfi only
checks that it compiles. `amfi list` marks every clause that isn't a single cdhash with
`⚠ broad:`, for drop-ins too, so you can see what other packages have added.

## Who can change the allowlist

Only root:

- `amfi allow`, `remove`, `install` and `uninstall` refuse to run without root.
- The daemon only reads files in `/Library/AMFI/Exceptions` that are regular files owned by root
  and not writable by group or others. A file that fails this is skipped and logged.
- Every clause is compiled on its own before it's used, so a crafted string can't break out of
  its clause into the rest of the requirement. A hash passed to `--hash` must be exactly 40 hex
  characters.

A package installer runs as root, so any package you install can add a drop-in file. Check
`amfi list` after installing software you don't know.

## What amfi doesn't do

- It doesn't turn off SIP, AMFI or Gatekeeper, and doesn't modify Apple's code.
- It doesn't let unsigned or tampered code run: `amfi allow` refuses a path whose signature
  doesn't check out.
- It doesn't stop programs already running. Removing an entry affects later launches, though
  `amfid` may keep verdicts it has cached. After the policy file is removed, `amfid` keeps the
  policy it already adopted until it exits.
- Its stale entries don't expire. A rebuilt program replaces its own entry when you allow it again
  by path, but entries added by hash stay until you remove them.

## The tool itself

amfi runs as root and writes to `amfid`, so it has no dependencies: everything it does goes
through macOS's own libraries (libSystem, the Objective-C runtime, Security and CoreFoundation).
It's ad-hoc signed. Its package is unsigned unless built with `PRODUCTSIGN_ID`, and isn't
notarized.
