# AMFI Exceptions Tool

A tool for selectively granting specific binaries access to private entitlements.

## How does it work?

Based on the technique of [amfi-allow], it turns out `amfid` has a variable
corresponding to whether the build is Apple-internal, and if so, it enables
reading an extra plist[^1] that overrides the default code signing
requirements (aka the requirement of being signed by Apple).

This tool is just a wrapper around that mechanism, that adds a few extra
things:

- A stable drop-in directory, `/Library/AMFI/Exceptions`, where you can throw
  plists that have arbitrary [code requirements]. Useful in package installers
  to write their own requirements there for software they install that needs
  private entitlements

- An `amfi` CLI that can *just* allow any binary with private entitlements to
  run, using `sudo amfi allow ./binary` (it's that easy!)

- A watcher around `amfid`'s lifecycle that makes sure the requirements
  actually went through, and reapplying them if it restarts

- Ensuring that Apple's default requirements for Apple-signed, entitled code,
  remain (to not break normal 3rd-party signed code)

### Why not `amfi_get_out_of_my_way=1`?

Because it disables AMFI *completely*, allowing *any process* to have *any*
private entitlement, with no barriers at all. Furthermore, since it marks all
processes as platform, it can cause unintended breakages, such as crashes in
[Chromium] and [Firefox]:

> In macOS 12.3, Task ports for Platform processes became immovable. With
> amfi_get_out_of_my_way=1 set, all processes are Platform so all task ports
> are immutable. Developers use amfi_get_out_of_my_way=1 at their own risk.

While the above issue can be fixed by also using `ipc_control_port_options=0`,
it underscores the fact that marking all processes as platform binaries is not
a good idea, both from a security perspective of controlling access to private
entitlements, as well as a stability perspective of avoiding Apple adding
future defence-in-depth mitigations to platform binaries.

## Requirements

Of course, it needs at the very least [System Integrity Protection][SIP]
debugging restrictions disabled:

> [!CAUTION]
> **Disabling System Integrity Protection weakens the security of your
> computer.** With System Integrity Protection disabled, the security of your
> computer is downgraded to that of a regular Windows or Linux system, meaning
> **_you alone_ become responsible** for all software that runs on your
> computer and what it does, including malware.

```bash
# from recoveryOS
csrutil enable --without debug
```

The package installer checks that SIP debugging restrictions are disabled
before allowing installation.

Do note that any disablement of SIP, even partially, will disable some things,
notably:

- iOS apps (they are FairPlay-encrypted)
- Apple Pay (it will still work from a paired iPhone/Watch)
- Web DRM in Safari (Netflix in 4K) <!-- TODO: fact check status? -->

To learn more about enabling/disabling System Integrity Protection
restrictions, consult [Apple's developer documentation][SIP].

## Installation

A package installer (`.pkg`) is available that you can build using `make pkg`.
It also includes a component package that you can include in distribution
packages ("metapackages"/`.mpkg`) if your software requires it.

There is also a Nix-Darwin module, that you can include and use like this:

```nix
{ pkgs, ... }:

{
  services.amfi = {
    enable = true;

    paths = [
      "${pkgs.hello}/bin/hello"
      # path to any binary (accessible from build sandbox) that will auto get
      # hashed and added to requirements
    ];

    hashes = [
      "07326075c24502196f893a09628c740b3e769a8f"
      # any arbitrary cdhash, you can get one from `amfi hash ./path/to/binary`
    ];

    requirements = [
      ''identifier = com.example.myapp'' # any binary with this ID is allowed (bad idea..)
      ''anchor trusted'' # any binary signed by *any* trusted cert is allowed (also bad idea..)
      # any arbitrary code requirement
    ];
  };
}
```

## License

[Unlicense].

[amfi-allow]: https://github.com/Lakr233/amfi-allow
[code requirements]: https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html
[Chromium]: https://issues.chromium.org/issues/40212895#comment18
[Firefox]: https://bugzilla.mozilla.org/show_bug.cgi?id=1752507#c9
[SIP]: https://developer.apple.com/documentation/security/disabling-and-enabling-system-integrity-protection
[Unlicense]: https://unlicense.org/
[^1]: `/Library/Preferences/com.apple.security.coderequirements.plist`
