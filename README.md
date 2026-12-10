# amfi

Allowlist ad-hoc signed binaries to carry Apple-private (`com.apple.private.*`) entitlements on
macOS, without patching any code. `amfi` adds a build's cdhash to the requirement `amfid` enforces
for restricted entitlements, and a daemon keeps `amfid` on that policy across restarts and boots.
Nothing else on the machine is loosened. It's what lets locally built Miri and Midori run.

The documentation is an mdBook in [`docs/`](docs/index.md): `./docs.sh` serves it,
`./docs.sh build` writes it to `book/`.

## Requirements

- Apple Silicon.
- SIP's debugging restrictions off: `csrutil disable`, or `csrutil enable --without debug`.
- `sudo` for everything that changes the policy.

## Install

```sh
make pkg && sudo installer -pkg build/pkg/amfi-*.pkg -target /   # the package
```

On nix-darwin, enable `services.amfi` from the flake's module instead of the package.

## Use

```sh
sudo amfi allow ./MyApp.app            # a bundle's main executable, or a Mach-O file
sudo amfi allow --hash <cdhash>        # a raw cdhash
amfi list
sudo amfi remove com.example.myapp     # by name (as list shows it), path, or cdhash
sudo amfi status
```

Uninstall by removing the package's files (or disabling `services.amfi`); see
[Removing](docs/install.md#removing).

Other packages can allow their own code by installing a plist with a `Requirements` array into
`/Library/AMFI/Exceptions/`; see [Drop-in files](docs/drop-ins.md).
