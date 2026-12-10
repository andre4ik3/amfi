.PHONY: build status check fmt pkg

build:
	cargo build --release

# Build a distributable installer: build/pkg/amfi-<version>.pkg
# Set CODESIGN_ID / PRODUCTSIGN_ID to sign (see scripts/build-pkg.sh).
# Installation is the package or the nix-darwin module; the tool no longer
# installs its own LaunchDaemon.
pkg:
	./scripts/build-pkg.sh

status:
	./target/release/amfi status

check:
	cargo clippy --all-targets -- -D warnings
	cargo fmt --check

fmt:
	cargo fmt
