.PHONY: build install uninstall status check fmt pkg

build:
	cargo build --release

# Build a distributable installer: build/pkg/amfi-<version>.pkg
# Set CODESIGN_ID / PRODUCTSIGN_ID to sign (see scripts/build-pkg.sh).
pkg:
	./scripts/build-pkg.sh

# Build, then install/replace the binary at /usr/local/bin/amfi and start the daemon.
install: build
	sudo ./target/release/amfi install

uninstall:
	sudo ./target/release/amfi uninstall

status:
	./target/release/amfi status

check:
	cargo clippy --all-targets -- -D warnings
	cargo fmt --check

fmt:
	cargo fmt
