.PHONY: build status check fmt pkg

build:
	cargo build --release

pkg:
	./scripts/build-pkg.sh

status:
	./target/release/amfi status

check:
	cargo clippy --all-targets -- -D warnings
	cargo fmt --check

fmt:
	cargo fmt
