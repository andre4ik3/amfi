.PHONY: build install uninstall status check fmt

build:
	cargo build --release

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
