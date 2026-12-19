.PHONY: all build clean run test fmt fuzz setup loadtest lint build-docker systest systest-ggsh systest-linux test-freebsd ci site site-build site-deploy

all: setup
	cargo build --release

setup:
	./script/setup-protoc.sh

build:
ifndef version
	$(error version is required. Usage: make build version=v0.1.0 [platform=linux/amd64])
endif
	./script/build.sh $(version) $(platform)

build-docker: build
ifndef version
	$(error version is required. Usage: make build-docker version=v0.1.0 [platform=linux/amd64])
endif
	./docker/build.sh $(version) $(platform)

clean:
	cargo clean

run: setup
	cargo run

lint: setup
	cargo clippy --all-targets --all-features -- -D warnings
	cp Cargo.lock fuzz/Cargo.lock
	cargo clippy --manifest-path fuzz/Cargo.toml --target-dir target --all-targets -- -D warnings

test: lint
	command -v cargo-nextest >/dev/null || cargo install cargo-nextest --locked
	cargo build --bin ggbgpd --bin ggsh
	cargo nextest run --workspace --exclude loadtests --no-fail-fast
	cargo test --manifest-path fuzz/Cargo.toml --target-dir target --lib
	cargo build --release --bin ggbgpd --bin ggsh
	./systests/basic.sh
	./systests/ggsh.sh

# Everything CI runs: make test plus the Linux system tests (needs sudo).
ci: test systest-linux

# FreeBSD CI tests in the Lima VM "freebsd" (see docs/contributing.md).
test-freebsd:
	./script/test-freebsd-lima.sh

fmt:
	cargo fmt
	cargo fmt --manifest-path fuzz/Cargo.toml

# Fuzz one target (needs nightly and cargo-fuzz): make fuzz target=bgp_message
fuzz:
ifndef target
	$(error target is required. Usage: make fuzz target=bgp_message)
endif
	cp Cargo.lock fuzz/Cargo.lock
	cargo +nightly fuzz run --fuzz-dir fuzz -O --debug-assertions $(target) -- \
		$$(f=fuzz/dict/$(target).dict; [ -f $$f ] || f=fuzz/dict/bgp.dict; case $(target) in bgp_*|session|conf_parse) echo -dict=$$f;; esac)

loadtest: setup
	@echo "Building ggbgpd and running load tests..."
	cargo build --bin ggbgpd --release
	cargo test -p loadtests --release -- --nocapture --test-threads=1

systest: setup
	cargo build --release --bin ggbgpd --bin ggsh
	./systests/basic.sh

systest-ggsh: setup
	cargo build --release --bin ggbgpd --bin ggsh
	./systests/ggsh.sh

systest-linux: setup
	cargo build --release --bin ggbgpd --bin ggsh
	sudo CARGO_TARGET_DIR="$$CARGO_TARGET_DIR" ./systests/linux.sh

# Preview ggrt.roggnet.com at http://localhost:1313 (needs hugo and go).
site:
	hugo server --source site

site-build:
	hugo --source site --minify

# Publish ggrt.roggnet.com. Without ref, the latest release.
site-deploy:
	gh workflow run site.yml $(if $(ref),-f ref=$(ref))
