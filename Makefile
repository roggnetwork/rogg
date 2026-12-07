.PHONY: all build clean run test fmt setup loadtest lint build-docker systest systest-ggsh systest-linux docs docs-build docs-deploy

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

test: lint
	command -v cargo-nextest >/dev/null || cargo install cargo-nextest --locked
	cargo build --bin rogg-bgpd --bin ggsh
	cargo nextest run --workspace --exclude loadtests --no-fail-fast

fmt:
	cargo fmt

loadtest: setup
	@echo "Building rogg-bgpd and running load tests..."
	cargo build --bin rogg-bgpd --release
	cargo test -p loadtests --release -- --nocapture --test-threads=1

systest: setup
	cargo build --release --bin rogg-bgpd --bin ggsh
	./systests/basic.sh

systest-ggsh: setup
	cargo build --release --bin rogg-bgpd --bin ggsh
	./systests/ggsh.sh

systest-linux: setup
	cargo build --release --bin rogg-bgpd --bin ggsh
	sudo CARGO_TARGET_DIR="$$CARGO_TARGET_DIR" ./systests/linux.sh

# Preview the docs site at http://localhost:1313 (needs hugo and go).
docs:
	hugo server --source docs

docs-build:
	hugo --source docs --minify

# Publish docs.roggnetwork.com. Without ref, the latest release.
docs-deploy:
	gh workflow run docs.yml $(if $(ref),-f ref=$(ref))
