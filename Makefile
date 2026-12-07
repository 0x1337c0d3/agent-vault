# Agent Vault — Top-Level Makefile
# Supports macOS (Apple Silicon Virtualization.framework) and Linux/Cross-Platform builds.
# Compatible with macOS built-in GNU Make 3.81+.

SHELL := /bin/bash

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

ifeq ($(filter arm64 aarch64,$(UNAME_M)),)
GUEST_ARCH ?= x86_64
else
GUEST_ARCH ?= aarch64
endif

PROFILE    ?= release
APP_CONFIG ?= Debug
PREFIX     ?= $(HOME)/.local

GUEST_RUST_TARGET := $(GUEST_ARCH)-unknown-linux-musl
CARGO_PROFILE_ARG := $(if $(filter debug,$(PROFILE)),,--release)

GUEST_KERNEL    := guest/out/vmlinuz
GUEST_INITRAMFS := guest/out/initramfs.cpio.gz
GUEST_SOURCES   := guest/build-rootfs.sh \
                   guest/assemble_rootfs.py \
                   crates/vault-guestd/Cargo.toml \
                   crates/vault-guestd/src/main.rs

ifeq ($(UNAME_S),Darwin)
CLI_BIN := $(if $(filter debug,$(PROFILE)),target/cli/agent-vault-debug,target/cli/agent-vault)
else
CLI_BIN := target/$(if $(filter debug,$(PROFILE)),debug,release)/agent-vault
endif

.DEFAULT_GOAL := all

.PHONY: all help setup bootstrap check-prereqs \
        build guest rust cli cli-debug app app-release app-mas xcode tauri tauri-dev \
        install uninstall setup-agents \
        test smoke-test test-vm test-all check lint clippy fmt fmt-check \
        clean clean-rust clean-guest clean-macos clean-tauri distclean

all: build

help:
	@printf "Agent Vault Build System (%s / %s)\n\n" "$(UNAME_S)" "$(UNAME_M)"
	@printf "Initial Setup (Cold Git Clone):\n"
	@printf "  make setup          Verify tools, install Rust cross-targets, fetch crates, and build guest VM image\n"
	@printf "  make check-prereqs  Check required and optional host build tools\n\n"
	@printf "Build Targets:\n"
	@printf "  make build          Build guest image (if needed), Rust workspace, and host CLI [default]\n"
	@printf "  make guest          Force rebuild Linux kernel + initramfs (guest/out/)\n"
	@printf "  make rust           Build Rust workspace crates and C FFI staticlib\n"
	@printf "  make cli            Build standalone agent-vault CLI (macOS Virtualization.framework / Linux KVM)\n"
	@printf "  make cli-debug      Build debug CLI with LLDB entitlements and .dSYM bundle (macOS)\n"
	@printf "  make app            Build native SwiftUI AgentVault.app (%s) via XcodeGen + xcodebuild\n" "$(APP_CONFIG)"
	@printf "  make app-release    Build Release AgentVault.app\n"
	@printf "  make app-mas        Build Mac App Store Release AgentVault.app (sandboxed CLI + App Group)\n"
	@printf "  make xcode          Regenerate macos/AgentVault.xcodeproj from macos/project.yml\n"
	@printf "  make tauri          Build cross-platform Tauri v2 frontend and Rust desktop shell\n"
	@printf "  make install        Build CLI and symlink into $(PREFIX)/bin\n"
	@printf "  make uninstall      Remove CLI symlinks from $(PREFIX)/bin\n"
	@printf "  make setup-agents   Hook Claude Desktop, Cursor, VS Code, Windsurf, Zed, Codex & SSH (REPO=...)\n\n"
	@printf "Test & Quality Targets:\n"
	@printf "  make test           Run Cargo workspace unit & integration test suite\n"
	@printf "  make smoke-test     Boot live zero-NIC VZVirtualMachine E2E smoke test (macOS arm64)\n"
	@printf "  make test-all       Run workspace unit tests + live hypervisor smoke test\n"
	@printf "  make check          Fast type-check across the Cargo workspace\n"
	@printf "  make lint           Run clippy across all workspace targets\n"
	@printf "  make fmt            Format all Rust code with rustfmt\n"
	@printf "  make fmt-check      Check Rust formatting without modifying files\n\n"
	@printf "Clean Targets:\n"
	@printf "  make clean          Remove Rust, guest, macOS Xcode, and Tauri build outputs\n"
	@printf "  make distclean      Remove all build outputs, caches, and tauri/node_modules\n\n"
	@printf "Variables:\n"
	@printf "  PROFILE=%-11s (release | debug)\n" "$(PROFILE)"
	@printf "  APP_CONFIG=%-8s (Debug | Release)\n" "$(APP_CONFIG)"
	@printf "  GUEST_ARCH=%-8s (aarch64 | x86_64)\n" "$(GUEST_ARCH)"
	@printf "  PREFIX=%s\n" "$(PREFIX)"

# ---------------------------------------------------------------------------
# Cold Clone Setup & Prerequisites
# ---------------------------------------------------------------------------

check-prereqs:
	@echo "==> Checking required host tools..."
	@missing=0; \
	for cmd in rustc cargo rustup python3; do \
		if command -v "$$cmd" >/dev/null 2>&1; then \
			printf "  [ok]      %-12s (%s)\n" "$$cmd" "$$(command -v "$$cmd")"; \
		else \
			printf "  [MISSING] %-12s\n" "$$cmd" >&2; \
			missing=1; \
		fi; \
	done; \
	if [ "$(UNAME_S)" = "Darwin" ]; then \
		for cmd in swiftc codesign; do \
			if command -v "$$cmd" >/dev/null 2>&1; then \
				printf "  [ok]      %-12s (%s)\n" "$$cmd" "$$(command -v "$$cmd")"; \
			else \
				printf "  [MISSING] %-12s (install Xcode Command Line Tools: xcode-select --install)\n" "$$cmd" >&2; \
				missing=1; \
			fi; \
		done; \
	fi; \
	for opt in xcodegen xcodebuild bun; do \
		if command -v "$$opt" >/dev/null 2>&1; then \
			printf "  [opt:ok]  %-12s (%s)\n" "$$opt" "$$(command -v "$$opt")"; \
		else \
			printf "  [opt:--]  %-12s (optional)\n" "$$opt"; \
		fi; \
	done; \
	if [ "$$missing" -ne 0 ]; then \
		echo "error: missing required prerequisites above." >&2; \
		exit 1; \
	fi

setup: check-prereqs
	@echo "==> Configuring Rust targets & linker components..."
	@if [ "$(UNAME_S)" = "Darwin" ] && [ "$(GUEST_ARCH)" = "aarch64" ]; then \
		if ! rustup target list --installed | grep -q "^aarch64-apple-darwin$$"; then \
			rustup target add aarch64-apple-darwin; \
		fi; \
	fi
	@if ! rustup target list --installed | grep -q "^$(GUEST_RUST_TARGET)$$"; then \
		rustup target add "$(GUEST_RUST_TARGET)"; \
	fi
	@sysroot="$$(rustc --print sysroot)"; \
	if [ -z "$$(find "$$sysroot" -name rust-lld 2>/dev/null | head -n 1)" ]; then \
		echo "==> Installing llvm-tools component for rust-lld..."; \
		rustup component add llvm-tools || rustup component add llvm-tools-preview; \
	fi
	@echo "==> Fetching Cargo workspace dependencies..."
	cargo fetch --locked
	@if command -v bun >/dev/null 2>&1 && [ -f tauri/package.json ]; then \
		echo "==> Installing Tauri frontend dependencies (bun)..."; \
		(cd tauri && bun install --frozen-lockfile); \
	fi
	@if [ "$(UNAME_S)" = "Darwin" ] && [ ! -f macos/AgentVault.xcodeproj/project.pbxproj ] && command -v xcodegen >/dev/null 2>&1; then \
		echo "==> Generating macos/AgentVault.xcodeproj..."; \
		(cd macos && xcodegen generate); \
	fi
	@echo "==> Building guest Linux kernel & initramfs ($(GUEST_ARCH))..."
	./guest/build-rootfs.sh "$(GUEST_ARCH)"
	@echo "==> Cold-clone setup complete! Run 'make build' or 'make test' next."

bootstrap: setup

# ---------------------------------------------------------------------------
# Build Targets
# ---------------------------------------------------------------------------

# Ensure guest image rebuilds if vmlinuz was deleted while initramfs remained.
ifeq ($(wildcard $(GUEST_KERNEL)),)
.PHONY: $(GUEST_INITRAMFS)
endif

ifeq ($(UNAME_S),Darwin)
build: $(GUEST_INITRAMFS) rust cli
else
build: $(GUEST_INITRAMFS) rust
endif

guest:
	./guest/build-rootfs.sh "$(GUEST_ARCH)"

$(GUEST_INITRAMFS): $(GUEST_SOURCES)
	./guest/build-rootfs.sh "$(GUEST_ARCH)"

rust:
	cargo build --workspace $(CARGO_PROFILE_ARG)
ifeq ($(UNAME_S),Darwin)
ifeq ($(GUEST_ARCH),aarch64)
	./scripts/build-rust.sh "$(PROFILE)"
endif
endif

cli: $(GUEST_INITRAMFS) rust
ifeq ($(UNAME_S),Darwin)
	./scripts/build-cli.sh "$(PROFILE)"
else
	cargo build $(CARGO_PROFILE_ARG) -p vault-vmm --bin agent-vault
endif

cli-debug: $(GUEST_INITRAMFS)
ifeq ($(UNAME_S),Darwin)
	./scripts/build-cli.sh debug
else
	@echo "error: standalone Virtualization.framework CLI is macOS-only." >&2
	@exit 1
endif

install: cli
	mkdir -p "$(PREFIX)/bin"
	ln -sf "$(CURDIR)/$(CLI_BIN)" "$(PREFIX)/bin/$(notdir $(CLI_BIN))"
	@echo "==> Installed symlink: $(PREFIX)/bin/$(notdir $(CLI_BIN)) -> $(CURDIR)/$(CLI_BIN)"

uninstall:
	rm -f "$(PREFIX)/bin/agent-vault" "$(PREFIX)/bin/agent-vault-debug"
	@echo "==> Removed agent-vault symlinks from $(PREFIX)/bin"

REPO ?= .
setup-agents:
	./scripts/setup-desktop-agents.sh -C "$(REPO)"

xcode:
	@command -v xcodegen >/dev/null 2>&1 || { echo "error: xcodegen is required (brew install xcodegen)" >&2; exit 1; }
	cd macos && xcodegen generate

app: $(GUEST_INITRAMFS)
ifeq ($(UNAME_S),Darwin)
	@command -v xcodegen >/dev/null 2>&1 || { echo "error: xcodegen is required (brew install xcodegen)" >&2; exit 1; }
	@test -f target/cli/agent-vault || ./scripts/build-cli.sh release
	./scripts/build-app.sh "$(APP_CONFIG)"
else
	@echo "error: AgentVault.app requires macOS with Xcode." >&2
	@exit 1
endif

app-release:
	$(MAKE) app APP_CONFIG=Release

app-mas: $(GUEST_INITRAMFS)
ifeq ($(UNAME_S),Darwin)
	@command -v xcodegen >/dev/null 2>&1 || { echo "error: xcodegen is required (brew install xcodegen)" >&2; exit 1; }
	@test -f target/cli/agent-vault || ./scripts/build-cli.sh release
	./scripts/build-app.sh Release --app-store
else
	@echo "error: AgentVault.app requires macOS with Xcode." >&2
	@exit 1
endif

tauri: $(GUEST_INITRAMFS)
	@command -v bun >/dev/null 2>&1 || { echo "error: bun is required to build Tauri frontend (https://bun.sh)" >&2; exit 1; }
	cd tauri && bun install --frozen-lockfile && bun run build
	cargo build --manifest-path tauri/src-tauri/Cargo.toml $(CARGO_PROFILE_ARG)

tauri-dev: $(GUEST_INITRAMFS)
	@command -v bun >/dev/null 2>&1 || { echo "error: bun is required (https://bun.sh)" >&2; exit 1; }
	cd tauri && bun install && bunx @tauri-apps/cli dev

# ---------------------------------------------------------------------------
# Test, Verification & Code Quality
# ---------------------------------------------------------------------------

test:
	cargo test --workspace

smoke-test: $(GUEST_INITRAMFS)
ifeq ($(UNAME_S),Darwin)
	./scripts/smoke-test-vm.sh
else
	@echo "error: smoke-test uses macOS Virtualization.framework." >&2
	@exit 1
endif

test-vm: smoke-test

ifeq ($(UNAME_S),Darwin)
test-all: test smoke-test
else
test-all: test
endif

check:
	cargo check --workspace --all-targets

lint:
	cargo clippy --workspace --all-targets -- -D warnings
	@if rustup target list --installed 2>/dev/null | grep -q "^$(GUEST_RUST_TARGET)$$"; then \
		cargo clippy -p vault-guestd --target "$(GUEST_RUST_TARGET)" --all-targets -- -D warnings; \
	fi

clippy: lint

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

# ---------------------------------------------------------------------------
# Clean Targets
# ---------------------------------------------------------------------------

clean-rust:
	cargo clean
	rm -rf target/cli target/linker-bin target/vault-vm-smoke target/smoke.entitlements

clean-guest:
	rm -rf guest/out guest/__pycache__

clean-macos:
	rm -rf macos/Build macos/DerivedData

clean-tauri:
	rm -rf tauri/dist tauri/src-tauri/target

clean: clean-rust clean-guest clean-macos clean-tauri

distclean: clean
	rm -rf target tauri/node_modules
