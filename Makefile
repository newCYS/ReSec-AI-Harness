# Merge gate (AGENTS.md): fmt + clippy + xtask gates + test + release build must pass before every merge.
check: xtask-gates shard-gates
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace
	cargo build --release --workspace

# Fast CI check target mirroring cargo xtask ci
ci:
	cargo xtask ci

# Xtask architectural & integrity gates
xtask-gates:
	cargo xtask layers
	cargo xtask locks
	cargo xtask secrets
	cargo xtask notices

# CI test shard tooling validation
shard-gates:
	python3 scripts/test_ci_test_shard.py
	python3 scripts/test_ci_pr_crates.py
	python3 scripts/test_ci_test_shard_summary.py

deny:
	@command -v cargo-deny >/dev/null 2>&1 || { echo "cargo-deny not installed (cargo install cargo-deny --locked)"; exit 1; }
	cargo deny --all-features --workspace check advisories licenses

windows-cross:
	@rustup target list --installed | grep -q x86_64-pc-windows-gnu || { echo "x86_64-pc-windows-gnu target not installed (rustup target add x86_64-pc-windows-gnu)"; exit 1; }
	cargo check --workspace --target x86_64-pc-windows-gnu --all-targets
	cargo clippy --workspace --target x86_64-pc-windows-gnu --all-targets -- -D warnings

windows-msvc-cross:
	@rustup target list --installed | grep -q x86_64-pc-windows-msvc || { echo "x86_64-pc-windows-msvc target not installed (rustup target add x86_64-pc-windows-msvc)"; exit 1; }
	@command -v cargo-xwin >/dev/null 2>&1 || { echo "cargo-xwin not installed (cargo install cargo-xwin --locked; it provisions the MSVC CRT + expects clang-cl/llvm-lib on PATH)"; exit 1; }
	cargo xwin check --workspace --target x86_64-pc-windows-msvc --all-targets

.PHONY: check ci xtask-gates shard-gates deny windows-cross windows-msvc-cross
