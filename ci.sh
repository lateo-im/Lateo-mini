#!/usr/bin/env bash
set -euo pipefail

cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
cargo audit

if command -v sntrup1277-keypair >/dev/null 2>&1 || command -v mceliece8192128f-keypair >/dev/null 2>&1; then
    (
        cd tools/interop
        cargo build --release
        if command -v sntrup1277-keypair >/dev/null 2>&1; then
            ./run.sh target/release/interop s 200
        fi
        if command -v mceliece8192128f-keypair >/dev/null 2>&1; then
            ./run.sh target/release/interop m 10
        fi
    )
fi
