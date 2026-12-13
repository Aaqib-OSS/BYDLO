#!/usr/bin/env bash
# Safe project check: hook self-test, formatting, clippy, isolated tests.
# Never runs engines, never touches system networking.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$root/scripts/env.sh"
cd "$root"

bash scripts/test-hooks.sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
