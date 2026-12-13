#!/usr/bin/env bash
# Source this file to keep temp files and Cargo / Python caches inside the checkout.
# Usage: source scripts/env.sh
BYDLO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export BYDLO_ROOT
export TMP="$BYDLO_ROOT/.tmp/tmp"
export TEMP="$TMP"
export TMPDIR="$TMP"
# Cargo registry and git caches stay in the checkout; toolchains stay with rustup.
export CARGO_HOME="$BYDLO_ROOT/.tmp/cargo-home"
export PIP_CACHE_DIR="$BYDLO_ROOT/.tmp/pip-cache"
export PYTHONPYCACHEPREFIX="$BYDLO_ROOT/.tmp/pycache"
# Development safety lock: real network engines refuse to start while this is set.
# App data of local debug runs stays inside the checkout too.
export BYDLO_DATA_DIR="$BYDLO_ROOT/.tmp/appdata"
export BYDLO_SAFE_DEV=1
mkdir -p "$TMP" "$CARGO_HOME"
