# Dot-source this file to keep temp files and Cargo / Python caches inside the checkout.
# Usage: . ./scripts/env.ps1
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$env:BYDLO_ROOT = $root
$env:TMP = Join-Path $root '.tmp/tmp'
$env:TEMP = $env:TMP
$env:TMPDIR = $env:TMP
# Cargo registry and git caches stay in the checkout; toolchains stay with rustup.
$env:CARGO_HOME = Join-Path $root '.tmp/cargo-home'
$env:PIP_CACHE_DIR = Join-Path $root '.tmp/pip-cache'
$env:PYTHONPYCACHEPREFIX = Join-Path $root '.tmp/pycache'
# Development safety lock: real network engines refuse to start while this is set.
# App data of local debug runs stays inside the checkout too.
$env:BYDLO_DATA_DIR = Join-Path $root '.tmp/appdata'
$env:BYDLO_SAFE_DEV = '1'
foreach ($d in @($env:TMP, $env:CARGO_HOME)) {
  New-Item -ItemType Directory -Force -Path $d | Out-Null
}
