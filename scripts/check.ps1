# Safe project check: formatting, clippy, isolated tests.
# Never runs engines, never touches system networking.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'env.ps1')
Set-Location $env:BYDLO_ROOT
# Cargo prints progress on stderr; Windows PowerShell would treat it as an error. Check exit codes instead.
$ErrorActionPreference = 'Continue'

cargo fmt --all --check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo clippy --workspace --all-targets --locked -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test --workspace --locked
exit $LASTEXITCODE
