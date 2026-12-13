---
name: safe-check
description: Build BYDLO and run the isolated tests with the network safety lock on. Use after code changes or before committing. Never starts engines or touches system networking.
---

# safe-check

1. `source scripts/env.sh` (PowerShell: `. ./scripts/env.ps1`) — keeps caches in `.tmp/` and sets `BYDLO_SAFE_DEV=1`.
2. `bash scripts/check.sh` (PowerShell: `./scripts/check.ps1`) — hook self-test, `cargo fmt --check`,
   `cargo clippy -D warnings`, `cargo test`.
3. Report the real result (pass/fail counts). Never claim checks that did not run.

Never run real engines; never run Zapret / tg-ws-proxy / VPN binaries; never change DNS, routes,
firewall, system proxy, or existing VPN / mesh-network clients. To look at the app, run it in Mock Mode only:
`cargo run -p bydlo -- --mock`.
