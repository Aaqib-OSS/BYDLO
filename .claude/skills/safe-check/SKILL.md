---
name: safe-check
description: Verify a BYDLO change through GitHub Actions. Agents never build or test on the local machine; use this after code changes or before asking for review.
---

# safe-check

Agents never build or test locally (`AGENTS.md`, section 0): no `cargo build/check/clippy/test/run`,
no `scripts/check.*`, no Gradle, no app launches.

1. Locally only `cargo fmt --all` (no compilation) after `source scripts/env.sh` (PowerShell: `. ./scripts/env.ps1`).
2. Commit, push the task branch and open (or update) its PR. `rust.yml` runs `fmt`, `clippy -D warnings`,
   tests on Windows and Linux, the macOS cross-check and `cargo deny`.
3. Read the results with `gh pr checks <pr>` and `gh run view <run> --log-failed`; fix from the logs and push again.
4. Green CI proves the code, not the product. If the change touches import, connection, defaults, tools or the interface,
   follow the path of a new user with default settings and name what only a person can check.
5. Report the real result. Never claim checks that did not run or have not finished.

Never trigger workflows that run real engines outside the e2e rules of ADR-0008.
