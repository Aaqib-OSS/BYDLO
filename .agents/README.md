# .agents inventory

| Path | Kind | Purpose |
|------|------|---------|
| `settings.json` | registration | Registers the hooks; sets `BYDLO_SAFE_DEV=1` for agent shells. |
| `hooks/pre-tool-use-network-guard.sh` | PreToolUse (Bash) | Blocks commands that could start tunnels / Zapret or change routes, DNS, services, system proxy, or control existing VPN / mesh clients. |
| `hooks/post-tool-use-check.sh` | PostToolUse (Write/Edit/Bash) | Policy checks: no `.codex` / `.Codex` / `.cursor`, no AI attribution in commits, no hardcoded drive paths in Rust sources. |
| `skills/safe-check/SKILL.md` | skill | How to verify a change: push and read the GitHub Actions results. Agents never build locally. |
| `skills/code-review/SKILL.md` | skill | Static review of BYDLO from first launch to the visible result. Use `flows` to compare two paths to the same goal, `ui` for interface and accessibility, or `recheck` for previous fixes. Maintainer invocation only. Publishing issues or comments requires authorization. |
| `skills/frontend-design/SKILL.md` | skill | Anthropic frontend-design 1.1.1. Design direction, typography, accessibility and visual critique. Apache-2.0 terms are included beside the skill. |

Claude Code discovers project skills in `.claude/skills/`; they need no entry in the hook settings.

Hooks are Bash scripts. On Windows they need Git Bash (or another bash) on `PATH`.
No hook builds the project: builds and tests run only in GitHub Actions (`AGENTS.md`, section 0).
`.claude` is a symlink to this directory, so Claude Code finds the same files. No other agent-specific directories are allowed (see `AGENTS.md`).
