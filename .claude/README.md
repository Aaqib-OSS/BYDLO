# .claude inventory

| Path | Kind | Purpose |
|------|------|---------|
| `settings.json` | registration | Registers the hooks; sets `BYDLO_SAFE_DEV=1` for agent shells. |
| `hooks/pre-tool-use-network-guard.sh` | PreToolUse (Bash) | Blocks commands that could start tunnels / Zapret or change routes, DNS, services, system proxy, or control existing VPN / mesh clients. |
| `hooks/post-tool-use-check.sh` | PostToolUse (Write/Edit/Bash) | Policy checks: no `AGENTS.md` / `.codex` / `.cursor`, no AI attribution in commits, no hardcoded drive paths in Rust sources. |
| `hooks/stop-build-check.sh` | Stop | `scripts/check.sh` (fmt, clippy, isolated tests; safety lock on). Skips when no Rust file changed. |
| `skills/safe-check/SKILL.md` | skill | How to build and test safely. |
| `skills/frontend-design/SKILL.md` | skill | Anthropic frontend-design 1.1.1. Design direction, typography, accessibility and visual critique. Apache-2.0 terms are included beside the skill. |

Claude Code discovers project skills in `.claude/skills/`; they need no entry in the hook settings.
Skills of the C# 0.4 code base (engine checklist, Avalonia UX, update-key rotation, dependency audit) live in the
`legacy/0.4` branch.

Hooks are Bash scripts. On Windows they need Git Bash (or another bash) on `PATH`.
If a client does not execute registered hooks, run `bash scripts/check.sh` manually.
No other agent-specific directories are allowed (see `CLAUDE.md`).
