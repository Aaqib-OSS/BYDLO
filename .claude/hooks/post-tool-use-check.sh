#!/usr/bin/env bash
# PostToolUse (Write|Edit|Bash): cheap, safe repository policy checks.
# Never runs engines and never touches the network.
input="$(cat)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
problems=()

for forbidden in AGENTS.md .agents .codex .Codex .cursor; do
  [ -e "$root/$forbidden" ] && problems+=("forbidden agent-specific path exists: $forbidden (CLAUDE.md is the only instruction file)")
done

if printf '%s' "$input" | grep -q 'git commit'; then
  if git -C "$root" rev-parse --verify HEAD >/dev/null 2>&1; then
    msg="$(git -C "$root" log -1 --format=%B 2>/dev/null)"
    if printf '%s' "$msg" | grep -qiE 'co-authored-by:.*(claude|anthropic|openai|copilot|gpt|codex|noreply@anthropic)|generated with \[?claude'; then
      problems+=("last commit message contains AI attribution - forbidden by CLAUDE.md section 6")
    fi
  fi
fi

# Inspect the working copy of staged, unstaged and new Rust sources.
while IFS= read -r -d '' path; do
  case "$path" in
    */tests/*|*/tests.rs|*/test.rs|*_test.rs|*_tests.rs) continue ;;
    *.rs) ;;
    *) continue ;;
  esac
  file="$root/$path"
  [[ -f "$file" && ! -L "$file" ]] || continue
  # Rustfmt puts the closing brace of a top-level test module in column one.
  hit="$(awk '
    /^#\[cfg\(test\)\]/ { test_attr = 1; next }
    test_attr && /^mod [[:alnum:]_]+ \{/ { in_tests = 1 }
    { test_attr = 0 }
    in_tests { if (/^}/) in_tests = 0; next }
    /"[A-Za-z]:\\\\/ { print NR ":" $0; exit }
  ' "$file")"
  if [[ -n "$hit" ]]; then
    problems+=("possible hardcoded absolute path: $path:$hit")
  fi
done < <(
  git -C "$root" diff --name-only -z --diff-filter=ACMRT HEAD -- crates apps
  git -C "$root" ls-files -z --others --exclude-standard -- crates apps
)

if [ ${#problems[@]} -gt 0 ]; then
  printf 'BYDLO policy check:\n' >&2
  printf ' - %s\n' "${problems[@]}" >&2
  exit 2
fi
exit 0
