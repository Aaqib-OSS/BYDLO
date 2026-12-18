#!/usr/bin/env bash
# Self-test for the PreToolUse network guard. Only feeds JSON to the hook; executes nothing it describes.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
hook="$root/.claude/hooks/pre-tool-use-network-guard.sh"
fail=0

check() {
  local expected="$1" cmd="$2"
  local json
  json="$(printf '{"tool_name":"Bash","tool_input":{"command":"%s"}}' "$cmd")"
  printf '%s' "$json" | bash "$hook" >/dev/null 2>&1
  local code=$?
  if [ "$code" != "$expected" ]; then
    echo "FAIL (expected $expected, got $code): $cmd"
    fail=1
  fi
}

# Must be blocked (exit 2)
check 2 './general.bat'
check 2 'cmd /c general (ALT).bat'
check 2 'service.bat admin'
check 2 'bin/winws.exe --wf-tcp=80'
check 2 'sing-box run -c config.json'
check 2 'wg-quick up wg0'
check 2 'netsh interface show'
check 2 'route add 0.0.0.0 mask 0.0.0.0 10.0.0.1'
check 2 'sc create zapret binPath= x'
check 2 'tailscale down'
check 2 'systemctl stop openvpn'
check 2 'cargo test -p bydlo-runtime --test e2e -- --ignored'
check 2 'BYDLO_E2E=1 GITHUB_ACTIONS=true cargo test'

# Must be allowed (exit 0)
check 0 'cp general.bat tests/fixtures/'
check 0 'grep -n winws.exe service.bat'
check 0 'cargo test --workspace'
check 0 'git status'
check 0 'gh workflow run e2e.yml'

if [ "$fail" = 0 ]; then
  echo "network guard self-test: OK"
fi

# Exercise real Git file selection without touching the developer's index.
(
  set -eu
  unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
  mkdir -p "$root/.tmp"
  repo="$(mktemp -d "$root/.tmp/post-hook.XXXXXXXX")"
  trap 'rm -rf -- "$repo"' EXIT
  cd "$repo"
  git init -q
  git config core.autocrlf false
  mkdir -p .claude/hooks crates/example/src apps/example/tests
  cp "$root/.claude/hooks/post-tool-use-check.sh" .claude/hooks/
  fixture='const PATH: &str = "C:\\x.inf";'
  echo "$fixture" > crates/example/src/unchanged.rs
  touch AGENTS.md crates/example/src/lib.rs
  git add .
  git -c core.hooksPath=/dev/null -c commit.gpgSign=false -c user.name=Test -c user.email=test@example.invalid commit -qm baseline

  check_post() {
    local code=0 output
    output="$(bash .claude/hooks/post-tool-use-check.sh </dev/null 2>&1)" || code=$?
    if [[ $code != "$1" || "$output" != *"$2"* ]]; then
      echo "FAIL post-tool-use ($1 $2): got $code $output"
      exit 1
    fi
  }
  check_post 0 ""
  echo "$fixture" > crates/example/src/tests.rs
  echo "$fixture" > apps/example/tests/import.rs
  printf '%s\n' '#[cfg(test)]' 'mod tests {' "    $fixture" '}' > crates/example/src/lib.rs
  git add crates/example/src/tests.rs
  check_post 0 ""
  echo "$fixture" >> crates/example/src/lib.rs
  check_post 2 "src/lib.rs"
  git add crates/example/src/lib.rs
  check_post 2 "src/lib.rs"
  echo "$fixture" > "apps/example/new file.rs"
  check_post 2 "new file.rs"
  echo "post-tool-use self-test: OK"
)
if [ "$?" != 0 ]; then fail=1; fi
exit "$fail"
