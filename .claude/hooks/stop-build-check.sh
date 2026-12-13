#!/usr/bin/env bash
# Stop hook: fmt + clippy + isolated tests with the network safety lock enabled.
# Never launches engines. Skips when no Rust source or manifest changed since the last successful check.
input="$(cat)"
if printf '%s' "$input" | grep -qE '"stop_hook_active"[[:space:]]*:[[:space:]]*true'; then
  exit 0
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v cargo >/dev/null 2>&1 || exit 0
[ -f "$root/Cargo.toml" ] || exit 0

stamp="$root/.tmp/last-check.stamp"
if [ -f "$stamp" ]; then
  changed="$(find "$root/crates" "$root/apps" "$root/Cargo.toml" "$root/Cargo.lock" -newer "$stamp" -type f \
    \( -name '*.rs' -o -name '*.toml' -o -name 'Cargo.lock' -o -name '*.slint' \) \
    -not -path '*/target/*' 2>/dev/null | head -1)"
  [ -z "$changed" ] && exit 0
fi

mkdir -p "$root/.tmp"
log="$root/.tmp/last-check.log"
if bash "$root/scripts/check.sh" >"$log" 2>&1; then
  touch "$stamp"
  exit 0
fi
echo "BYDLO Stop check failed (fmt, clippy or tests). Tail of .tmp/last-check.log:" >&2
tail -n 40 "$log" >&2
exit 2
