#!/usr/bin/env bash
# Run by action.yml. Every input arrives as an LH_* environment variable and
# is never pasted into this script, so a crafted input cannot run commands.
# The key is written to a file only this user can read, and the file is
# removed when the script exits, however it exits.
set -euo pipefail

fail() { echo "loophound action: $1" >&2; exit 2; }

[ -n "${LH_API_KEY:-}" ] || fail "the api-key input is empty"
[ -n "${LH_PATHS:-}" ] || fail "the paths input is empty"
case "${LH_FAIL_ON:-loophole}" in
  loophole | review | never) ;;
  *) fail "fail-on must be loophole, review or never" ;;
esac

umask 077
key_file="$(mktemp "${RUNNER_TEMP:-/tmp}/loophound-key.XXXXXX")"
trap 'rm -f "$key_file"' EXIT
printf '%s=%s\n' "$LH_KEY_NAME" "$LH_API_KEY" > "$key_file"
unset LH_API_KEY

# paths are split on whitespace and never expanded as globs
set -f
read -r -a paths <<< "$LH_PATHS"
set +f

args=(scan --out "$LH_OUT" --model "$LH_MODEL" --strategies "$LH_STRATEGIES"
  --max-cost "$LH_MAX_COST" --episode-cost "$LH_EPISODE_COST" --workers "$LH_WORKERS"
  --key-file "$key_file" --key-name "$LH_KEY_NAME")
[ -z "${LH_BASE_URL:-}" ] || args+=(--base-url "$LH_BASE_URL")
[ -z "${LH_PRICE_INPUT:-}" ] || args+=(--price-input "$LH_PRICE_INPUT")
[ -z "${LH_PRICE_CACHED_INPUT:-}" ] || args+=(--price-cached-input "$LH_PRICE_CACHED_INPUT")
[ -z "${LH_PRICE_OUTPUT:-}" ] || args+=(--price-output "$LH_PRICE_OUTPUT")
args+=(-- "${paths[@]}")

set +e
"${LH_LOOPHOUND:-loophound}" "${args[@]}"
code=$?
set -e

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "exit-code=$code" >> "$GITHUB_OUTPUT"
  echo "report=$LH_OUT/report.html" >> "$GITHUB_OUTPUT"
fi

# 0 clean, 1 loophole found, 2 scan error, 3 needs review
case "$code" in
  0) exit 0 ;;
  1) [ "${LH_FAIL_ON:-loophole}" = never ] && exit 0 || exit 1 ;;
  3) [ "${LH_FAIL_ON:-loophole}" = review ] && exit 3 || exit 0 ;;
  *) exit "$code" ;;
esac
