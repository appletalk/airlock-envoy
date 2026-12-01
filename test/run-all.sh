#!/bin/bash
# Every test, as fast as this machine allows: the install test on each distribution at once,
# and alongside them, one after another, shellcheck, the site-details checks, the parser, the
# GraphQL, protect and MCP checks, the credential, App, interception-CA and interception suites, t2 and the site checks (these two
# share one test Envoy).
# Prints each suite's result and time; exits non-zero if any failed. Logs stay in a temp dir.
# Usage: test/run-all.sh [distro...]     default: arch debian ubuntu-26.04
#   OLD_REPO=<earlier checkout> and AIRLOCK_REPO=<claude-airlock checkout> reach install-test.sh.
#   SHELLCHECK=<path> if shellcheck is not on PATH (skipped, and said so, if not found).
set -u
cd "$(dirname "$0")/.." || exit
distros=("$@")
[ ${#distros[@]} -gt 0 ] || distros=(arch debian ubuntu-26.04)
logs="$(mktemp -d /tmp/airlock-envoy-tests.XXXXXX)"
t0=$EPOCHREALTIME
secs() { awk -v a="$1" -v b="$EPOCHREALTIME" 'BEGIN { printf "%.1f", b - a }'; }
run() {  # run <name> <cmd...>: output to <name>.log; rc and seconds to <name>.result
  local name=$1 s=$EPOCHREALTIME rc; shift
  "$@" > "$logs/$name.log" 2>&1; rc=$?
  echo "$rc $(secs "$s")" > "$logs/$name.result"
}
with_envoy() {  # with_envoy <name> <site file or ""> <checks script>
  if test/run-envoy.sh ${2:+"$2"} > "$logs/$1.log" 2>&1; then run "$1" "$3"
  else echo "1 0" > "$logs/$1.result"; fi
  podman stop --ignore airlock-envoy-spike airlock-envoy-web-spike >/dev/null 2>&1 || true
}
order=()
for d in "${distros[@]}"; do run "install-$d" test/install-test.sh "$d" & order+=("install-$d"); done
# shellcheck disable=SC2329  # run via run()
names() {  # no site details in the tracked files (this repo is public; the patterns are private)
  local rc=0; scripts/private-names-check --tree HEAD || rc=$?
  [ "$rc" = 2 ] && { echo "skipped: no private pattern list (scripts/private-names-check)"; return 3; }
  [ "$rc" = 0 ] && echo "ok   no site details in the tree"
  return "$rc"
}
# The Lua unit checks under MemoryDenyWriteExecute, as Envoy runs the code: a .lua without
# jit.off() panics LuaJIT there (without the kernel feature, plain luajit, said so).
# shellcheck disable=SC2329  # run via the suites below
mdwe_luajit() {
  local rc=0
  python3 -I test/mdwe-exec.py true 2>/dev/null || rc=$?
  if [ "$rc" = 3 ] && [ "${REQUIRE_MDWE:-}" != 1 ]; then
    echo "skip MemoryDenyWriteExecute for $1: the kernel lacks PR_SET_MDWE"; luajit "$1"; return
  fi
  [ "$rc" = 0 ] || { echo "FAIL test/mdwe-exec.py true: exit $rc"; return 1; }
  python3 -I test/mdwe-exec.py luajit "$1"
}
# shellcheck disable=SC2329  # run via run()
graphql() {  # the GitHub GraphQL write check, under LuaJIT as in Envoy
  command -v luajit >/dev/null || { echo "skipped: no luajit"; return 3; }
  mdwe_luajit test/graphql-check.lua
}
# shellcheck disable=SC2329  # run via run()
mcp() {  # the MCP tool check under LuaJIT, then the mcp rules end to end (a little over 2 min)
  command -v luajit >/dev/null || { echo "skipped: no luajit"; return 3; }
  mdwe_luajit test/mcp-tools-check.lua && test/mcp-e2e.sh
}
# shellcheck disable=SC2329  # run via run()
intercept() {  # the interception's request check under LuaJIT, a seeded fuzz run, then end to end
  command -v luajit >/dev/null || { echo "skipped: no luajit"; return 3; }
  local fz rc
  fz="$(mktemp -d)"
  mdwe_luajit test/anthropic-intercept-check.lua \
    && python3 -I test/fuzz/run.py --iterations 3000 --seed 1 --out "$fz" \
    && test/intercept-e2e.sh
  rc=$?
  rm -rf "$fz"
  return "$rc"
}
# shellcheck disable=SC2329  # run via run()
protect() {  # the push check of protected branches: its parser under LuaJIT, then end to end
  command -v luajit >/dev/null || { echo "skipped: no luajit"; return 3; }
  mdwe_luajit test/git-protect-check.lua && test/protect-e2e.sh
}
{ run shellcheck test/lint.sh
  run private-names names
  run private-names-check test/private-names-check-test.sh
  run apply-parse test/apply-parse.sh
  run install-all test/install-all.sh
  run graphql graphql
  run protect protect
  run mcp mcp
  run cred-backends test/cred-backends.sh
  run cred-e2e test/cred-e2e.sh
  run mint test/mint.sh
  run mint-e2e test/mint-e2e.sh
  run ca test/ca.sh
  run intercept intercept
  with_envoy t2 test/t2.conf test/t2-checks.sh
  with_envoy site-checks test/site.conf test/site-checks.sh
} &
order=(shellcheck private-names private-names-check apply-parse install-all graphql protect mcp cred-backends cred-e2e mint mint-e2e ca intercept t2 site-checks "${order[@]}")
wait
failed=0
for name in "${order[@]}"; do
  read -r rc s < "$logs/$name.result" || { rc=1 s='?'; }
  # 3: a tool missing, skipped. A suite that exits with its failure count can also end with 3:
  # a FAIL line in its log makes it a failure, whatever the code.
  if [ "$rc" = 3 ] && grep -q '^FAIL' "$logs/$name.log"; then rc=1; fi
  case "$rc" in 0) st=ok ;; 3) st=skip ;; *) st=FAIL; failed=1 ;; esac
  printf '%-4s %-24s %6s s  %s\n' "$st" "$name" "$s" "$(grep -c '^ok' "$logs/$name.log") checks ok"
  case "$rc" in 0|3) ;; *) grep -E '^FAIL' "$logs/$name.log" | sed 's/^/       /' ;; esac
  [ "$rc" = 0 ] || [ "$rc" = 3 ] || grep -q '^FAIL' "$logs/$name.log" || tail -3 "$logs/$name.log" | sed 's/^/       /'
done
echo "total $(secs "$t0") s; logs: $logs"
exit "$failed"
