#!/bin/bash
# airlock-envoy-ca: mint, rotate, status and check, then the set in a real Envoy (SDS files,
# rotated in place) with Node (Claude Code's runtime, NODE_EXTRA_CA_CERTS) and Python (strict
# X.509 by default) as clients. Runs as any user, no root: a copy of the tool with its paths
# under a scratch directory, ownership changes dropped, its terminal a file of answers (prompts
# to stderr) and its clock a file. Needs openssl; the Envoy part also envoy, node, python3,
# curl (skipped, and said so, without them). Exits non-zero if any check fails.
# Checks read "<condition> && ok ... || fail ...": ok always succeeds.
# shellcheck disable=SC2015,SC2016  # SC2016: patterns match the tool's own text
set -u
cd "$(dirname "$0")/.." || exit
repo=$PWD
command -v openssl >/dev/null || { echo "skipped: no openssl"; exit 3; }
work="$(mktemp -d)"
envoy_pid=""
# shellcheck disable=SC2329  # run by the trap
cleanup() {
  [ -z "$envoy_pid" ] || { kill "$envoy_pid" 2>/dev/null; wait "$envoy_pid" 2>/dev/null; }
  rm -rf "$work"
  local d left=0; for d in $(shm_dirs); do grep -qxF "$d" <<< "${before:-}" || { echo "FAIL left behind: $d (removed)"; rm -rf "$d"; left=1; }; done
  [ "$left" = 0 ] || exit 1
}
trap cleanup EXIT
fails=0
ok()   { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails+1)); }
D=$work/intercept
PORT=18743

# shellcheck disable=SC2016  # the tool's own text
sed -e "s#^DIR=/etc/airlock-envoy/intercept\$#DIR=$D#" \
    -e "s#^ADMIN=/run/airlock-envoy-internal/admin.sock\$#ADMIN=$work/admin.sock#" \
    -e "s#^TTY=/dev/tty\$#TTY=$work/answers#" \
    -e 's#^need_root() {.*#need_root() { :; }#' -e 's#^own() {.*#own() { :; }#' \
    -e 's#{ exec 3<> "$TTY"; }#{ exec 3< "$TTY"; }#' -e 's#>&3$#>\&2#' \
    -e 's#^    getent group airlock-envoy >/dev/null || die .*#    :#' \
    -e "s#^now() { date +%s; }#now() { cat $work/clock 2>/dev/null || date +%s; }#" \
    -e "s#^LOCK=/run/airlock-envoy-ca.lock #LOCK=$work/lock #" \
    -e "s#^APPLY=/usr/local/sbin/airlock-envoy-apply #APPLY=$work/apply-stub #" \
    -e "s#^  installing=1\$#  ls -A \"\$tmp\" > $work/at-install; stat -c '%a %n' \"\$tmp\" \"\$tmp\"/* > $work/at-install.modes; installing=1#" \
    -e 's#^    mv -fT "$new" "$DIR/$h.yaml"$#    [ "$h" != "${FAIL_MV:-}" ] || false\n&#' \
    -e 's#^  installing=2$#&; [ -z "${KILL_AFTER_INSTALL:-}" ] || kill -TERM $$; [ -z "${FAIL_AFTER_INSTALL:-}" ] || false#' \
    -e 's#^    new="$(mktemp "$DIR/.new.XXXXXX")"$#&; k=$((${k:-0} + 1)); [ -z "${KILL_MID_INSTALL:-}" ] || [ "$k" != 2 ] || kill -TERM $$#' \
    install/airlock-envoy-ca > "$work/ca"
[ "$(grep -c "$work" "$work/ca")" = 7 ] && grep -q 'FAIL_MV' "$work/ca" && grep -q 'FAIL_AFTER_INSTALL' "$work/ca" && grep -q 'KILL_MID_INSTALL' "$work/ca" && grep -q '^need_root() { :; }' "$work/ca" && grep -q '^own() { :; }' "$work/ca" \
  && grep -q 'exec 3< "$TTY"' "$work/ca" && ! grep -q '>&3$' "$work/ca" && ! grep -q 'getent group' "$work/ca" \
  || { echo "FAIL the test copy's substitutions didn't take"; exit 1; }
# airlock-envoy-apply, stood in for: records how it was called; fails with APPLY_FAILS set.
printf '#!/bin/sh\necho "$*" >> %s/apply-calls\n[ -z "${APPLY_FAILS:-}" ]\n' "$work" > "$work/apply-stub"; chmod +x "$work/apply-stub"
ca() { bash "$work/ca" "$@"; }
states() { grep -cE 'at step [0-9]|before step 1|during the install|after the install' <<< "$1"; }
answer() { printf '%b' "$1" > "$work/answers"; }
shm_dirs() { find /dev/shm -maxdepth 1 -user "$(id -u)" -name 'airlock-envoy-ca.*' 2>/dev/null | sort; }
leaf() { sed -n 's/^    certificate_chain: { inline_string: "\(.*\)" }$/\1/p' "$D/$1.yaml" | sed 's/\\n/\n/g'; }

# The tool's hosts are apply's built-in anthropic group.
b="$(sed -n "s/^BUILTIN='anthropic \(.*\)'\$/\1/p" install/airlock-envoy-apply | sed 's/:443//g')"
t="$(sed -n 's/^HOSTS=(\(.*\)).*/\1/p' install/airlock-envoy-ca)"
[ -n "$b" ] && [ "$b" = "$t" ] && ok "the hosts are apply's built-in anthropic group ($t)" || fail "hosts '$t' vs apply's '$b'"

# --- dry run, refusals, stops -----------------------------------------------------------------
out="$(ca mint --dry-run 2>&1)"; rc=$?
[ "$rc" = 0 ] && [ ! -e "$D" ] && [[ "$out" == *"Step 5: install"* ]] && [[ "$out" == *"nameConstraints=critical,permitted;DNS:api.anthropic.com,excluded;DNS:.api.anthropic.com,permitted;DNS:platform.claude.com,excluded;DNS:.platform.claude.com,permitted;URI:.invalid,permitted;email:.invalid,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"* ]] \
  && [[ "$out" == *"authorityKeyIdentifier=keyid:always"* ]] && [[ "$out" == *"keyUsage=critical,digitalSignature"* ]] \
  && [[ "$out" == *"Dry run: nothing was made or changed."* ]] \
  && ok "mint --dry-run: every step and its commands (the leaves' key identifiers and usage among them), nothing made" || fail "mint --dry-run (rc $rc): $out"
out="$(bash install/airlock-envoy-ca rotate --dry-run 2>&1)"
[[ "$out" == *"replacing the current set"* ]] && [[ "$out" == *"until it is"*"restarted with the new CA"* ]] \
  && ok "rotate --dry-run (the installed tool, as a plain user) says running boxes break until restarted" || fail "rotate --dry-run: $out"
for d in 0 398 x 9999; do
  ca mint --dry-run --days "$d" >/dev/null 2>&1 && fail "--days $d accepted" || ok "--days $d refused"
done
before="$(shm_dirs)"
rm -f "$work/answers"
out="$(ca mint 2>&1)"; rc=$?
[ "$rc" != 0 ] && [[ "$out" == *"needs a terminal"* ]] && [ -z "$(ls -A "$D" 2>/dev/null)" ] \
  && ok "mint without a terminal: refused, nothing made" || fail "mint without a terminal (rc $rc): $out"
for a in '\n' 'yes\n' '' 'mint\nx\n' 'mint\n' ' mint\n' 'mint \n' 'mint\n \n' 'mint\n\t\n' 'mint\nmint\n'; do
  answer "$a"
  out="$(ca mint 2>&1)"; rc=$?
  [ "$rc" != 0 ] && [[ "$out" =~ (at\ step|before\ step\ 1).*nothing\ was\ installed ]] && [ -z "$(ls -A "$D" 2>/dev/null)" ] \
    && [ "$(shm_dirs)" = "$before" ] \
    && ok "mint answered '${a//\\n/|}': stopped, nothing installed, no temporary key left" || fail "mint answered '$a' (rc $rc): $out"
done

# --- mint -------------------------------------------------------------------------------------
answer 'mint\n\n\n'
out="$(ca mint 2>&1)"; rc=$?
[ "$rc" = 0 ] && [[ "$out" == *"Installed: CA sha256 "* ]] && [[ "$out" == *"the 5 probes (DNS:probe.invalid DNS:probe.api.anthropic.com IP:127.0.0.1 URI:https://probe.example/ email:probe@probe.example) fail on the name constraint"* ]] \
  && [ "$(states "$out")" = 0 ] && [[ "$out" != *"failed"* ]] \
  && ok "mint answered mint, Enter: installed, no state line" || fail "mint (rc $rc): $out"
[ "$(shm_dirs)" = "$before" ] && ok "no temporary directory left" || fail "temporary directories left: $(shm_dirs)"
[ "$(cat "$work/apply-calls" 2>/dev/null)" = "--publish-ca" ] && ok "after the install: airlock-envoy-apply --publish-ca, once" || fail "publish call: $(cat "$work/apply-calls" 2>/dev/null)"
! grep -qE '^(ca|probe-[a-z]+)\.key$' "$work/at-install" && grep -q '^ca.crt$' "$work/at-install" && grep -q '^api.anthropic.com.key$' "$work/at-install" \
  && [ -z "$(awk '$1 != 600 && $1 != 700' "$work/at-install.modes")" ] \
  && ok "at the install step the CA and probe keys are gone already (only the leaves' keys left), everything there 0600/0700" || fail "at the install: $(tr '\n' ' ' < "$work/at-install")"
[ "$(find "$D" -mindepth 1 -printf '%f\n' | sort | tr '\n' ' ')" = "api.anthropic.com.yaml ca.crt platform.claude.com.yaml " ] \
  && [ "$(stat -c %a "$D" "$D/ca.crt" "$D/api.anthropic.com.yaml" "$D/platform.claude.com.yaml" | tr '\n' ' ')" = "750 644 640 640 " ] \
  && ok "the set: ca.crt 0644, a 0640 yaml per host, in a 0750 directory" || fail "the set: $(ls -la "$D")"
[ "$(grep -c 'PRIVATE KEY-----' "$D/ca.crt")" = 0 ] && [ "$(grep -o 'BEGIN PRIVATE KEY' "$D/api.anthropic.com.yaml" | wc -l)" = 1 ] \
  && [ "$(grep -o 'BEGIN PRIVATE KEY' "$D/platform.claude.com.yaml" | wc -l)" = 1 ] \
  && ok "one private key per leaf file, none beside the CA certificate" || fail "private keys in the set"
# The CA key is in none of the files: no installed key's public half is the CA's.
ca_pub="$(openssl x509 -noout -pubkey -in "$D/ca.crt")"
for h in api.anthropic.com platform.claude.com; do
  k="$(sed -n 's/^    private_key: { inline_string: "\(.*\)" }$/\1/p' "$D/$h.yaml" | sed 's/\\n/\n/g' | openssl pkey -pubout)"
  [ -n "$k" ] && [ "$k" != "$ca_pub" ] && [ "$k" = "$(leaf "$h" | openssl x509 -noout -pubkey)" ] \
    && ok "$h: its key matches its certificate and is not the CA's" || fail "$h: key"
done
txt="$(openssl x509 -noout -text -in "$D/ca.crt")"
[[ "$txt" == *"CA:TRUE, pathlen:0"* ]] && [[ "$txt" == *"Certificate Sign, CRL Sign"* ]] && [[ "$txt" == *"TLS Web Server Authentication"* ]] \
  && [[ "$txt" == *"X509v3 Name Constraints: critical"* ]] && [[ "$txt" == *"DNS:api.anthropic.com"* ]] && [[ "$txt" == *"DNS:platform.claude.com"* ]] \
  && [[ "$txt" == *"DNS:.api.anthropic.com"* ]] && [[ "$txt" == *"DNS:.platform.claude.com"* ]] \
  && [[ "$txt" == *"IP:0.0.0.0/0.0.0.0"* ]] && [[ "$txt" == *"IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0"* ]] && [[ "$txt" == *"secp384r1"* ]] && [[ "$txt" == *"ecdsa-with-SHA384"* ]] && [[ "$txt" == *"Subject Key Identifier"* ]] \
  && ok "CA: P-384 (ECDSA-SHA384), pathlen 0, cert signing, serverAuth only, critical name constraints (the hosts; every IP excluded), SKI" || fail "CA extensions: $txt"
for h in api.anthropic.com platform.claude.com; do
  lt="$(leaf "$h" | openssl x509 -noout -text)"
  leaf "$h" | openssl verify -x509_strict -purpose sslserver -verify_hostname "$h" -CAfile "$D/ca.crt" >/dev/null 2>&1 \
    && [[ "$lt" == *"DNS:$h"* ]] && [[ "$lt" != *"DNS:$h, "* ]] && [[ "$lt" == *"CA:FALSE"* ]] && [[ "$lt" == *"Authority Key Identifier"* ]] \
    && [[ "$lt" == *"X509v3 Key Usage: critical"*"Digital Signature"* ]] && [[ "$lt" == *"TLS Web Server Authentication"* ]] \
    && [[ "$lt" == *"secp384r1"* ]] && [[ "$lt" == *"ecdsa-with-SHA384"* ]] \
  && [ "$(( ($(date -d "$(leaf "$h" | openssl x509 -noout -enddate | cut -d= -f2)" +%s) - $(date +%s)) / 86400 ))" -le 90 ] \
    && ok "$h: verifies strictly against ca.crt, P-384 key signed with SHA-384, its name the only SAN, not a CA, AKI, digitalSignature only, serverAuth, 90 days" || fail "$h leaf: $lt"
done
end_ca="$(date -d "$(openssl x509 -noout -enddate -in "$D/ca.crt" | cut -d= -f2)" +%s)"
d=$(( (end_ca - $(date +%s)) / 86400 ))
[ "$d" = 89 ] || [ "$d" = 90 ] && ok "valid 90 days" || fail "valid $d days"
if openssl x509 -help 2>&1 | grep -q -- '-not_after'; then
  for h in api.anthropic.com platform.claude.com; do
    [ "$(leaf "$h" | openssl x509 -noout -enddate)" = "$(openssl x509 -noout -enddate -in "$D/ca.crt")" ] \
      && ok "$h: ends when the CA does, not after" || fail "$h ends $(leaf "$h" | openssl x509 -noout -enddate), the CA $(openssl x509 -noout -enddate -in "$D/ca.crt")"
  done
else echo "skip the leaves' end date: this openssl has no -not_after (before 3.4)"; fi
[ "$(openssl x509 -noout -ext authorityKeyIdentifier -in "$D/ca.crt" | grep -c keyid)" -ge 1 ] || [ "$(openssl x509 -noout -text -in "$D/ca.crt" | grep -c 'Authority Key Identifier')" = 1 ] \
  && [ "$(openssl x509 -noout -text -in "$D/ca.crt" | grep -c '^ *X509v3 ')" = 7 ] \
  && ok "CA: exactly the extensions the tool names (AKI among them), none from a system openssl.cnf" || fail "CA extensions: $(openssl x509 -noout -text -in "$D/ca.crt" | grep '^ *X509v3 ' | tr -s ' ' | tr '\n' '|')"
grep -qx 'ulimit -c 0' install/airlock-envoy-ca && grep -qx 'export OPENSSL_CONF=/dev/null' install/airlock-envoy-ca \
  && grep -qx 'LimitCORE=0' systemd/airlock-envoy-ca-check.service \
  && ok "no core dumps (the tool, its openssl children, the check unit); no system openssl.cnf" || fail "core dump / openssl.cnf guards missing"
fp1="$(openssl x509 -noout -fingerprint -sha256 -in "$D/ca.crt")"
out="$(ca status 2>&1)"
[[ "$out" == *"${fp1#*=}"* ]] && [[ "$out" == *"leaf      api.anthropic.com"*"serial"* ]] && [[ "$out" != *BROKEN* ]] && [[ "$out" != *PRIVATE* ]] \
  && [[ "$out" == *"not loaded"* ]] && ok "status: the CA's fingerprint, each leaf, Envoy not loaded, no key printed" || fail "status: $out"
[ "$(grep -cx '          key ECDSA P-384, signed ecdsa-with-SHA384' <<< "$out")" = 3 ] \
  && [ "$(sed -n '3p;5p' <<< "$out" | grep -c 'key ECDSA P-384, signed ecdsa-with-SHA384')" = 2 ] \
  && ok "status: key type and signature under the CA and each leaf (ECDSA P-384, ecdsa-with-SHA384)" || fail "status key lines: $out"
out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 0 ] && [[ "$out" == "interception CA valid until "*" days)" ]] && ok "check: exit 0, valid" || fail "check (rc $rc): $out"
answer 'mint\n\n\n'
out="$(ca mint 2>&1)"; rc=$?
[ "$rc" != 0 ] && [[ "$out" == *"rotate replaces it"* ]] && [ "$(openssl x509 -noout -fingerprint -sha256 -in "$D/ca.crt")" = "$fp1" ] \
  && ok "mint over an installed set: refused, unchanged" || fail "second mint (rc $rc): $out"

exec 8> "$work/lock"; flock -n 8
answer 'mint\nrotate\n'; out="$(ca rotate 2>&1)"; rc=$?
exec 8>&-
[ "$rc" != 0 ] && [[ "$out" == *"another mint or rotate is running"* ]] && [ "$(openssl x509 -noout -fingerprint -sha256 -in "$D/ca.crt")" = "$fp1" ] \
  && ok "rotate while another run holds the lock: refused, unchanged" || fail "lock (rc $rc): $out"

# --- check against the clock --------------------------------------------------------------------
clock() { echo "$1" > "$work/clock"; }
clock $((end_ca - 15 * 86400)); out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "check 15 days before: exit 0" || fail "check 15 days before (rc $rc): $out"
clock $((end_ca - 14 * 86400)); out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "check exactly 14 days before: exit 0" || fail "check 14 days before (rc $rc): $out"
clock $((end_ca - 14 * 86400 + 1)); out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 1 ] && ok "check a second under 14 days before: exit 1" || fail "check 14 days - 1 s (rc $rc): $out"
clock $((end_ca - 3 * 86400)); out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 1 ] && ok "check exactly 3 days before: exit 1" || fail "check 3 days before (rc $rc): $out"
clock $((end_ca - 3 * 86400 + 1)); out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 2 ] && ok "check a second under 3 days before: exit 2" || fail "check 3 days - 1 s (rc $rc): $out"
clock $((end_ca - 13 * 86400 - 3600)); out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 1 ] && [[ "$out" == "interception CA expires in 13 days "*"sudo airlock-envoy-ca rotate"* ]] \
  && ok "check 13 days before: exit 1, the rotate command in the line" || fail "check 13 days before (rc $rc): $out"
jcheck() {  # check with stdout a file whose device:inode JOURNAL_STREAM names (as systemd does)
  local js rc; : > "$work/jout"; js="${1:-$(stat -c %d:%i "$work/jout")}"
  JOURNAL_STREAM="$js" bash "$work/ca" check > "$work/jout" 2>&1; rc=$?
  cat "$work/jout"; return "$rc"
}
out="$(jcheck)"
[[ "$out" == "<4>interception CA expires in 13 days"* ]] && ok "check under systemd: a warning-priority journal line" || fail "check journal priority: $out"
out="$(jcheck 1:1)"
[[ "$out" == "interception CA expires in 13 days"* ]] && ok "an inherited JOURNAL_STREAM that isn't stdout: no priority prefix" || fail "inherited JOURNAL_STREAM: $out"
clock $((end_ca - 2 * 86400 - 3600)); out="$(jcheck)"; rc=$?
[ "$rc" = 2 ] && [[ "$out" == "<2>interception CA expires in 2 days"* ]] && ok "check 2 days before: exit 2, critical priority" || fail "check 2 days (rc $rc): $out"
clock $((end_ca + 60)); out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 2 ] && [[ "$out" == *"EXPIRED"* ]] && ok "check after expiry: exit 2, EXPIRED" || fail "check expired (rc $rc): $out"
rm -f "$work/clock"

# --- rotate -----------------------------------------------------------------------------------
cp -a "$D" "$work/set1"
answer 'mint\nyes\n'
out="$(ca rotate 2>&1)"; rc=$?
[ "$rc" != 0 ] && [[ "$out" == *"the installed set is unchanged"* ]] && diff -r "$D" "$work/set1" >/dev/null \
  && ok "rotate answered 'yes' at the install: stopped, the set unchanged" || fail "rotate stop (rc $rc): $out"
answer 'mint\n\n\n'
out="$(ca rotate 2>&1)"; rc=$?
[ "$rc" != 0 ] && diff -r "$D" "$work/set1" >/dev/null && ok "rotate answered Enter at the install (needs the word): stopped" || fail "rotate Enter (rc $rc): $out"
# A key directory a killed run left (SIGKILL skips every trap): status and check report it, the
# next run removes it first. Not reported while a run holds the lock (its own directory).
stray=/dev/shm/airlock-envoy-ca.00000000teststray
mkdir -m 0700 "$stray" && : > "$stray/ca.key"
out="$(ca status 2>&1)"; src=$?; c="$(ca check 2>&1)"; rc=$?
[[ "$out" == *"CA KEY    $stray"* ]] && [ "$src" = 1 ] && [[ "$c" == *"killed run left in memory"*"$stray"* ]] && [ "$rc" = 2 ] \
  && ok "a key directory a killed run left: status names it (exit 1), check exit 2" || fail "stray key (status $src, check $rc): $out / $c"
exec 8> "$work/lock"; flock -n 8
c="$(ca check 2>&1)"; rc=$?
exec 8>&-
[ "$rc" = 0 ] && [[ "$c" != *"$stray"* ]] && ok "the same while a run holds the lock: not reported (it may be that run's)" || fail "stray under the lock (rc $rc): $c"
answer 'mint\nrotate\n'
out="$(APPLY_FAILS=1 bash "$work/ca" rotate --days 30 2>&1)"; rc=$?
[ ! -e "$stray" ] && [[ "$out" == *"Removed $stray"* ]] && ok "the next rotate removes it first and says so" || { fail "stray key not swept: $out"; rm -rf "$stray"; }
fp2="$(openssl x509 -noout -fingerprint -sha256 -in "$D/ca.crt")"
[ "$rc" = 0 ] && [ "$fp2" != "$fp1" ] && [[ "$out" == *"Next: restart the boxes"* ]] \
  && ! leaf api.anthropic.com | openssl verify -CAfile "$work/set1/ca.crt" >/dev/null 2>&1 \
  && [[ "$out" == *"publishing the CA failed"*"airlock-envoy-apply --publish-ca"* ]] \
  && ok "rotate --days 30: a new CA, the old CA no longer verifies the leaves; a failed publish only warns" || fail "rotate (rc $rc): $out"
out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 0 ] && [[ "$out" == *"(29 days)"* || "$out" == *"(30 days)"* ]] && ok "check after rotate: 30 days" || fail "check after rotate (rc $rc): $out"
rm -f "${D:?}"/*; out="$(ca rotate --dry-run 2>&1)"; rc=$?
answer 'mint\nrotate\n'; out="$(ca rotate 2>&1)"; rc=$?
[ "$rc" != 0 ] && [[ "$out" == *"no set installed yet"* ]] && ok "rotate with no set: refused (mint)" || fail "rotate with no set (rc $rc): $out"
out="$(ca check 2>&1)"; rc=$?
[ "$rc" = 0 ] && [[ "$out" == *"no interception CA minted"* ]] && ok "check with no set: exit 0, says so" || fail "check no set (rc $rc): $out"
out="$(ca status 2>&1)"
[[ "$out" == "no interception CA minted"*"airlock-envoy-ca mint" ]] && ok "status with no set: says so" || fail "status no set: $out"

# --- a set expired by the real clock (made by hand, with the tool's extensions) -----------------
mkdir -p "$work/old" && (
  cd "$work/old" || exit 1
  openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -keyout ca.key -out ca.crt \
    -not_before 20250101000000Z -not_after 20250201000000Z -subj /CN=old \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" -addext "nameConstraints=critical,permitted;DNS:api.anthropic.com,permitted;DNS:platform.claude.com" || exit 1
  for h in api.anthropic.com platform.claude.com; do
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' "$h" > ext
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -keyout "$h.key" -out "$h.csr" -subj "/CN=$h" || exit 1
    openssl x509 -req -sha384 -in "$h.csr" -CA ca.crt -CAkey ca.key -not_before 20250101000000Z -not_after 20250201000000Z \
      -extfile ext -out "$h.crt" || exit 1
    { printf 'resources:\n- "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret\n  name: "intercept-%s"\n  tls_certificate:\n' "$h"
      printf '    certificate_chain: { inline_string: "%s" }\n' "$(awk '{ printf "%s\\n", $0 }' "$h.crt")"
      printf '    private_key: { inline_string: "%s" }\n' "$(awk '{ printf "%s\\n", $0 }' "$h.key")"; } > "$D/$h.yaml"
  done
  cp ca.crt "$D/ca.crt"
) 2>/dev/null || fail "making the expired set"
out="$(ca status 2>&1)"; c="$(ca check 2>&1)"; rc=$?
[[ "$out" == *"The set has EXPIRED"* ]] && [[ "$out" != *BROKEN* ]] && [ "$rc" = 2 ] && [[ "$c" == *"EXPIRED at 2025-02-01"* ]] \
  && ok "a set expired by the real clock: status and check say EXPIRED, not broken; exit 2" || fail "expired set (rc $rc): $out / $c"
rm -rf "$work/old"

# --- a run killed during the install ---------------------------------------------------------------
cp -a "$work/set1/." "$D/"
answer 'mint\nrotate\n'; out="$(KILL_MID_INSTALL=1 bash "$work/ca" rotate 2>&1)"; rc=$?
s="$(ca status 2>&1)"
[ "$rc" != 0 ] && [[ "$out" == *"interrupted during the install"*"run airlock-envoy-ca rotate"* ]] && [ "$(states "$out")" = 1 ] && [[ "$s" == *BROKEN* ]] \
  && [ -z "$(find "$D" -name '.new.*')" ] && [ "$(shm_dirs)" = "$before" ] \
  && ok "SIGTERM with the first leaf renamed and the second's .new file made: says so, status BROKEN, no .new file or key left" || fail "killed install (rc $rc): $out / $s"

# --- a signal once the new set is in place, and one at a prompt ---------------------------------
cp -a "$work/set1/." "$D/"
answer 'mint\nrotate\n'; out="$(KILL_AFTER_INSTALL=1 bash "$work/ca" rotate 2>&1)"; rc=$?
[ "$rc" != 0 ] && [[ "$out" == *"interrupted after the install: the new set is in place"* ]] && [ "$(states "$out")" = 1 ] && [[ "$out" != *"unchanged"* ]] \
  && [ "$(openssl x509 -noout -fingerprint -sha256 -in "$D/ca.crt")" != "$fp1" ] && ca check >/dev/null 2>&1 \
  && ok "SIGTERM once the set is installed: says the new set is in place (it is, and whole)" || fail "signal after install (rc $rc): $out"
cp -a "$work/set1/." "$D/"
rm -f "$work/answers"; mkfifo "$work/answers"
exec 7<> "$work/answers"   # a writer that never writes: the run waits at its first prompt
bash "$work/ca" rotate > "$work/prompt.out" 2>&1 & pid=$!
for _ in $(seq 100); do grep -q 'Type "mint"' "$work/prompt.out" && break; sleep 0.05; done
kill -TERM "$pid"; wait "$pid"; rc=$?
exec 7>&-; rm -f "$work/answers"
out="$(cat "$work/prompt.out")"
[ "$rc" != 0 ] && [[ "$out" == *"interrupted before step 1: nothing was installed; the installed set is unchanged"* ]] \
  && [ "$(openssl x509 -noout -fingerprint -sha256 -in "$D/ca.crt")" = "$fp1" ] && [ "$(shm_dirs)" = "$before" ] \
  && ok "SIGTERM at the confirmation: interrupted before step 1, unchanged, no key left" || fail "signal at a prompt (rc $rc): $out"

sed 's#^run() { "$@"; }#run() { [ -z "${SLOW_RUN:-}" ] || sleep 30 9>\&-; "$@"; }#' "$work/ca" > "$work/ca-slow"
answer 'mint\n'; setsid env SLOW_RUN=1 bash "$work/ca-slow" rotate > "$work/slow.out" 2>&1 & pid=$!
for _ in $(seq 100); do grep -q 'Type "mint"' "$work/slow.out" && break; sleep 0.05; done
sleep 0.3; kill -TERM -- "-$pid"; wait "$pid"; rc=$?
out="$(cat "$work/slow.out")"
grep -q 'SLOW_RUN' "$work/ca-slow" && [ "$rc" != 0 ] && [[ "$out" == *"interrupted at step 1: nothing was installed; the installed set is unchanged"* ]] \
  && [ "$(states "$out")" = 1 ] && [ "$(shm_dirs)" = "$before" ] \
  && ok "SIGTERM while a step's command runs (its stderr to a file): the message still reaches the user" || fail "signal mid-command (rc $rc): $out"

# A failure before the install; a second signal during the clean-up; a closed pipe; a signal
# with no trap of its own. Each: one state line, nonzero, no key left.
sed -e 's#^run() { "$@"; }#run() { [ -z "${FAIL_RUN:-}" ] || return 1; "$@"; }#' \
    -e 's#^  \[ -z "$tmp" \] || \[ ! -O "$tmp" \] || rm -rf "$tmp"$#  [ -z "${SLOW_END:-}" ] || sleep 2 9>\&-\n&#' \
    -e 's#^    make_tmp$#&; [ -z "${SLOW_TMP:-}" ] || sleep 2 9>\&-#' \
    -e 's#^    stepno=2$#&; [ -z "${SLOW_KEY:-}" ] || { echo key-made >\&2; sleep 5 9>\&- \& wait $!; }#' \
    -e 's#^  said=1$#  [ -z "${SLOW_STOP:-}" ] || sleep 2 9>\&-\n&#' "$work/ca" > "$work/ca-ends"
[ "$(grep -c 'FAIL_RUN\|SLOW_END\|SLOW_TMP\|SLOW_STOP\|SLOW_KEY' "$work/ca-ends")" = 5 ] && ok "the exit-path test copy took its hooks" || fail "the exit-path hooks didn't take"
answer 'mint\n'; out="$(FAIL_RUN=1 bash "$work/ca-ends" rotate 2>&1)"; rc=$?
[ "$rc" != 0 ] && [[ "$out" == *"making the CA failed"* ]] && [[ "$out" == *"failed at step 1: nothing was installed; the installed set is unchanged"* ]] \
  && [ "$(states "$out")" = 1 ] && [ "$(shm_dirs)" = "$before" ] \
  && ok "an error before the install: its reason and one state line" || fail "error before install (rc $rc): $out"
# "${DFL[@]}" <cmd...>: run it with INT, QUIT and PIPE at their defaults, as a terminal would
# start it. A plain command started with & by a non-interactive shell gets INT and QUIT ignored,
# and bash can't trap a signal ignored at its start. (A plain command, so $! is the run itself.)
DFL=(python3 -I -c 'import os, signal, sys
for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGPIPE): signal.signal(s, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])')
IGN_PIPE=(python3 -I -c 'import os, signal, sys
signal.signal(signal.SIGPIPE, signal.SIG_IGN)
os.execvp(sys.argv[1], sys.argv[1:])')
# reap <pid>: its exit status, or 99 and a KILL after 30 s (a run that ignores a signal mustn't
# hang the suite)
reap() {
  local _
  for _ in $(seq 300); do kill -0 "$1" 2>/dev/null || break; sleep 0.1; done
  kill -0 "$1" 2>/dev/null && { kill -KILL "$1"; wait "$1" 2>/dev/null; return 99; }
  wait "$1"
}
at_prompt() {  # at_prompt <out file> [KEY] <env...>: a run waiting at its first prompt, or with
               # KEY one answered and held just after the CA key is made; sets pid
  rm -f "$work/answers"; mkfifo "$work/answers"; exec 7<> "$work/answers"
  : > "$1"; local f=$1 key=0; shift
  [ "${1:-}" != KEY ] || { key=1; shift; set -- SLOW_KEY=1 "$@"; }
  "${DFL[@]}" env "$@" bash "$work/ca-ends" rotate > "$f" 2>&1 & pid=$!
  for _ in $(seq 100); do grep -q 'Type "mint"' "$f" && break; sleep 0.05; done
  [ "$key" = 1 ] || return 0
  printf 'mint\n' >&7
  for _ in $(seq 100); do grep -q 'key-made' "$f" && break; sleep 0.05; done
}
at_prompt "$work/twice.out" SLOW_END=1
kill -TERM "$pid"; sleep 1; kill -TERM "$pid" 2>/dev/null; wait "$pid"; rc=$?
exec 7>&-; rm -f "$work/answers"; out="$(cat "$work/twice.out")"
[ "$rc" != 0 ] && [ "$(states "$out")" = 1 ] && [ "$(shm_dirs)" = "$before" ] \
  && ok "a second SIGTERM during the clean-up: one state line, the key still removed" || fail "second signal (rc $rc): $out / $(shm_dirs)"
answer 'mint\n'; FAIL_RUN=1 SLOW_END=1 bash "$work/ca-ends" rotate > "$work/slowend.out" 2>&1 & pid=$!
for _ in $(seq 100); do grep -q 'making the CA failed' "$work/slowend.out" && break; sleep 0.05; done
sleep 0.5; kill -TERM "$pid" 2>/dev/null; wait "$pid"; rc=$?; out="$(cat "$work/slowend.out")"
[ "$rc" != 0 ] && [ "$(states "$out")" = 1 ] && [ "$(shm_dirs)" = "$before" ] \
  && ok "a SIGTERM during the clean-up after an error: one state line, the temporary directory still removed" || fail "signal in clean-up (rc $rc): $out / $(shm_dirs)"
# signal_run <name> <first signal> <second signal or -> <env...>: a run waiting at its first
# prompt (or, with SLOW_TMP, just after making its directory), the signals 0.5 s apart
signal_run() {
  local name=$1 s1=$2 s2=$3 rc out; shift 3
  answer 'mint\n'
  if [ "${1:-}" = SLOW_TMP=1 ]; then
    : > "$work/sig.out"; "${DFL[@]}" env "$@" bash "$work/ca-ends" rotate > "$work/sig.out" 2>&1 & pid=$!
    for _ in $(seq 100); do [ "$(shm_dirs)" != "$before" ] && break; sleep 0.02; done
  else
    at_prompt "$work/sig.out" "$@"
  fi
  kill "-$s1" "$pid"; [ "$s2" = - ] || { sleep 0.5; kill "-$s2" "$pid" 2>/dev/null; }
  reap "$pid"; rc=$?; exec 7>&- 2>/dev/null; rm -f "$work/answers"; out="$(cat "$work/sig.out")"
  [ "$rc" != 0 ] && [ "$(states "$out")" = 1 ] && [ "$(shm_dirs)" = "$before" ] \
    && [[ "$out" == *"interrupted "* ]] \
    && { [ "${1:-}" != SLOW_TMP=1 ] || [[ "$out" == *"before step 1: nothing was installed"* ]]; } \
    && ok "$name: one state line, nonzero, no key directory left" || fail "$name (rc $rc): $out / $(shm_dirs)"
}
signal_run "SIGTERM just after the key directory is made" TERM - SLOW_TMP=1
signal_run "SIGQUIT at a prompt" QUIT -
signal_run "SIGINT at a prompt" INT -
signal_run "SIGINT, then SIGTERM while stop runs" INT TERM SLOW_STOP=1
signal_run "SIGTERM at a prompt, then USR1 during the clean-up" TERM USR1 SLOW_END=1
cp -a "$work/set1/." "$D/"; : > "$D/.new.stale"; chmod 0555 "$D"
answer 'mint\n'; out="$(FAIL_RUN=1 bash "$work/ca-ends" rotate 2>&1)"; rc=$?
chmod 0750 "$D"; rm -f "$D/.new.stale"
[ "$rc" != 0 ] && [ "$(states "$out")" = 1 ] && [ "$(shm_dirs)" = "$before" ] \
  && ok "the target directory read-only: the exit trap still gives its state line" || fail "read-only target (rc $rc): $out"
# Answered "mint" only: the run must go through steps 1 to 4 to the install's prompt with no
# other prompt between, and the CA key must be gone there (it never waits while the key exists).
at_prompt "$work/nokey.out"
printf 'mint\n' >&7
for _ in $(seq 200); do grep -q 'Type "rotate"' "$work/nokey.out" && break; sleep 0.05; done
cakeys="$(for d in $(shm_dirs); do find "$d" -name 'ca.key' -o -name 'probe-*.key'; done)"
kill -TERM "$pid"; wait "$pid"; exec 7>&-; rm -f "$work/answers"
grep -q 'Type "rotate"' "$work/nokey.out" && [ "$(grep -c 'Type "\|Enter to continue' "$work/nokey.out")" = 2 ] && [ -z "$cakeys" ] \
  && ok "one answer (mint) runs steps 1 to 4 to the install's prompt, no pause between; the CA key gone there" || fail "pause or key at the install prompt: $cakeys / $(grep -c 'Type "\|Enter to continue' "$work/nokey.out")"
# Signals bash has no default trap for, while the CA key exists.
for sig in USR1 ALRM PROF IO PWR STKFLT RTMIN RTMIN+3 RTMAX; do
  at_prompt "$work/exotic.out" KEY
  kill "-$sig" "$pid"; reap "$pid"; rc=$?
  exec 7>&-; rm -f "$work/answers"; out="$(cat "$work/exotic.out")"
  [ "$rc" != 0 ] && [[ "$out" == *"interrupted at step 2: nothing was installed"* ]] && [ "$(states "$out")" = 1 ] && [ "$(shm_dirs)" = "$before" ] \
    && ok "SIG$sig with the CA key made: interrupted, one state line, no key left" || fail "SIG$sig (rc $rc): $out / $(shm_dirs)"
done
# stdout a pipe closed early, both ways a run can meet it. PIPE at its default (a terminal's
# shell): the signal, answered like any other. PIPE ignored when the run began (a systemd service by
# default, some CI runners and other parents that ignore it and pass that on; this suite may itself
# run under one: so each case sets it, neither inherits it): bash can't trap it, the write fails instead and the run ends as an error.
answer 'mint\nrotate\n'; "${DFL[@]}" bash "$work/ca-ends" rotate 2> "$work/pipe.err" | head -c 1 > /dev/null; rc=${PIPESTATUS[0]}
out="$(cat "$work/pipe.err")"
[ "$rc" != 0 ] && [ "$(states "$out")" = 1 ] && [[ "$out" == *"interrupted at step"*"nothing was installed"* ]] && [ "$(shm_dirs)" = "$before" ] \
  && [ "$(openssl x509 -noout -fingerprint -sha256 -in "$D/ca.crt")" = "$fp1" ] \
  && ok "stdout a pipe closed early (SIGPIPE): one state line on stderr, unchanged, no key left" || fail "SIGPIPE (rc $rc): $out"
answer 'mint\nrotate\n'; "${IGN_PIPE[@]}" bash "$work/ca-ends" rotate 2> "$work/pipe.err" | head -c 1 > /dev/null; rc=${PIPESTATUS[0]}
out="$(cat "$work/pipe.err")"
[ "$rc" != 0 ] && [ "$(states "$out")" = 1 ] && [[ "$out" == *"failed at step"*"nothing was installed"* ]] && [ "$(shm_dirs)" = "$before" ] \
  && [ "$(openssl x509 -noout -fingerprint -sha256 -in "$D/ca.crt")" = "$fp1" ] \
  && ok "the same with SIGPIPE ignored from the start: the write fails, one state line, unchanged, no key left" || fail "SIGPIPE ignored (rc $rc): $out"

# --- broken sets ------------------------------------------------------------------------------
cp -a "$work/set1/." "$D/"
rm "$D/platform.claude.com.yaml"
out="$(ca status 2>&1)"; c="$(ca check 2>&1)"; rc=$?
ca status >/dev/null 2>&1; src=$?
[[ "$out" == *"platform.claude.com"*"BROKEN: missing"* ]] && [[ "$out" == *"The set is broken"* ]] && [ "$rc" = 2 ] && [ "$src" = 1 ] && [[ "$c" == *"broken"* ]] \
  && ok "a leaf missing: status BROKEN (exit 1), check exit 2" || fail "leaf missing (rc $rc): $out / $c"
cp -a "$work/set1/." "$D/"
answer 'mint\nrotate\n'; ca rotate >/dev/null 2>&1; cp "$work/set1/ca.crt" "$D/ca.crt"
out="$(ca status 2>&1)"; c="$(ca check 2>&1)"; rc=$?
[[ "$out" == *"BROKEN: not-issued-by-ca.crt"* ]] && [ "$rc" = 2 ] && ok "leaves of one CA, ca.crt of another (a rotate killed midway): broken, exit 2" || fail "mixed set (rc $rc): $out"
cp -a "$work/set1/." "$D/"
k2="$(mktemp)"; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$k2" 2>/dev/null
other="$(awk '{ printf "%s\\n", $0 }' "$k2")"; rm -f "$k2"
sed -i "s#^    private_key: { inline_string: \".*\" }\$#    private_key: { inline_string: \"$other\" }#" "$D/api.anthropic.com.yaml"
out="$(ca status 2>&1)"; ca check >/dev/null 2>&1; rc=$?
[[ "$out" == *"api.anthropic.com"*"BROKEN: key-mismatch"* ]] && [ "$rc" = 2 ] && ok "a leaf with another key: broken, exit 2" || fail "key mismatch (rc $rc): $out"
cp -a "$work/set1/." "$D/"; : > "$D/.new.AbC123"; : > "$D/notes.txt"
out="$(ca status 2>&1)"; ca check >/dev/null 2>&1; rc=$?
[[ "$out" == *"stray"*".new.AbC123"* ]] && [[ "$out" == *"stray"*"notes.txt"* ]] && [ "$rc" = 0 ] \
  && ok "stray files: status names them, check still exit 0" || fail "stray (rc $rc): $out"
rm -f "$D/.new.AbC123" "$D/notes.txt"
mv "$D/api.anthropic.com.yaml" "$work/swap"; mv "$D/platform.claude.com.yaml" "$D/api.anthropic.com.yaml"; mv "$work/swap" "$D/platform.claude.com.yaml"
out="$(ca status 2>&1)"; ca check >/dev/null 2>&1; rc=$?
[[ "$out" == *"api.anthropic.com"*"BROKEN: not-for-api.anthropic.com"* ]] && [ "$rc" = 2 ] && ok "leaf files swapped: broken (not for that host), exit 2" || fail "swapped (rc $rc): $out"
cp -a "$work/set1/." "$D/"; echo garbage > "$D/ca.crt"
out="$(ca status 2>&1)"; ca check >/dev/null 2>&1; rc=$?
[[ "$out" == *"CA        unreadable"* ]] && [ "$rc" = 2 ] && ok "a corrupt ca.crt: unreadable (not missing), exit 2" || fail "corrupt ca.crt (rc $rc): $out"
rm -f "${D:?}"/*; : > "$D/.new.Zz9"
out="$(ca status 2>&1)"
[[ "$out" == *"stray"*".new.Zz9"* ]] && ok "only a leftover .new file: status names it (not \"no CA minted\")" || fail ".new only: $out"
rm -f "$D/.new.Zz9"; cp -a "$work/set1/." "$D/"
out="$(ca mint --dry-run 2>&1)"
[[ "$out" == *"a real mint would refuse"* ]] && ok "mint --dry-run over a set: says a real mint would refuse" || fail "dry run over a set: $out"
answer 'mint\nrotate\n'; out="$(FAIL_MV=platform.claude.com bash "$work/ca" rotate 2>&1)"; rc=$?
s="$(ca status 2>&1)"
[ "$rc" != 0 ] && [[ "$out" == *"failed during the install: the set may be part old, part new"*"run airlock-envoy-ca rotate"* ]] && [ "$(states "$out")" = 1 ] && [[ "$s" == *BROKEN* ]] \
  && [ -z "$(find "$D" -name '.new.*')" ] && [ "$(shm_dirs)" = "$before" ] \
  && ok "a rename failing mid-install: says the set may be mixed, once; no .new file or key left" || fail "failed install (rc $rc): $out / $s"
cp -a "$work/set1/." "$D/"; rm "$D/platform.claude.com.yaml"; mkdir "$D/platform.claude.com.yaml"
answer 'mint\nrotate\n'; out="$(bash "$work/ca" rotate 2>&1)"; rc=$?
[ "$rc" != 0 ] && [[ "$out" == *"failed during the install"* ]] && [ -d "$D/platform.claude.com.yaml" ] && [ -z "$(ls -A "$D/platform.claude.com.yaml")" ] \
  && ok "a directory in a leaf's place: the install fails (mv -T), nothing moved into it" || fail "directory target (rc $rc): $out / $(ls -A "$D/platform.claude.com.yaml")"
rmdir "$D/platform.claude.com.yaml"
cp -a "$work/set1/." "$D/"
answer 'mint\nrotate\n'; out="$(FAIL_AFTER_INSTALL=1 bash "$work/ca" rotate 2>&1)"; rc=$?
[ "$rc" != 0 ] && [[ "$out" == *"failed after the install: the new set is in place"* ]] && [ "$(states "$out")" = 1 ] \
  && [ "$(openssl x509 -noout -fingerprint -sha256 -in "$D/ca.crt")" != "$fp1" ] && ca check >/dev/null 2>&1 \
  && ok "an error once the set is in place: says it is in place, once" || fail "error after install (rc $rc): $out"
rm -f "${D:?}"/*
answer 'mint\n\n\n'; out="$(FAIL_MV=api.anthropic.com bash "$work/ca" mint 2>&1)"; rc=$?
[ "$rc" != 0 ] && [[ "$out" == *"before anything was in place: nothing was installed; run airlock-envoy-ca mint again"* ]] && [ "$(states "$out")" = 1 ] \
  && [ -z "$(ls -A "$D")" ] && [[ "$(ca status)" == "no interception CA minted"* ]] \
  && ok "a first mint failing at its first rename: nothing installed, mint again (not rotate)" || fail "failed first mint (rc $rc): $out"
cp -a "$work/set1/." "$D/"
python3 -I -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$work/admin.sock"
out="$(ca status 2>&1)"; c="$(ca check 2>&1)"; rc=$?
[[ "$out" == *"UNKNOWN: the admin socket"* ]] && [ "$rc" = 1 ] && [[ "$c" == *"does not answer"* ]] \
  && ok "an admin socket that doesn't answer: status UNKNOWN, check exit 1 (not taken for not loaded)" || fail "dead admin socket (rc $rc): $out / $c"
rm -f "$work/admin.sock"

# --- the guard: a CA that would vouch for another name is never installed -----------------------
sed 's#-addext "nameConstraints=critical${constraints},excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"#-addext "nsComment=test"#' \
  "$work/ca" > "$work/ca-unconstrained"
rm -rf "$work/d2"; sed -i "s#^DIR=$D\$#DIR=$work/d2#" "$work/ca-unconstrained"
answer 'mint\n\n\n'; out="$(bash "$work/ca-unconstrained" mint 2>&1)"; rc=$?
! grep -q nameConstraints "$work/ca-unconstrained" && [ "$rc" != 0 ] && [[ "$out" == *"vouched for DNS:probe.invalid, outside its constraint"* ]] \
  && [ -z "$(ls -A "$work/d2" 2>/dev/null)" ] && [ "$(shm_dirs)" = "$before" ] \
  && ok "a CA without the name constraint: the probe verifies, nothing installed" || fail "unconstrained guard (rc $rc): $out"
sed -e 's#constraints+=",permitted;DNS:$h,excluded;DNS:.$h"#constraints+=",permitted;DNS:$h"#' -e "s#^DIR=$D\$#DIR=$work/d2#" "$work/ca" > "$work/ca-subdomains"
answer 'mint\n\n\n'; out="$(bash "$work/ca-subdomains" mint 2>&1)"; rc=$?
grep -q 'constraints+=",permitted;DNS:$h"' "$work/ca-subdomains" && [ "$rc" != 0 ] && [[ "$out" == *"vouched for DNS:probe.api.anthropic.com"* ]] \
  && [ -z "$(ls -A "$work/d2" 2>/dev/null)" ] && ok "a CA without the subdomain exclusions: the probe under a host verifies, nothing installed" || fail "subdomain guard (rc $rc): $out"
guard() {  # guard <name> <sed expression on the tool> <expected text>: the mutant installs nothing
  sed -e "$2" -e "s#^DIR=$D\$#DIR=$work/d2#" "$work/ca" > "$work/ca-mutant"
  rm -rf "$work/d2"; answer 'mint\n\n\n'; local out rc; out="$(bash "$work/ca-mutant" mint 2>&1)"; rc=$?
  ! cmp -s "$work/ca" "$work/ca-mutant" && [ "$rc" != 0 ] && [[ "$out" == *"$3"* ]] && [ -z "$(ls -A "$work/d2" 2>/dev/null)" ] \
    && [ "$(shm_dirs)" = "$before" ] && ok "$1: refused, nothing installed" || fail "$1 (rc $rc): $out"
  rm -rf "$work/d2"
}
guard "a CA without the IP exclusions: the IP probe verifies" 's#,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"#"#' "vouched for IP:127.0.0.1"
guard "a CA without the URI constraint: the URI probe verifies" 's#,permitted;URI:.invalid##' "vouched for URI:https://probe.example/"
guard "a CA without the email constraint: the email probe verifies" 's#,permitted;email:.invalid##' "vouched for email:probe@probe.example"
notshm=""
for d in "$work" "$repo"; do
  [ "$(stat -f -c %T "$d")" != tmpfs ] && [ "$(stat -f -c %T "$d")" != ramfs ] && { notshm="$(mktemp -d -p "$d" .notshm.XXXXXX)"; break; }
done
if [ -n "$notshm" ]; then
  guard "a /dev/shm that is not a tmpfs (a plain directory)" \
    "s#^SHM_PREFIX=/dev/shm/#SHM_PREFIX=$notshm/#" "is not a tmpfs"
  rm -rf "$notshm"
else
  echo "skip the tmpfs guard: no directory here that isn't a tmpfs"
fi
sed -e 's#-extfile "$tmp/probe.ext" -extensions "$p" -out "$tmp/probe-$p.crt"; } 2>#-extfile "$tmp/probe.ext" -extensions "$p" -not_before 20200101000000Z -not_after 20200102000000Z -out "$tmp/probe-$p.crt"; } 2>#' \
    -e "s#^DIR=$D\$#DIR=$work/d2#" "$work/ca" > "$work/ca-probe-expired"
answer 'mint\n\n\n'; out="$(bash "$work/ca-probe-expired" mint 2>&1)"; rc=$?
grep -q 'not_after 20200102000000Z' "$work/ca-probe-expired" && [ "$rc" != 0 ] && [[ "$out" == *"failed for another reason than its name"* ]] \
  && [ -z "$(ls -A "$work/d2" 2>/dev/null)" ] && ok "a probe failing for another reason (expired) proves nothing: nothing installed" || fail "probe reason guard (rc $rc): $out"

# --- in Envoy, with Node and Python as the clients -----------------------------------------------
for t in envoy node python3 curl; do
  command -v "$t" >/dev/null || { echo "skip the Envoy part: no $t"; echo "$fails failed"; [ "$fails" = 0 ]; exit; }
done
mkdir -p "$work/served"; cp -a "$work/set1/." "$D/"
# Envoy reads the leaves as SDS files, watching the directory as airlock-envoy-apply will.
envoy_conf() {  # envoy_conf <dir Envoy reads>
  printf 'node: { id: test, cluster: test }\n'
  printf 'admin: { address: { pipe: { path: %s, mode: 0600 } } }\n' "$work/admin.sock"
  printf 'static_resources:\n  listeners:\n  - name: tls\n'
  printf '    address: { socket_address: { address: 127.0.0.1, port_value: %s } }\n' "$PORT"
  printf '    listener_filters: [ { name: envoy.filters.listener.tls_inspector, typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector } } ]\n'
  printf '    filter_chains:\n'
  local h
  for h in api.anthropic.com platform.claude.com; do
    cat <<EOF
    - filter_chain_match: { server_names: ["$h"] }
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params: { tls_minimum_protocol_version: TLSv1_3 }
            tls_certificate_sds_secret_configs:
            - name: intercept-$h
              sds_config: { path_config_source: { path: "$1/$h.yaml", watched_directory: { path: "$1" } } }
      filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: t
          route_config: { virtual_hosts: [ { name: v, domains: ["*"], routes: [ { match: { prefix: "/" }, direct_response: { status: 200, body: { inline_string: "ok $h" } } } ] } ] }
          http_filters: [ { name: envoy.filters.http.router, typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router } } ]
EOF
  done
}
start_envoy() {  # start_envoy <dir>
  [ -z "$envoy_pid" ] || { kill "$envoy_pid"; wait "$envoy_pid" 2>/dev/null; envoy_pid=""; }
  rm -f "$work/admin.sock"
  envoy_conf "$1" > "$work/envoy.yaml"
  envoy -c "$work/envoy.yaml" --disable-hot-restart --concurrency 1 -l error > "$work/envoy.log" 2>&1 &
  envoy_pid=$!
  local _; for _ in $(seq 100); do
    [ -S "$work/admin.sock" ] && curl -fsS --unix-socket "$work/admin.sock" http://localhost/ready >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  echo "Envoy did not start:"; tail -5 "$work/envoy.log"; return 1
}
# node_get <host> [ca file]: "<status> <body> <serial>", or "ERR <code>"
node_get() {
  NODE_EXTRA_CA_CERTS=${2:-} node -e '
    const [host, port] = process.argv.slice(1);
    const req = require("https").get({ host: "127.0.0.1", port, servername: host, headers: { host } }, r => {
      const serial = r.socket.getPeerCertificate().serialNumber.toLowerCase().replace(/^0+/, "");
      let d = ""; r.on("data", c => d += c); r.on("end", () => console.log(r.statusCode, d, serial));
    });
    req.on("error", e => console.log("ERR", e.code));' "$1" "$PORT" 2>&1
}
py_get() {  # py_get <host> <ca file>: python3's default context (strict X.509 on 3.13+)
  python3 -I -c '
import socket, ssl, sys
host, port, ca = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ctx = ssl.create_default_context(cafile=ca)
ctx.verify_flags |= ssl.VERIFY_X509_STRICT   # the default from 3.13; set for older ones too
strict = bool(ctx.verify_flags & ssl.VERIFY_X509_STRICT)
try:
    with socket.create_connection(("127.0.0.1", port)) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        print("ok", t.version(), "strict" if strict else "not-strict")
except ssl.SSLError as e:
    print("ERR", e.reason)' "$1" "$PORT" "$2" 2>&1
}
serial() { leaf "$1" | openssl x509 -noout -serial | cut -d= -f2 | tr 'A-F' 'a-f' | sed 's/^0*//'; }

if start_envoy "$D"; then
  ok "Envoy $(envoy --version | grep -o '[0-9]*\.[0-9]*\.[0-9]*' | head -1) loads the set as SDS files"
  for h in api.anthropic.com platform.claude.com; do
    r="$(node_get "$h" "$D/ca.crt")"
    [ "$r" = "200 ok $h $(serial "$h")" ] && ok "Node with NODE_EXTRA_CA_CERTS: $h verified, served by this set's leaf" || fail "Node $h: $r"
    r="$(py_get "$h" "$D/ca.crt")"
    [ "$r" = "ok TLSv1.3 strict" ] && ok "Python, strict X.509 ($r): $h verified" || fail "Python $h: $r"
  done
  r="$(node_get api.anthropic.com)"
  [[ "$r" == "ERR UNABLE_TO_VERIFY_LEAF_SIGNATURE" || "$r" == "ERR SELF_SIGNED_CERT_IN_CHAIN" || "$r" == ERR\ * ]] \
    && ok "Node without the CA: refused ($r)" || fail "Node without the CA: $r"
  # --noproxy: straight to the local Envoy (in a box, HTTPS_PROXY would send a CONNECT to the real
  # proxy, which refuses it: a pass for the wrong reason, and a refusal in its log).
  curl -fsS --noproxy "*" --max-time 5 --resolve "api.anthropic.com:$PORT:127.0.0.1" "https://api.anthropic.com:$PORT/" >/dev/null 2>&1 \
    && fail "curl with the system trust store accepted the leaf" || ok "curl with the system trust store: refused"
  out="$(ca status 2>&1)"
  [[ "$out" == *"api.anthropic.com"*"serves this leaf"* ]] && [[ "$out" == *"platform.claude.com"*"serves this leaf"* ]] \
    && ok "status: Envoy serves this set (its /certs)" || fail "status with Envoy: $out"
  ca check >/dev/null 2>&1 && ok "check with Envoy serving the set: exit 0" || fail "check with Envoy serving"

  old_api="$(serial api.anthropic.com)"
  answer 'mint\nrotate\n'; ca rotate >/dev/null 2>&1 || fail "rotate with Envoy running"
  new_api="$(serial api.anthropic.com)"
  r=""; for _ in $(seq 50); do r="$(node_get api.anthropic.com "$D/ca.crt")"; [ "$r" = "200 ok api.anthropic.com $new_api" ] && break; sleep 0.1; done
  [ "$r" = "200 ok api.anthropic.com $new_api" ] && [ "$new_api" != "$old_api" ] \
    && ok "rotate: Envoy serves the new leaf without a restart (Node with the new CA)" || fail "after rotate: $r"
  r="$(node_get api.anthropic.com "$work/set1/ca.crt")"
  [[ "$r" == ERR\ * ]] && ok "rotate: a client still trusting the old CA fails ($r)" || fail "old CA after rotate: $r"
  r="$(node_get platform.claude.com "$D/ca.crt")"
  [ "$r" = "200 ok platform.claude.com $(serial platform.claude.com)" ] && ok "rotate: platform.claude.com's new leaf too" || fail "platform after rotate: $r"

  # Envoy reading a copy that falls behind: status and check notice.
  cp -a "$D/." "$work/served/"
  start_envoy "$work/served" || fail "Envoy on the copy"
  answer 'mint\nrotate\n'; ca rotate >/dev/null 2>&1
  out="$(ca status 2>&1)"; c="$(ca check 2>&1)"; rc=$?
  [[ "$out" == *"serves ANOTHER certificate"* ]] && [ "$rc" = 2 ] && [[ "$c" == *"Envoy serves another certificate"* ]] \
    && ok "Envoy serving an older set: status says so, check exit 2" || fail "stale Envoy (rc $rc): $out / $c"
  ! grep -qi 'PRIVATE KEY' "$work/envoy.log" && ok "no key in Envoy's log" || fail "a key in Envoy's log"
else
  fail "Envoy did not start with the set"
fi

echo "$fails failed"
[ "$fails" = 0 ]
