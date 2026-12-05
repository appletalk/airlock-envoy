#!/bin/bash
# Interception end to end: a site file with four listeners on the built-in anthropic hosts (a:
# intercept on, the defaults paths log and content enforce; e: paths enforce, content log; w:
# intercept on and web, with the web Envoy running too; p: no intercept line, the plain tunnel),
# its rendered config run by a real Envoy, a certificate set
# from airlock-envoy-ca, a stand-in for both hosts (test/intercept/upstream.py, TLS 1.3, that
# counts what reaches it), and clients the way a box sends: CONNECT through the listener's
# socket. No network. Runs as any user, no podman or root. Needs envoy, python3, openssl,
# curl, socat, jq.
# Checks read "<condition> && ok ... || fail ...": ok always succeeds.
# shellcheck disable=SC2015
set -u
cd "$(dirname "$0")/.." || exit
repo=$PWD
for t in envoy python3 openssl curl socat jq; do command -v "$t" >/dev/null || { echo "skipped: no $t"; exit 3; }; done
work="$(mktemp -d)"
pids=()
# shellcheck disable=SC2329  # run by the trap
cleanup() { kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null; if [ -n "${KEEP:-}" ]; then echo "kept $work"; else rm -rf "$work"; fi; }
trap cleanup EXIT
fails=0
ok()   { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails+1)); }
PXA=18301 PXE=18302 PXP=18303 PXW=18304
TOKEN="Bearer sk-ant-oat01-FAKETOKEN-0123456789abcdefghijklmnopqrstuvwxyz"
# Its ports must be free: a bridge that can't bind would leave the requests to whatever holds them.
for port in $PXA $PXE $PXP $PXW 18397 18398 18399; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then echo "FAIL port $port is in use (another run of this suite?)"; exit 1; fi
done
cd "$work" || exit

# The interception certificates, made by airlock-envoy-ca (its paths moved here, as test/ca.sh does).
mkdir intercept
# shellcheck disable=SC2016  # the tool's own text
sed -e "s#^DIR=/etc/airlock-envoy/intercept\$#DIR=$work/intercept#" -e "s#^TTY=/dev/tty\$#TTY=$work/answers#" \
    -e "s#^LOCK=/run/airlock-envoy-ca.lock #LOCK=$work/ca.lock #" -e "s#^APPLY=/usr/local/sbin/airlock-envoy-apply #APPLY=/bin/true #" \
    -e 's#^need_root() {.*#need_root() { :; }#' -e 's#^own() {.*#own() { :; }#' \
    -e 's#{ exec 3<> "$TTY"; }#{ exec 3< "$TTY"; }#' -e 's#>&3$#>\&2#' \
    -e 's#^    getent group airlock-envoy >/dev/null || die .*#    :#' "$repo/install/airlock-envoy-ca" > ca-tool
printf 'mint\n\n\n' > answers
bash ca-tool mint > ca.out 2>&1 && [ -f intercept/ca.crt ] || { echo "FAIL minting the certificates:"; tail -5 ca.out; exit 1; }

# The stand-in's own certificate, from a CA of its own: what Envoy's upstream leg must trust.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -keyout up-ca.key -out up-ca.pem -days 2 -subj /CN=upstream-test-ca 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -keyout up.key -out up.csr -subj /CN=api.anthropic.com 2>/dev/null
printf 'subjectAltName=DNS:api.anthropic.com,DNS:platform.claude.com\nauthorityKeyIdentifier=keyid:always\n' > up.ext
openssl x509 -req -sha384 -in up.csr -CA up-ca.pem -CAkey up-ca.key -CAcreateserial -out up.pem -days 2 -extfile up.ext 2>/dev/null
python3 -I "$repo/test/intercept/upstream.py" up.pem up.key up.port up.count 2>up.err & pids+=($!)
for _ in $(seq 50); do [ -s up.port ] && break; sleep 0.1; done
UP=$(cat up.port)
upcount() { cat up.count 2>/dev/null || echo 0; }

cat > site <<'EOF'
a @anthropic
e @anthropic
p @anthropic
w @anthropic web
client w t
client a t
client e t
client p t
intercept a anthropic on
intercept e anthropic on paths enforce content log
intercept w anthropic on allow server-web-tool,domain-check
EOF
"$repo/install/airlock-envoy-apply" --render site > rendered.yaml || { echo "FAIL render"; exit 1; }
sed -e "s#/run/airlock-envoy-internal/#$work/#" -e "s#/etc/airlock-envoy/intercept#$work/intercept#g" \
    -e "s#address: \"api.anthropic.com\", port_value: 443#address: \"127.0.0.1\", port_value: $UP#" \
    -e "s#address: \"platform.claude.com\", port_value: 443#address: \"127.0.0.1\", port_value: $UP#" \
    -e "s#/etc/ssl/certs/ca-certificates.crt#$work/up-ca.pem#" \
    -e "s#path: /var/log/airlock-envoy/access.jsonl#path: $work/access.jsonl#" \
    -e "s#/run/airlock-envoy-web/#$work/web/#" -e "s#request_timeout: 60s#request_timeout: 20s#" rendered.yaml > envoy.yaml
mkdir web
"$repo/install/airlock-envoy-apply" --render-web site | sed -e "s#/run/airlock-envoy-web/#$work/web/#" \
    -e "s#path: /var/log/airlock-envoy-web/web.jsonl#path: $work/web.jsonl#" > envoy-web.yaml || { echo "FAIL render-web"; exit 1; }
[ "$(grep -c "port_value: $UP" envoy.yaml)" -ge 4 ] && ! grep -q '/etc/airlock-envoy/intercept' envoy.yaml && grep -q 'max_connections: 16$' envoy.yaml \
  && ok "render: the intercepting listeners' upstreams and certificates moved here" || fail "the test config"

# Envoy as the units run it: under MemoryDenyWriteExecute (test/mdwe-exec.py) with one worker.
mdwe=(python3 -I "$repo/test/mdwe-exec.py") under="under MemoryDenyWriteExecute"
"${mdwe[@]}" true 2>/dev/null; rc=$?
if [ "$rc" = 3 ] && [ "${REQUIRE_MDWE:-}" != 1 ]; then
  echo "skip MemoryDenyWriteExecute: the kernel lacks PR_SET_MDWE (Linux 6.3+); Envoy runs without it"; mdwe=() under="WITHOUT MemoryDenyWriteExecute"
elif [ "$rc" != 0 ]; then fail "test/mdwe-exec.py true: exit $rc"; mdwe=(); fi
# WORKERS=<n> runs it with n workers (default 1; production has one per CPU).
"${mdwe[@]}" envoy -c envoy.yaml --concurrency "${WORKERS:-1}" --disable-hot-restart -l warning > envoy.log 2>&1 & envoy_pid=$!; pids+=("$envoy_pid")
"${mdwe[@]}" envoy -c envoy-web.yaml --concurrency 1 --disable-hot-restart --base-id 7 -l warning > envoy-web.log 2>&1 & pids+=($!)
for _ in $(seq 100); do [ -S a.sock ] && [ -S e.sock ] && [ -S p.sock ] && [ -S w.sock ] && [ -S web/w.sock ] && break; sleep 0.1; done
[ -S a.sock ] || { echo "FAIL Envoy did not start:"; tail -20 envoy.log; exit 1; }
# A box reaches its socket through a local TCP port, as the box's own relay does.
for x in a:$PXA e:$PXE p:$PXP w:$PXW; do
  socat "TCP-LISTEN:${x#*:},bind=127.0.0.1,reuseaddr,fork" "UNIX-CONNECT:$work/${x%%:*}.sock" 2>/dev/null & pids+=($!)
done
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$PXP/" && break; sleep 0.1; done
ok "Envoy $under, one worker"

CA=$work/intercept/ca.crt
# HTTP/1.1 to Envoy, as Claude Code chose in the lab (with HTTP/2 offered): the upstream leg
# speaks the client's protocol, and the stand-in speaks HTTP/1.1 only.
cx() { local px=$1; shift; curl -s --http1.1 --max-time 20 -x "http://127.0.0.1:$px" --cacert "$CA" "$@"; }
post() {  # post <proxy port> <path> <body> [curl args]: the status
  local px=$1 path=$2 body=$3; shift 3
  cx "$px" -o "$work/resp" -w '%{http_code}' -H "authorization: $TOKEN" -H 'content-type: application/json' --data-binary "$body" "$@" "https://api.anthropic.com$path"
}

# 1. Passes: a model call, the answer's usage read, upstream TLS 1.3 verified.
code=$(post "$PXA" /v1/messages '{"model":"claude-test","messages":[{"role":"user","content":"hi"}]}')
[ "$code" = 200 ] && [ "$(jq -r .model resp)" = claude-test ] && ok "a model call through listener a passes" || fail "model call: $code $(cat resp)"
# 2. A stream: not held back, gzip unpacked toward the box, its usage read; the client's Accept-Encoding upstream unchanged.
out="$(python3 -I "$repo/test/intercept/client.py" sse "$PXA" "$CA" 2>&1)"
first=$(jq -r .first <<< "$out" 2>/dev/null)
[ "$(jq -r .status <<< "$out" 2>/dev/null)" = 200 ] && awk -v f="$first" 'BEGIN { exit !(f < 0.8) }' \
  && [ "$(jq -r '.events | join(",")' <<< "$out")" = "message_start,content_block_delta,message_delta,message_stop" ] \
  && ok "a stream streams (first event at ${first}s, the fake pauses 1 s after it)" || fail "stream: $out"
out="$(cx "$PXA" -H "authorization: $TOKEN" -H 'accept-encoding: gzip, br' https://api.anthropic.com/v1/models)"
[ "$(jq -r .accept_encoding <<< "$out" 2>/dev/null)" = "gzip, br" ] && [ "$(jq -r .saw_authorization <<< "$out")" = true ] \
  && ok "the box's Accept-Encoding and its login reach upstream unchanged" || fail "headers upstream: $out"
# Method-override, rewrite and forwarding headers are stripped on both hosts (the check read the
# path and method the host acts on); the plain-HTTP routes strip the same.
rw=(-H 'X-HTTP-Method-Override: DELETE' -H 'X-HTTP-Method: DELETE' -H 'X-Method-Override: DELETE' -H 'X-Original-URL: /v1/sessions'
    -H 'X-Rewrite-URL: /v1/sessions' -H 'X-Original-Method: DELETE' -H 'X-Forwarded-Host: evil.example' -H 'X-Forwarded-For: 192.0.2.1' -H 'Forwarded: host=evil.example'
    -H 'X-Forwarded: a' -H 'Forwarded-For: 192.0.2.1' -H 'X-Original-URI: /v1/sessions' -H 'X-Rewrite-URI: /v1/sessions'
    -H 'X-Real-IP: 192.0.2.1' -H 'X-Client-IP: 192.0.2.1' -H 'X-Envoy-Original-Path: /v1/sessions')
out="$(cx "$PXA" -H "authorization: $TOKEN" "${rw[@]}" https://api.anthropic.com/v1/models)"
[ "$(jq -c .rewrite_headers <<< "$out" 2>/dev/null)" = '[]' ] && [ "$(jq -r .saw_authorization <<< "$out")" = true ] \
  && ok "rewrite and method-override headers stripped toward api.anthropic.com (the login still goes)" || fail "rewrite headers upstream (api): $out"
out="$(cx "$PXA" "${rw[@]}" -H 'content-type: application/x-www-form-urlencoded' --data 'grant_type=x' https://platform.claude.com/v1/oauth/token)"
[ "$(jq -c .rewrite_headers <<< "$out" 2>/dev/null)" = '[]' ] && [ "$(jq -r .access_token <<< "$out")" = fake-access ] \
  && ok "the same toward platform.claude.com" || fail "rewrite headers upstream (platform): $out"
# A huge path and Host (Envoy takes headers up to 60 KiB): capped in the log line (below).
long="$(head -c 30000 /dev/zero | tr '\0' 'a')"
cx "$PXA" -o /dev/null "https://api.anthropic.com/v1/longpath-$long?k$long=1"
cx "$PXA" -o /dev/null -H "host: x$long.example" https://api.anthropic.com/v1/models
# 3. A TLS 1.2 client is refused.
cx "$PXA" --tls-max 1.2 -o /dev/null https://api.anthropic.com/v1/models; rc=$?
[ "$rc" = 35 ] && ok "a TLS 1.2 client is refused (curl 35)" || fail "TLS 1.2 client: curl $rc"
# 4. Content (enforce on a): reach-out refused with 400, never upstream.
before=$(upcount)
for b in \
  '{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}],"messages":[]}' \
  '{"model":"m","tools":[{"type":"web_fetch_20250910","name":"w"}],"messages":[]}' \
  '{"model":"m","mcp_servers":[{"type":"url","url":"https://example.org/sse","name":"x"}],"messages":[]}' \
  '{"model":"m","messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://example.org/a.pdf"}}]}]}' \
  '{"requests":[{"custom_id":"a","params":{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}],"messages":[]}}]}'; do
  code=$(post "$PXA" /v1/messages "$b")
  [ "$code" = 400 ] && [ "$(jq -r .error.type resp)" = invalid_request_error ] && ok "refused (400 invalid_request_error): ${b:0:60}" || fail "not refused ($code): $b"
done
[ "$(upcount)" = "$before" ] && ok "none of them reached upstream" || fail "a refused request reached upstream"
code=$(post "$PXA" /v1/messages '{"model":"m","messages":[{"role":"assistant","content":[{"type":"web_search_tool_result","tool_use_id":"x","content":[]}]}]}')
[ "$code" = 200 ] && ok "a past web-search result in the conversation passes" || fail "false positive: $code"
printf '{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}]}' | gzip > gz.json
code=$(cx "$PXA" -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H 'content-encoding: gzip' --data-binary @gz.json https://api.anthropic.com/v1/messages)
[ "$code" = 400 ] && ok "a compressed body refused (400)" || fail "gzip body: $code"
for b in 'not json' '[1,2]' '{"model":"m",'; do
  code=$(post "$PXA" /v1/messages "$b"); [ "$code" = 400 ] && ok "an unreadable body refused: $b" || fail "unreadable '$b': $code"
done
python3 -I -c 'print("{\"a\":" + "[" * 300 + "]" * 300 + "}")' > deep.json
code=$(cx "$PXA" -o /dev/null -w '%{http_code}' -H 'content-type: application/json' --data-binary @deep.json https://api.anthropic.com/v1/messages)
[ "$code" = 400 ] && ok "a body nested 300 deep refused" || fail "deep body: $code"
code=$(cx "$PXA" -o /dev/null -w '%{http_code}' 'https://api.anthropic.com/api/web/domain_info?domain=example.org')
[ "$code" = 400 ] && ok "WebFetch's domain check refused" || fail "domain check: $code"
code=$(cx "$PXA" -o /dev/null -w '%{http_code}' -X GET -H 'content-type: application/json' --data '{"a":1}' https://api.anthropic.com/v1/models)
[ "$code" = 400 ] && ok "a body on GET refused" || fail "body on GET: $code"
rc_body='{"events":[{"type":"system","subtype":"init","mcp_servers":[],"tools":["mcp__x__y"]}]}'
code=$(post "$PXA" /v1/code/sessions/cse_017abc/worker/events "$rc_body")
# A real-length session id, on a checked route and on one Envoy answers itself: masked in the log.
post "$PXA" /v1/code/sessions/cse_01AbCdEfGhIjKlMnOpQrStUv/worker/heartbeat '{}' >/dev/null
cx "$PXA" -o /dev/null https://platform.claude.com/v1/sessions/session_01AbCdEfGhIjKlMnOpQrStUv/x
post "$PXA" /v1/code/sessions/cse_01Ab-Cd_EfGhIjKlMnOp-QrStUv/worker/heartbeat '{}' >/dev/null
[ "$code" = 404 ] && ok "Remote Control's event upload naming MCP passes upstream (the fake's 404)" || fail "RC events: $code"
# 5. Each tunnel answers for its own host only; platform for /v1/oauth/ only; no upgrades.
code=$(cx "$PXA" -o /dev/null -w '%{http_code}' -H 'host: platform.claude.com' https://api.anthropic.com/v1/models)
[ "$code" = 421 ] && ok "another Host inside the api tunnel refused (421)" || fail "Host via api: $code"
code=$(cx "$PXA" -o /dev/null -w '%{http_code}' -H 'host: api.anthropic.com' https://platform.claude.com/v1/oauth/token)
[ "$code" = 421 ] && ok "another Host inside the platform tunnel refused (421)" || fail "Host via platform: $code"
code=$(cx "$PXA" -o resp -w '%{http_code}' -H 'content-type: application/x-www-form-urlencoded' --data 'grant_type=refresh_token&refresh_token=FAKETOKEN-REFRESH' https://platform.claude.com/v1/oauth/token)
[ "$code" = 200 ] && ok "the token refresh on platform passes" || fail "token refresh: $code"
code=$(cx "$PXA" -o /dev/null -w '%{http_code}' https://platform.claude.com/v1/organizations)
[ "$code" = 400 ] && ok "platform outside /v1/oauth/ refused" || fail "platform other path: $code"
out="$(python3 -I "$repo/test/intercept/client.py" ws "$PXA" "$CA" 2>&1)"
# Envoy answers an upgrade the connection manager isn't set up for (403) before any route; the
# no-upgrade route (400) is there should that ever change.
st="$(jq -r .status <<< "$out" 2>/dev/null)"
[[ "$st" == *" 400 "* || "$st" == *" 403 "* ]] && ok "a WebSocket upgrade refused ($st)" || fail "upgrade: $out"
# 6. A large request passes whole.
python3 -I -c 'import json; print(json.dumps({"model":"m","messages":[{"role":"user","content":"x" * (8 << 20)}]}))' > big.json
code=$(cx "$PXA" -o resp -w '%{http_code}' -H 'content-type: application/json' --data-binary @big.json https://api.anthropic.com/v1/messages)
[ "$code" = 200 ] && [ "$(jq -r .got_bytes resp)" = "$(stat -c %s big.json)" ] && ok "an 8 MiB request passes whole" || fail "large request: $code"
# 7. Listener e: paths enforce, content log.
code=$(cx "$PXE" -o /dev/null -w '%{http_code}' -H "authorization: $TOKEN" https://api.anthropic.com/v1/models)
[ "$code" = 400 ] && ok "listener e (paths enforce): an endpoint not on the list refused" || fail "e unknown path: $code"
before=$(upcount)
code=$(post "$PXE" /v1/messages '{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}],"messages":[]}')
[ "$code" = 200 ] && [ "$(upcount)" != "$before" ] && ok "listener e (content log): a web tool passes upstream" || fail "e content log: $code"
# 7b. Listener w: content enforce with allow server-web-tool,domain-check (a web agent's own
# research tools): a web tool passes upstream, an MCP server is still refused.
before=$(upcount)
code=$(post "$PXW" /v1/messages '{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}],"messages":[]}')
[ "$code" = 200 ] && [ "$(upcount)" != "$before" ] && ok "listener w (allow server-web-tool): a web tool passes upstream" || fail "w allow web tool: $code"
code=$(post "$PXW" /v1/messages '{"model":"m","mcp_servers":[{"type":"url","url":"https://x.example","name":"x"}],"messages":[]}')
[ "$code" = 400 ] && ok "listener w (allow server-web-tool): an MCP server still refused" || fail "w mcp: $code"
before=$(upcount)
code=$(post "$PXW" /v1/messages '{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}],"mcp_servers":[{"type":"url","url":"https://x.example","name":"x"}],"messages":[]}')
[ "$code" = 400 ] && [ "$(upcount)" = "$before" ] && ok "listener w (allow server-web-tool): an allowed web tool first doesn't hide an MCP server after it" || fail "w web tool then mcp: $code"
# 8. Listener p: no interception; the tunnel ends at the real host's certificate, not ours.
code=$(curl -s --http1.1 --max-time 20 -x "http://127.0.0.1:$PXP" --cacert "$CA" -o /dev/null -w '%{http_code}' https://api.anthropic.com/v1/models); rc=$?
code2=$(curl -s --http1.1 --max-time 20 -x "http://127.0.0.1:$PXP" --cacert "$work/up-ca.pem" -o /dev/null -w '%{http_code}' https://api.anthropic.com/v1/models)
[ "$rc" = 60 ] && [ "$code2" = 200 ] && ok "listener p (no intercept line): the plain tunnel, the host's own certificate" || fail "p: rc $rc / $code2"

# 8b. Paths as the host would read them: variants of the domain check and of the OAuth pin.
for path in '//api/web/domain_info?domain=x' '/api//web/domain_info?domain=x' '/API/web/domain_info?domain=x' \
            '/api/web/./domain_info?domain=x' '/v1/../api/web/domain_info?domain=x' '/api/web/domain%5Finfo?domain=x' \
            '/api/web%2Fdomain_info?domain=x'; do
  code=$(cx "$PXA" --path-as-is -o /dev/null -w '%{http_code}' "https://api.anthropic.com$path")
  [ "$code" = 400 ] && ok "the domain check as $path: refused" || fail "domain check variant $path: $code"
done
before=$(grep -c '"route":"oauth"' access.jsonl 2>/dev/null || true)
for path in '/v1/oauth/../organizations' '/v1/oauth/%2e%2e/organizations' '/v1/oauth/..%2Forganizations'; do
  code=$(cx "$PXA" --path-as-is -o /dev/null -w '%{http_code}' "https://platform.claude.com$path")
  [ "$code" = 400 ] && ok "platform $path: refused" || fail "platform variant $path: $code"
done
cx "$PXA" --path-as-is -o /dev/null 'https://platform.claude.com/v1/oauth//../hello'
# 8c. platform's bodies are never read: a "model" in one is not logged.
cx "$PXA" -o /dev/null -H 'content-type: application/json' --data '{"model":"SECRET-IN-OAUTH-BODY","refresh_token":"FAKETOKEN-R2"}' https://platform.claude.com/v1/oauth/token
# 8d. Listener w (web too): the intercepted hosts in any case go through the check; their name
# inside another host's tunnel is refused by the web Envoy.
out="$(python3 -I "$repo/test/intercept/client.py" connect "$PXW" "$CA" API.ANTHROPIC.COM:443 api.anthropic.com)"
[ "$(jq -r .tls <<< "$out")" = ok ] && ok "w: CONNECT API.ANTHROPIC.COM:443 is intercepted (our certificate)" || fail "w uppercase: $out"
# (No network here, so a name web would dial fails anyway: the web Envoy's own log says whether
# it was refused by name, route deny-internal-name, or tried, route web.)
for n in api.anthropic.com platform.claude.com console.anthropic.com claude.ai; do
  python3 -I "$repo/test/intercept/client.py" connect "$PXW" "$CA" example.org:443 "$n" >/dev/null
done
for _ in $(seq 50); do [ "$(grep -c '"route":"deny-internal-name"' web.jsonl 2>/dev/null)" -ge 4 ] && break; sleep 0.1; done
[ "$(grep -c '"route":"deny-internal-name"' web.jsonl 2>/dev/null)" = 4 ] && ! grep -q '"route":"web"' web.jsonl \
  && ok "w: Anthropic's names as the server name in a web tunnel refused by the web Envoy (4 of 4, none dialled)" || fail "w web bypass: $(cat web.jsonl 2>/dev/null)"
# 8e2. Answers a box stops reading: 16 tunnels each asking for 256 MiB and reading none of it.
# Measured before the large-request tests (memory they free is reused and would hide growth).
# The answer sits in a chain of 1 MiB buffers (upstream, the intercepting stream and connection,
# the outer tunnel, the box's connection): about 4 MiB a connection, not the request limit;
# Envoy grows by tens of megabytes, not hundreds. And a request over 16 MiB is refused.
base=$(awk '/VmRSS/ { print $2 }' "/proc/$envoy_pid/status")
( while kill -0 "$envoy_pid" 2>/dev/null; do awk '/VmRSS/ { print $2 }' "/proc/$envoy_pid/status"; sleep 0.2; done > noread-rss.txt ) & sampler=$!
python3 -I "$repo/test/intercept/client.py" noread "$PXA" "$CA" 16 6 > /dev/null 2>&1
kill "$sampler" 2>/dev/null; wait "$sampler" 2>/dev/null
grow=$(( $(sort -n noread-rss.txt | tail -1) - base ))
[ "$grow" -lt 102400 ] && ok "16 answers of 256 MiB unread: Envoy grew $((grow / 1024)) MiB (about 4 MiB a connection held back)" || fail "unread answers: Envoy grew $grow kB"
python3 -I -c 'import json; print(json.dumps({"model":"m","messages":[{"role":"user","content":"x" * (17 << 20)}]}))' > over.json
code=$(cx "$PXA" -o /dev/null -w '%{http_code}' -H 'content-type: application/json' --data-binary @over.json https://api.anthropic.com/v1/messages)
[ "$code" = 413 ] && ok "a 17 MiB request: 413, over the request limit" || fail "17 MiB request: $code"

# 8e. Many large unfinished requests: the intercepting listener's connection cap (16, as
# rendered) holds what one listener can buffer; the held ones go when the request timeout
# (lowered here to 20 s) ends them; other listeners work throughout.
peak=0
( while kill -0 "$envoy_pid" 2>/dev/null; do awk '/VmRSS/ { print $2 }' "/proc/$envoy_pid/status"; sleep 0.2; done > rss.txt ) & sampler=$!
python3 -I "$repo/test/intercept/client.py" hog "$PXA" "$CA" 24 15 > hog.out 2>&1 & hog=$!
sleep 3
code=$(curl -s --http1.1 --max-time 10 -x "http://127.0.0.1:$PXP" --cacert "$work/up-ca.pem" -o /dev/null -w '%{http_code}' https://api.anthropic.com/v1/models)
code_e=$(post "$PXE" /v1/messages '{"model":"claude-test","messages":[]}')
wait "$hog"; kill "$sampler" 2>/dev/null; wait "$sampler" 2>/dev/null
out=$(cat hog.out); peak=$(sort -n rss.txt | tail -1)
held=$(( $(jq -r .tunnels <<< "$out" 2>/dev/null || echo 0) - $(jq -r .cut <<< "$out" 2>/dev/null || echo 0) ))
[ "$held" -ge 10 ] && [ "$held" -le 16 ] && [ "${peak:-0}" -lt 600000 ] && kill -0 "$envoy_pid" 2>/dev/null \
  && ok "24 tunnels x 15 MiB on listener a: Envoy held $held (its cap is 16), refused the rest; peak RSS $((peak / 1024)) MiB" || fail "memory: $out, held $held, peak ${peak} kB"
[ "$code" = 200 ] && [ "$code_e" = 200 ] && ok "meanwhile listeners p (plain tunnel) and e (intercepting) answer normally" || fail "other listeners during the hog: p $code, e $code_e"
for _ in $(seq 60); do code=$(post "$PXA" /v1/messages '{"model":"claude-test","messages":[]}'); [ "$code" = 200 ] && break; sleep 0.5; done
[ "$code" = 200 ] && ok "once the held requests time out, a model call passes again" || fail "after the hog: $code"

# 8f. Upstream variants, each with its own short Envoy run of the same config: a certificate for
# another name (signed by the trusted CA), a server with X25519 only (no post-quantum hybrid),
# and an HTTP/2 server (the pass path over HTTP/2 end to end).
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -keyout other.key -out other.csr -subj /CN=other.example 2>/dev/null
printf 'subjectAltName=DNS:other.example\n' > other.ext
openssl x509 -req -sha384 -in other.csr -CA up-ca.pem -CAkey up-ca.key -CAcreateserial -out other.pem -days 2 -extfile other.ext 2>/dev/null
variant() {  # variant <name> <upstream port> <check...>: Envoy on that upstream, then the check
  local name=$1 port=$2 vpid spid rc; shift 2
  mkdir -p "v-$name"
  sed -e "s#port_value: $UP#port_value: $port#g" -e "s#$work/\([a-z]*\)\.sock#$work/v-$name/\1.sock#g" \
      -e "s#$work/admin.sock#$work/v-$name/admin.sock#" -e "s#$work/access.jsonl#$work/v-$name/access.jsonl#" envoy.yaml > "v-$name/envoy.yaml"
  envoy -c "v-$name/envoy.yaml" --concurrency 1 --disable-hot-restart --base-id $((20 + RANDOM % 1000)) -l error > "v-$name/envoy.log" 2>&1 & vpid=$!
  for _ in $(seq 100); do [ -S "v-$name/a.sock" ] && break; sleep 0.1; done
  socat "TCP-LISTEN:18399,bind=127.0.0.1,reuseaddr,fork" "UNIX-CONNECT:$work/v-$name/a.sock" 2>/dev/null & spid=$!
  for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:18399/ && break; sleep 0.1; done
  "$@"; rc=$?
  kill "$spid" "$vpid" 2>/dev/null; wait "$spid" "$vpid" 2>/dev/null
  return "$rc"
}
vcode() { curl -s "$@" --max-time 20 -x http://127.0.0.1:18399 --cacert "$CA" -o "$work/vresp" -w '%{http_code}' -H 'content-type: application/json' --data '{"model":"claude-test","messages":[]}' https://api.anthropic.com/v1/messages; }
openssl s_server -quiet -accept 18398 -cert other.pem -key other.key -tls1_3 -www > /dev/null 2>&1 & ssl1=$!
c=$(variant badname 18398 vcode --http1.1); kill "$ssl1" 2>/dev/null; wait "$ssl1" 2>/dev/null
[ "$c" = 503 ] && ok "an upstream certificate for another name (from a trusted CA): refused (503)" || fail "wrong upstream name: $c"
openssl s_server -quiet -accept 18397 -cert up.pem -key up.key -tls1_3 -groups X25519 -www > /dev/null 2>&1 & ssl2=$!
c=$(variant x25519 18397 vcode --http1.1); kill "$ssl2" 2>/dev/null; wait "$ssl2" 2>/dev/null
[ "$c" = 503 ] && ok "an upstream offering X25519 only (no X25519MLKEM768): refused (503)" || fail "X25519-only upstream: $c"
if command -v node >/dev/null; then
  node "$repo/test/intercept/h2-upstream.js" up.pem up.key h2.port > h2.err 2>&1 & h2=$!
  for _ in $(seq 50); do [ -s h2.port ] && break; sleep 0.1; done
  c=$(variant h2 "$(cat h2.port)" vcode --http2); kill "$h2" 2>/dev/null; wait "$h2" 2>/dev/null
  [ "$c" = 200 ] && [ "$(jq -r .protocol vresp)" = 1.1 ] && ok "a box offering HTTP/2 is answered in HTTP/1.1 (one request per connection), upstream likewise; the call passes" || fail "HTTP/2 offered: $c $(cat vresp)"
else
  echo "skip HTTP/2 end to end: no node"
fi

# 8g. LOAD=<rounds>: sustained load, as a box might: three intercepting listeners (a, e, w), 16
# connections each, valid 15 MiB requests, that many rounds; Envoy's memory at its peak and when idle
# after (with WORKERS=<CPUs> this is production's shape). Reported, and Envoy must stay under
# its unit's MemoryMax (4 GiB).
if [ -n "${LOAD:-}" ]; then
  python3 -I -c 'import json; print(json.dumps({"model":"claude-test","messages":[{"role":"user","content":"x" * (15 << 20)}]}))' > load.json
  ( while kill -0 "$envoy_pid" 2>/dev/null; do awk '/VmRSS/ { print $2 }' "/proc/$envoy_pid/status"; sleep 0.2; done > load-rss.txt ) & sampler=$!
  lfail=0
  for _ in $(seq "$LOAD"); do   # LOAD=<rounds>
    lp=()
    for px in $PXA $PXE $PXW; do
      for _ in $(seq 16); do
        cx "$px" -o /dev/null -w '%{http_code}\n' -H 'content-type: application/json' --data-binary @load.json https://api.anthropic.com/v1/messages >> load-codes.txt & lp+=($!)
      done
    done
    wait "${lp[@]}" 2>/dev/null
  done
  sleep 3
  kill "$sampler" 2>/dev/null; wait "$sampler" 2>/dev/null
  idle=$(awk '/VmRSS/ { print $2 }' "/proc/$envoy_pid/status"); lpeak=$(sort -n load-rss.txt | tail -1)
  lfail=$(grep -vc '^200$' load-codes.txt)
  # Not a fixed truth about every host, but what the docs promise for this shape: well under the
  # unit's 4 GiB (without the collection after each check, three rounds already reached 3.7).
  [ "$lpeak" -lt 2621440 ] && [ "$lfail" = 0 ] && kill -0 "$envoy_pid" 2>/dev/null \
    && ok "load (${WORKERS:-1} workers, 3 listeners x 16 x $LOAD rounds of 15 MiB): peak RSS $((lpeak / 1024)) MiB, idle after $((idle / 1024)) MiB, $lfail of $(wc -l < load-codes.txt) not 200" \
    || fail "load: peak $lpeak kB, idle $idle kB, $lfail failed"
fi

# 9. The log (Envoy's file log is buffered: wait for the last request's line).
L=access.jsonl
for _ in $(seq 100); do
  jq -e -s 'map(select(.listener == "e" and .would_refuse == "server-web-tool")) | length == 1' "$L" >/dev/null 2>&1 && break
  sleep 0.1
done
il() { jq -c "select(.kind == \"intercept\")${1:-}" "$L"; }
jq -e -s 'map(select(.kind == "intercept" and .listener == "a" and .user == "t" and .path == "/v1/messages" and .model == "claude-test" and .input_tokens == 11 and .output_tokens == 5 and .upstream_tls == "TLSv1.3")) | length >= 1' "$L" >/dev/null \
  && ok "log: a's model call with listener, user, model, tokens, upstream TLS 1.3" || fail "log: model call line: $(il | head -2)"
jq -e -s 'map(select(.kind == "intercept" and ((.path // "") | startswith("/v1/longpath-")))) | length == 1' "$L" >/dev/null \
  && jq -e -s 'map(select(.kind == "intercept" and ((.path // "") | startswith("/v1/longpath-")) and (.path | length) <= 1024 and (.query_keys | length) <= 512)) | length == 1' "$L" >/dev/null \
  && jq -e -s 'map(select(.kind == "intercept" and .status == 421 and ((.host // "") | startswith("xaaa")) and (.host | length) <= 256)) | length == 1' "$L" >/dev/null \
  && [ "$(awk 'length > 8192' "$L" | wc -l)" = 0 ] \
  && ok "log: a 30 KB path, query key and Host are capped (no line over 8 KiB)" || fail "log caps: $(il '| select((.path // "") | startswith("/v1/longpath-")) | {p: (.path|length), q: (.query_keys|length)}')"
jq -e -s 'map(select(.kind == "intercept" and .stream == true and .output_tokens == 7 and .cache_read_tokens == 3)) | length == 1' "$L" >/dev/null \
  && ok "log: the stream's usage, read after the gzip was unpacked" || fail "log: stream usage: $(il '| select(.stream != null)')"
jq -e -s 'map(select(.kind == "intercept" and .refused == "server-web-tool" and .refused_type == "web_search_20250305" and .status == 400)) | length >= 2' "$L" >/dev/null \
  && ok "log: refusals name the rule and the type" || fail "log: refusals: $(il '| select(.refused != null) | {refused, refused_type, status}')"
jq -e -s 'map(select(.kind == "intercept" and .listener == "a" and .path == "/v1/models" and .would_refuse == "unknown-path" and .status == 200)) | length >= 1' "$L" >/dev/null \
  && ok "log: on a (paths log) an unknown endpoint passed, would_refuse says so" || fail "log: would_refuse on a"
jq -e -s 'map(select(.kind == "intercept" and .listener == "e" and .would_refuse == "server-web-tool")) | length == 1' "$L" >/dev/null \
  && ok "log: on e (content log) the web tool passed, would_refuse says so" || fail "log: would_refuse on e"
jq -e -s 'map(select(.kind == "intercept" and .exempt == "remote-control-events:mcp")) | length == 1' "$L" >/dev/null \
  && ok "log: the Remote Control upload marked exempt" || fail "log: exempt"
jq -e -s 'map(select(.kind == "intercept" and .path == "/v1/code/sessions/cse_MASKED/worker/heartbeat")) | length == 2' "$L" >/dev/null \
  && jq -e -s 'map(select(.kind == "intercept" and .path == "/v1/sessions/session_MASKED/x" and .status == 400)) | length == 1' "$L" >/dev/null \
  && ! grep -q -e 01AbCdEfGhIjKlMnOpQrStUv -e QrStUv "$L" \
  && ok "log: session ids masked, on a checked route and on one Envoy answers itself; the raw id nowhere" || fail "log: session id masking"
jq -e -s 'map(select(.kind == "intercept" and .query_keys == "domain" and .path == "/api/web/domain_info")) | length >= 1' "$L" >/dev/null \
  && ok "log: the path without its query, the query's keys only" || fail "log: query"
conn=$(jq -r -s 'map(select(.kind == "intercept" and .path == "/v1/messages" and .model == "claude-test"))[0].connection' "$L")
[ -n "$conn" ] && [ "$conn" != null ] && jq -e -s --arg c "$conn" 'map(select(.kind == null and (.connection | tostring) == $c and .method == "CONNECT" and .route == "intercept-api.anthropic.com" and .log_type == "DownstreamTunnelSuccessfullyEstablished")) | length == 1' "$L" >/dev/null \
  && ok "log: an intercepted request joins its CONNECT line by connection id" || fail "log: connection join ($conn)"
jq -e -s 'map(select(.kind == "intercept" and .route == "oauth" and .path == "/v1/oauth/hello")) | length == 1' "$L" >/dev/null \
  && ok "log: /v1/oauth//../hello went upstream as /v1/oauth/hello (normalized)" || fail "log: normalized platform path: $(il '| select(.host == "platform.claude.com") | .path')"
# 10. No credential anywhere Envoy wrote.
! grep -rqa 'FAKETOKEN' access.jsonl envoy.log && ok "no login or refresh token in the log or Envoy's output" || fail "a token was written"
! grep -qa '"refresh_token\|SECRET-IN-OAUTH-BODY' access.jsonl && ! grep -qa 'xxxxxxxxxx' access.jsonl && ok "no request body in the log (platform's included)" || fail "a body in the log"
kill -0 "$envoy_pid" 2>/dev/null && ! grep -qi 'panic\|lua error' envoy.log && ok "Envoy still running, no Lua error" || { fail "Envoy died or Lua failed"; tail -5 envoy.log; }

echo "$fails failed"
[ "$fails" = 0 ]
