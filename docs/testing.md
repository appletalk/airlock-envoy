# Testing

Every suite runs as your own user with rootless podman, except `apply-parse.sh`, shellcheck,
the site-details checks, the GraphQL check, the two `protect` suites and the credential and App
suites, which need no podman.

| Command | What |
|---|---|
| `test/run-all.sh [distro...]` | Everything at once (below) |
| `test/install-test.sh <distro> [envoy version]` | The whole install in a systemd-booted container |
| `make check` | `test/lint.sh`, `test/apply-parse.sh` and `test/install-all.sh`: the quick checks before a commit (no Envoy, no root) |
| `test/lint.sh` | shellcheck over every shell script (`SHELLCHECK=<path>` if not on `PATH`) |
| `test/apply-parse.sh` | The site file parser, no Envoy needed |
| `test/install-all.sh` | `make install` (`install/install-all.sh`) with its installers stubbed: the steps in order, a current Envoy skipped, `YES=1`, no terminal refused |
| `scripts/private-names-check --tree HEAD` | No site details in the tracked files, against your private pattern list (see the README's Tests) |
| `test/private-names-check-test.sh` | The site-details checker itself, with a stand-in list |
| `test/run-envoy.sh test/t2.conf` then `test/t2-checks.sh` | The CONNECT tunnel, from a box-shaped client |
| `luajit test/graphql-check.lua` | The GitHub GraphQL write check (skipped without luajit) |
| `luajit test/git-protect-check.lua` | The push check of `protect`: bodies, replies, the handle |
| `test/protect-e2e.sh` | `protect` end to end, no podman or root: a rendered config in a real Envoy, a TLS git upstream (git-http-backend), real git pushes (needs envoy, git, python3, openssl, socat; luajit for the ref names against git) |
| `test/cred-backends.sh` | Pass credentials, no root or podman: unlock, lock, expiry on both clocks, migrate, all-or-nothing, who may run what |
| `test/cred-e2e.sh` | Pass credentials in a real Envoy: 423 while locked, the token after unlock and the 423 after lock without a restart (needs envoy, python3, openssl, curl) |
| `test/mint.sh` | GitHub App minting against a stand-in App API (`test/fake-github-app.py`: TLS, checks each JWT's RS256 signature with the App's key): each line's repos and permissions, renewal, revocation, locked and refused keys (needs python3, openssl, curl) |
| `test/ca.sh` | The interception CA (`airlock-envoy-ca`): the dry run, every stop before a step (nothing installed, no key left), mint and rotate, the certificates' extensions and name constraints, the guard that refuses a CA vouching for another name, `status` and `check` against the clock and on broken sets; then the set in a real Envoy as SDS files, with Node (`NODE_EXTRA_CA_CERTS`) and Python as clients, rotated without a restart, and an Envoy left on an older set noticed (needs openssl; the Envoy part also envoy, node, python3, curl) |
| `test/mint-e2e.sh` | GitHub App credentials in a real Envoy: locked, unlocked through `unlock`, each route its own live token, the read route's token read-only, lock revoking (needs envoy, python3, openssl, curl) |
| `luajit test/mcp-tools-check.lua` | The MCP tool check of `tools` and `deny-tools`: bodies, replies, worst-case time |
| `luajit test/anthropic-intercept-check.lua` | The interception's request check (`install/anthropic-intercept.lua`): the body walk (escapes, nesting, repeated keys, the value and depth caps), the path list, the `off`/`log`/`enforce` levers, the filter itself with a stand-in handle (refusals, warnings, fail closed), the usage scan |
| `python3 -I test/fuzz/run.py [--seconds N]` | A differential fuzzer for that body walk: generated and mutated bodies (escapes, surrogates, duplicate keys, whitespace, byte flips, bodies at the caps) through the real walk (`test/fuzz/harness.lua`), each checked against Python's strict JSON parser with the same rules applied to the tree. A rule the parser sees and the walk misses (without refusing the body) is a MISS; findings are written to `--out`. The suite runs 3000 bodies with a fixed seed; run it longer by hand (`--seconds 900`) after changing the walk. |
| `test/intercept-e2e.sh` | Interception in a real Envoy: a rendered site with an intercepting listener on the defaults, one with `paths enforce content log`, one plain tunnel; certificates from `airlock-envoy-ca`, a stand-in for both hosts (`test/intercept/upstream.py`, TLS 1.3); model calls, a stream not held back and its usage read after gzip, every refusal with nothing upstream, the Host pin, OAuth only on platform, no upgrades, an 8 MiB request, the log lines (listener, user, rule, type, tokens, the CONNECT joined), no token or body written (needs envoy, python3, openssl, curl, socat, jq) |
| `test/mcp-e2e.sh` | The `mcp` rules in a real Envoy against a stand-in MCP server (`test/mcp-up.py`, TLS): JSON and event-stream answers, the session header, the GET stream and its idle close, DELETE, every refusal with nothing upstream, the tool lists, the rate limit, a locked credential, a POST stream past 120 s (needs envoy, python3, openssl, curl; a little over 2 minutes, `LONG=<seconds>` shortens it) |
| `test/run-envoy.sh test/site.conf` then `test/site-checks.sh` | Site listeners, each reaching exactly its own list |

The suites that run a real Envoy (`protect-e2e`, `cred-e2e`, `mint-e2e`, `mcp-e2e`, `intercept-e2e`) start it as
the units run it: under MemoryDenyWriteExecute (`test/mdwe-exec.py`: `prctl(PR_SET_MDWE)`, Linux
6.3+; without it a `skip` line, a failure with `REQUIRE_MDWE=1` as in CI) with one worker, and
end by checking it is still running with no Lua panic. `cred-e2e` and `mcp-e2e` drive a few
hundred requests through every Lua filter they render (credential-locked, the GraphQL check,
mcp-nobody, mcp-tools), so a filter that lets LuaJIT compile (no `jit.off()` first) panics there
as on a host. `protect-e2e` and `mint-e2e` send too little to prove theirs; the push check
(`git-protect.lua`) is proven by its unit check, which `run-all.sh` and CI run under the same
restriction, like the other two `.lua` checks. `apply-parse.sh` checks every rendered Lua filter
starts with `jit.off()`, and that apply refuses to render one that doesn't.

## All the tests at once

```
test/run-all.sh [distro...]
```

Runs the install test on Arch, Debian 13 and Ubuntu 26.04 (the default; name others to change
it) in parallel. Alongside them it runs shellcheck, the site-details checks
(`scripts/private-names-check --tree HEAD`, skipped without a private pattern list, and the
checker's own tests, `test/private-names-check-test.sh`), the parser, `install-all.sh`, the GraphQL check, the
`protect` checks, the MCP checks (`mcp-tools-check.lua`, `mcp-e2e.sh`), the pass credential suites (`cred-backends`, `cred-e2e`), the App suites
(`mint`, `mint-e2e`), the interception CA (`ca`), interception (`anthropic-intercept-check.lua`, a seeded fuzz run, `intercept-e2e`), t2 and the site checks, then prints each suite's result and time. The
suites besides the install tests run one after another; about four minutes in all (the MCP
end-to-end test streams for over two) on a
20-thread workstation.

- `OLD_REPO` and `AIRLOCK_REPO` pass through to the install test.
- `SHELLCHECK=<path>` if shellcheck is not on `PATH` (skipped, and said so, if not found).

## CI

`.github/workflows/ci.yml` runs on every push to `main`, on pull requests and on demand. Its jobs:

- **lint:** `test/lint.sh` with the pinned, verified shellcheck that claude-airlock's
  `scripts/bootstrap-tools.sh` vendors. That is the same version a box has.
- **checks:** every suite that needs no podman, with Envoy installed by `install/install-envoy.sh`.
- **install:** the install test on Arch, Debian 13 and Ubuntu 26.04 (`run-all.sh`'s defaults), with
  `AIRLOCK_REPO` set to a claude-airlock checkout.
- **spike:** t2 and the site checks (the spike harness, below). The test client is built from
  claude-airlock's dev image.

In CI, a suite that skips because a tool is missing (exit 3) fails its step, and so does a skip
line from the two suites that skip a part and go on (`apply-parse.sh`, `protect-e2e.sh`). The
site-details check is not run there, because its pattern list is private. Its own tests are.
claude-airlock is checked out at its `main`, not pinned, so a change there can turn a run red.
The install job first gives the runner user its own systemd manager (`loginctl enable-linger`),
which a rootless systemd container needs.

## The install test

```
test/install-test.sh ubuntu[-22.04|-24.04|-26.04]|debian|arch
```

Plain `ubuntu` is 24.04. It runs the whole install in a systemd-booted container and checks:

**One user:**

- owners, modes and ACLs;
- the client's tunnel and refusals;
- that other users cannot reach either socket, and that the log is private;
- that the box socket survives Envoy restarts (eight in a row too) and a reinstall;
- `socket-owner client`: the socket the client's own (0600, no ACL), its tunnel, who cannot
  connect, a mode the client opens up admitting nobody, and the way back to the default;
- with `AIRLOCK_REPO=<claude-airlock checkout>`: that claude-airlock's own socket check accepts
  it (and, for a client-owned socket, only as the proxy's socket).

**Site listeners:**

- a listener added gets its socket and ACL and reaches exactly its list, while the first socket
  is untouched;
- an unchanged apply does not restart Envoy;
- a bad site file changes nothing;
- a file from elsewhere needs a confirmation;
- a removed listener loses its socket;
- a config Envoy will not start with is rolled back.

**Two users:**

- each reaches only its own sockets (the other's directory refuses listing, `stat` and connect,
  both ways);
- each request carries its own user's credential, and the log names the user;
- `--status` shows each socket's user;
- the kill switch and a boot (no `/run/airlock-envoy`) bring both back;
- two clients for a listener, an unknown user, or one credential for two users are refused with
  nothing changed;
- a listener given to another user moves its socket there.

**Also, with the real units:**

- log rotation: the timer, forced rotations past systemd's start limit, retention by age only;
- the kill switch, a failed `--start`, and recovery from crashes (Envoy and the relay restarted,
  a box connection starting both);
- web: its Envoy, its kernel filter, and configs it won't start with rolled back;
- plain HTTP with a credential: the helper, apply's checks, the injection, no secret in sight;
- pass credentials: locked at apply, 423, unlock, the expiry timer firing, a reboot starting locked;
- the GraphQL check under `MemoryDenyWriteExecute`;
- `kubernetes-read` against a stand-in API server (TLS, the test's own CA);
- GitHub App minting under the mint unit's sandbox against a stand-in API (see
  [github-app.md](github-app.md#tests));
- refused clients: inside another user's subordinate uids (hex too), above `UID_MAX`, a deleted user.

**Upgrade**, with `OLD_REPO=<earlier checkout>`: it installs that first, then checks that a site
file without client lines is refused before anything changes, and that the old flat sockets go.

`install-envoy.sh` runs in the test image's build, so the download repeats only when the script,
the release key or the version changes. The test runs inside one `podman unshare` and enters the
container with `nsenter` (about 2 ms a command, against about 160 ms for `podman exec`).

## The spike harness

Runs Envoy in a container (the official image, pinned by digest) against a test client. Needs the
`claude-airlock:dev` image locally, built with at least its `github` group (the site checks run
`gh` in the client; claude-airlock's optional groups are off by default: `github` in the host's
groups file, or `podman build --build-arg AIRLOCK_GROUPS=github ...` for the image); the test
client builds on it. Without it, `gh` fails with "Permission denied" (`sh`'s report when the image
user's home, first on `PATH`, is unreadable to the test's uid) rather than "not found".

```
./test/run-envoy.sh test/t2.conf         # one listener (the built-in has no socket of its own)
podman build -t localhost/airlock-envoy-spike-client:test test/client
./test/t2-checks.sh
jq . run/access.jsonl
podman stop airlock-envoy-spike

./test/run-envoy.sh test/site.conf       # the test listeners, public endpoints only (and web)
./test/site-checks.sh                    # each listener reaches exactly its own list
podman stop airlock-envoy-spike airlock-envoy-web-spike

./test/apply-parse.sh                    # the site file parser, no Envoy needed
```

`run/` holds the sockets, the access log (mode 0600; it appends across runs) and the admin socket.
The admin socket (mode 0600) is never mounted into a box, but any process running as you can use
it, including to stop Envoy.

### t2-checks.sh

The client is the airlock image plus `socat`, run with `--network none` and only the socket
mounted. Each check expects one exact result, and the script exits non-zero on any mismatch. A
deliberately weakened allowlist (prefix match, case-insensitive) fails two of them. It reads only
log lines from its own run.

| Check | Expected |
|---|---|
| CONNECT to each allowed host on 443, by `-x` and by `HTTPS_PROXY` | tunnel, TLS end to end |
| CONNECT to another host, another port, an IP address, `[::1]`, an uppercase name | 403 `deny-connect` |
| plain HTTP through the proxy | 403 `deny-http` |
| CONNECT to an allowed host with another SNI (`www.anthropic.com`, `console.anthropic.com`) | closed during the TLS handshake, logged `NR` with the SNI and joined to its CONNECT |
| 40 wrong-SNI tunnels at once | each closed, each log line joined to its own CONNECT |
| direct connection to an IP, DNS | fail: the client has only `lo` |

To run it against the installed service instead:

```
SOCK=/run/airlock-envoy/$USER/<listener>.sock LISTENER=<listener> SOCK_MOUNT_OPTS= LOG="sudo cat /var/log/airlock-envoy/access.jsonl" ./test/t2-checks.sh
```

### site-checks.sh

Covers:

- the include, a host entry, an address entry and a host on another port pass;
- a listed host on an unlisted port, an unlisted address and the other listener's host are
  refused;
- these are closed and logged, each joined to its CONNECT: a wrong SNI or no SNI on a host entry
  (to a server that would accept a handshake without one), any SNI on an address entry, and
  plain HTTP inside an allowed tunnel;
- `web`: public hosts on 443 pass; internal names (as CONNECT host or as server name), IP
  literals, other ports and plain HTTP are refused, and an IP literal as server name dials
  nothing (checked in the web log);
- plain HTTP: the presets' routes against public stand-ins (the GitHub rules, the GraphQL check,
  `github-issues`, `forgejo`, Projects pins, `repos`, `repos-read`, several definitions of one
  host), escaped slashes, underscore headers, a CONNECT to a plain-HTTP host, a socket upstream,
  and a credential swapped in place reaching the next request;
- the GraphQL rate limit, one bucket per listener;
- one listener at its connection cap does not starve another;
- `t-anthropic` (Claude only) and the second listener each refuse the other's hosts.

Weakening the renderer fails it: no SNI rule on address entries, no TLS requirement, one shared
route list, a no-SNI chain on host entries, or a global-only connection cap.

### The capture config

`configs/tunnel-capture.yaml` is a log-only tunnel on loopback, any host on 443, used to find
which hosts Claude Code needs. It runs with the host network, so its loopback listener is
reachable; the other configs run on podman's default network. Run it with
`test/run-envoy.sh capture`.
