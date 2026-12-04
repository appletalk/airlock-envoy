# airlock-envoy

An egress and credential proxy for [claude-airlock](https://github.com/appletalk/claude-airlock)
boxes, built on Envoy.

A box runs with `--network none`. Its only way out is a Unix socket that airlock mounts in.
Envoy listens on that socket on the host, decides what may pass, and logs every decision.

![A box with no network reaches out only through its Unix socket. airlock-envoy on the host sends each request one of three ways or refuses it.](docs/overview.svg)

Each request leaves the box through its socket and takes one of three paths, or is refused
with the reason: a tunnel to an exact host, plain HTTP to a service whose credential Envoy
adds, or `web` to the public internet through a second Envoy that cannot dial private
addresses. Service credentials stay with Envoy, never in the box (only the box's own Claude
login rides its tunnel); the site file decides what each socket allows.

How it fits with claude-airlock, and one request followed from the box to the server:

![claude-airlock is the room the agent works in: a container with one project folder and no network. airlock-envoy is the one door out: a proxy on the host that tunnels to exact hosts, or checks a plain HTTP request and adds the service token itself, or refuses, and logs each decision. One git push is followed through its five steps.](docs/together.svg)

Each socket belongs to one user and carries one allowlist. It offers two modes:

| Mode | For | What the proxy does |
|---|---|---|
| **CONNECT tunnel** | Clients that need TLS end to end, such as Claude Code (`HTTPS_PROXY`), whose login and Remote Control need the real Anthropic API | Allows exact hosts only, checks the TLS server name, sees host, bytes and timing but never content, holds no secret |
| **Plain HTTP with an injected credential** | Clients you can point at a plain-HTTP URL (`gh`, `git`, `tea`, `curl`, `kubectl`) | Checks method and path against a preset, adds the credential, opens TLS upstream itself. The box never holds the token |

Per-repo scoping is the `repos` option of the `http` line, read-only repos its `repos-read`,
protected branches its `protect`; a GitHub App credential gets each line its own minted token.
Envoy decrypts no tunnel, except a listener's tunnels to Anthropic when the site file says so
([Interception](#interception)).

## Contents

- [Install](#install)
- [The site file](#the-site-file)
- [Plain HTTP and credentials](#plain-http-and-credentials)
- [Presets](#presets)
- [Operating it](#operating-it)
- [What this does not stop](#what-this-does-not-stop)
- [Reference](#reference)

More detail lives in `docs/`:

- [docs/site-file.md](docs/site-file.md): every site-file rule, apply behaviour, upgrading
- [docs/presets.md](docs/presets.md): each preset's routes, the GitHub GraphQL check, limits
- [docs/design.md](docs/design.md): sockets and sandboxing, how a tunnel and web decide, why IPv4 only
- [docs/unlock.md](docs/unlock.md): pass credentials: unlock, lock, the expiry, the boundary
- [docs/github-app.md](docs/github-app.md): GitHub App credentials: setup, minting, revoking
- [docs/audit-log.md](docs/audit-log.md): what each log line holds
- [docs/testing.md](docs/testing.md): the test suites and the spike harness
- [docs/claude-code-traffic.md](docs/claude-code-traffic.md): what Claude Code sends to Anthropic, and what a proxy in front of it runs into

## Install

Works on Ubuntu, Debian, Arch and any other systemd + glibc Linux, on x86_64 or aarch64.

Envoy's apt repository is unmaintained, so every distribution gets Envoy's official release
binary. It is checked against the Envoy maintainers' release key, pinned by fingerprint
`0AFC E836 BA4D 1D35 763C 8523 D8CD C375 0181 F31F` (the key behind every release from v1.25.0,
January 2023, to v1.40.2). Nothing comes from the AUR or a third-party repository.

### 1. Prerequisites

```
sudo apt install curl gpg acl logrotate                 # Ubuntu / Debian
sudo pacman -S --needed curl gnupg acl logrotate        # Arch
```

GitHub App credentials also need `python3` and `openssl`; `airlock-envoy-cred ca` needs `openssl`.

### 2. Install Envoy and the service

Run these from a **clean clone that no airlock box mounts**. Both run as root and install code,
the release key and the built-in allowlist from the clone, so check `git status` first.

```
make install                                  # both steps below, asking before each (YES=1: no questions)
```

`make install` installs Envoy at the version in `ENVOY_VERSION` (skipped when that version is
already installed), then the service, then shows `airlock-envoy-apply --status`. Rerun it for
every update: a version bump is a one-line change to `ENVOY_VERSION`. The two steps alone:

```
sudo install/install-envoy.sh 1.40.2          # binary -> /usr/local/libexec/airlock-envoy/envoy-1.40.2
sudo install/install-service.sh               # system account, units, airlock-envoy-apply, config
```

`install-envoy.sh`:

- downloads the binary and the signed checksum list;
- verifies the signature against the pinned key, and the binary against the list;
- refuses a changed binary, a broken signature or any other key;
- switches `/usr/local/bin/envoy` to the new version atomically.

`install-service.sh`:

- creates the `airlock-envoy`, `airlock-envoy-mint` and `airlock-envoy-web` system accounts
  (sysusers; `airlock-envoy` is the one member of the `airlock-envoy-web` group); it refuses if a
  login account of any of those names exists, or if that group isn't the web account's own with
  that one member;
- installs the units, `airlock-envoy-apply`, `airlock-envoy-cred`, `airlock-envoy-mint` and
  `airlock-envoy-ca` in
  `/usr/local/sbin`, the GraphQL, push and MCP tool checks, the log rotation config, and the
  mint's tmpfiles.d entry; creates `/etc/airlock-envoy-web`, and moves a web log from before the
  web account to `/var/log/airlock-envoy-web/`;
- enables the log rotation timer and the interception CA's daily expiry check;
- runs `airlock-envoy-apply`, which renders `/etc/airlock-envoy/envoy.yaml` from
  `/etc/airlock-envoy/site.conf` and starts Envoy and one box socket per listener.

Without a site file there are no box sockets yet; the script says so. `install-service.sh
--site FILE [--yes]` installs FILE as the site file in the same step (see
[docs/site-file.md](docs/site-file.md#upgrading-from-one-global-client)).

Running `install-service.sh` again (to pick up a new built-in list, say) keeps the sockets that
running boxes hold.

### 3. Write the site file and apply it

Write `/etc/airlock-envoy/site.conf` (see [The site file](#the-site-file)). The smallest useful
one gives you a listener for Claude alone:

```
me  @anthropic
client me alice
```

Then:

```
sudo airlock-envoy-apply
```

### 4. Point a box at its socket

In the project, as the listener's user:

```
airlock egress proxy /run/airlock-envoy/<user>/<listener>.sock
```

This is claude-airlock's proxy posture: the box has no network of its own and every connection
goes through that socket.

### Updating Envoy

Run `install-envoy.sh` with the newer version, then `sudo systemctl restart airlock-envoy`, and
`airlock-envoy-web` too while a listener lists `web` (or rerun `make install`, which restarts both).
It removes every other version from `/usr/local/libexec/airlock-envoy/` (an old Envoy left on
disk may be a vulnerable one). To roll back, run `install-envoy.sh` with the old version: it is
downloaded and verified again. Restarts drop open connections, never the box sockets.

## The site file

`/etc/airlock-envoy/site.conf` defines **listeners**. Each listener is one box socket for one
user, and a box uses one socket, so each listener is a whole access profile. Examples: Claude
alone (`@anthropic`, the built-in list), or Claude plus the hosts one project needs. Keeping
profiles apart is the point: a box that can read internal data should not also reach the open
web.

Every socket has exactly one user, so no socket is shared between users. With an agent running
as its own user next to you, its listeners and credentials stay its own, and yours stay yours.

```
infra  @anthropic metrics.example.net:443 logs.example.net:443
infra  10.0.0.10:6443
client infra alice
```

That gives alice a socket at `/run/airlock-envoy/alice/infra.sock`. A fuller example is in
`configs/site.conf.example`.

| Entry | Meaning |
|---|---|
| `<listener> <destination>...` | A listener and what it may reach. Repeat the name to continue on another line. `#` starts a comment. |
| `host:port` | CONNECT to exactly this host and port. Only TLS whose server name (SNI) is that host passes, so other sites on the same address are out of reach. |
| `IPv4:port` | CONNECT to exactly this address and port. Only TLS with *no* server name passes. For hosts you run, not shared edges. |
| `@name` | Everything listener `name` allows. It must be defined above. Built in: `anthropic` (`api.anthropic.com:443`, `platform.claude.com:443`). |
| `web` | The public internet: any host name on port 443, through a separate Envoy, on its own account, whose kernel filter refuses every non-public address. Exact entries still win; the listener's own `http://` hosts are refused as a server name there (they keep their rules). |
| `http://<host>` | A plain-HTTP destination defined by an `http` line above (see [Plain HTTP](#plain-http-and-credentials)). |
| `client <listener> <user>` | The one user whose boxes may connect. Its own line, anywhere in the file. |
| `internal-name <domain>...` | Site-wide: names (and subdomains) `web` treats as internal, beyond the built-ins. |
| `internal-net <CIDR>...` | Site-wide: IPv4 or IPv6 ranges `web` refuses, beyond the built-ins. |
| `http <host> rules <preset> ...` | Site-wide: defines a plain-HTTP destination. |
| `log-journal on\|off` | Site-wide: every access log line also goes to the journal (default off). See [docs/audit-log.md](docs/audit-log.md#the-journal-copy). |
| `intercept <listener> anthropic prepare\|on [paths off\|log\|enforce] [content off\|log\|enforce] [allow <rule>,...]` | Decrypt that listener's tunnels to the built-in `anthropic` hosts. See [Interception](#interception). |
| `intercept-required prepare\|on <user>...` | Site-wide, optional: refuse the site file if a listener of these users reaches Anthropic without an `intercept` line at that level or above. See [Interception](#interception). |

Rules that matter most (full list in [docs/site-file.md](docs/site-file.md)):

- **One user per listener.** Each listener with a socket needs exactly one `client` line. A
  listener that another one includes may have none; it is then a definition only, with no
  socket (like the built-in `anthropic`). A listener that nothing includes must have a client.
- **The client must be a login account** (uid in the `UID_MIN`..`UID_MAX` range), not root or
  nobody, and outside every other user's `/etc/subuid` ranges. Make it a local account (in
  `/etc/passwd`): box sockets start at boot, before a directory service answers.
- **A credential belongs to one user.** If listeners of two users would reach the same
  credential, apply refuses. Give the second user a variant (`http <host>@<variant> ...`).
- **So does a socket upstream.** If listeners of two users would reach the same socket
  (`http <host> socket <path>`, under any name), apply refuses: list it on that user's own
  listeners, not on one others include.
- **Name listeners after their user** (`alice-infra`, `agent-infra`) so the name in a box's
  config says whose it is.
- **Strict syntax.** Lowercase names, explicit ports, no wildcards, URLs or Windows line
  endings, and no IPv6 destinations. `admin`, `client`, `http`, `intercept`, `intercept-required`, `internal-name`, `internal-net`, `log-journal` and `anthropic` are reserved as
  listener names, and `web` is a destination. A bad line stops the apply with its line number.

### Interception

By default a box's connection to Anthropic is a tunnel Envoy can't read. With an `intercept`
line, Envoy ends the box's TLS for `api.anthropic.com` and `platform.claude.com` with
certificates from its own throwaway CA ([`airlock-envoy-ca`](#the-interception-ca)), reads and
checks each request, and makes its own TLS connection to the real host (TLS 1.3, the
post-quantum `X25519MLKEM768` key exchange only, the host's certificate verified). Each request
gets a log line: who, the endpoint (without its query), the model, the token counts, and what
the check said.

```
agent-web  @anthropic
client agent-web agent
intercept agent-web anthropic prepare
```

- **`prepare`** puts the CA beside the listener's socket (`/run/airlock-envoy/<user>/<listener>.ca.crt`)
  for the box launcher, and changes nothing else. **`on`** also routes the listener's tunnels
  to those two hosts through the check. Turn it on in that order: `prepare`, restart the
  user's boxes (a box trusts the CA from its start, through `NODE_EXTRA_CA_CERTS`, Claude Code
  only), then `on`. Turn it off the other way round: `on` back to `prepare` first. No line is the plain tunnel.
- **Two families of rules, each `off`, `log` or `enforce`.** `paths`: the endpoints Claude Code
  uses (default `log`: an endpoint not on the list passes, its line says `would_refuse`).
  `content`: what Anthropic would fetch or reach for the box (server-side web search and
  fetch, MCP servers, documents by URL, the web domain check), and bodies that can't be read
  (default `enforce`: refused with 400 `invalid_request_error`, never sent on). Remote
  Control's event upload is exempt from the reach-out rules. Any error in the check refuses.
- **Make it fail closed for the users you want inspected:** `intercept-required on agent agent-web`
  (one line, every user on it). Apply then refuses the site file if any listener of theirs that
  reaches Anthropic (the two hosts, `web`, or any other name under Anthropic's domains) has no
  `intercept` line, or one below the level (`prepare` accepts prepare
  or on, for the rollout; `on` refuses a listener left in prepare), and if a named user has no
  listener at all. A new listener, or one a user's boxes use that the site forgot, is caught
  at `--check`, not found later on the plain tunnel. Without the line nothing changes. It
  matches names: a listener of theirs with `web` must intercept too (so it needs `@anthropic`),
  and an address entry in Anthropic's ranges or an alias of its hosts isn't recognised (keep
  those out of the site file; `internal-net` keeps them out of `web`).
- **The endpoint list comes from lab runs** of a real session (turns, compaction, Remote Control
  from a phone, login and logout). A new Claude Code version can add endpoints: leave `paths`
  on `log` until the log shows what a week of real use needs, then `enforce`. The account's
  session list (`GET /v1/sessions`) is left out on purpose: the cross-session messaging tools
  read it to find the account's other sessions, Remote Control doesn't. With `paths enforce`,
  a box can't list them, its Claude or a process holding its login.
- `platform.claude.com` is open for `/v1/oauth/` only, and its bodies (the login exchange) are
  never read. Each tunnel answers for its own host only (421), and WebSocket upgrades are
  refused (an `h2c` upgrade header is dropped; the request goes on as HTTP/1.1, checked).
  Envoy's own, method-override, rewrite and forwarding headers (`x-envoy-*`,
  `x-http-method-override`, `x-original-url`/`-uri`, `x-rewrite-url`/`-uri`, `x-forwarded*`,
  `forwarded`, `x-real-ip` and kin) are dropped on both hosts: the host acts on the path and
  method the check read.
- **`allow <rule>,...`** (with `content enforce`) lets the named reach-out rules through as
  warnings on that listener, the rest of content still refused: a web agent's own research tools,
  say (`allow server-web-tool,domain-check`), while MCP servers and documents by URL stay refused.
  It names only `server-web-tool`, `mcp`, `url-source`, `agent-toolset`, `remote-resource`,
  `sandbox-egress` and `domain-check`; a body that can't be read is refused whatever it says.
- **Each request is a log line of its own** (`kind: intercept`): endpoint, status, model, token
  counts, tool count, and the rule that refused it or would have. Never a body or a credential
  header; the path is logged without its query (its keys only) and with a Remote Control
  session's id masked (`cse_MASKED`, `session_MASKED`): with a login it would address that
  session, and logs travel further than the box. What the box chooses is capped in the line
  (path 1 KiB, query keys 512 bytes, Host 256), so a line never passes journald's 48 KiB and
  arrives split and unread.
- **A conversation can trip the content rules by itself**: a tool input the model wrote that
  holds `"source":{"type":"url"}` or `"networking":{"type":...}` refuses that request and every
  later turn of the conversation (they repeat it). Rare with Claude Code's own tools; put
  `content log` on a listener where it bites, and the log shows which rule.
- **No other way to Anthropic** on an intercepting listener: apply refuses other entries under
  `anthropic.com`, `claude.com` and `claude.ai` (or the two hosts on another port) there, and
  its `web` profile refuses those names as server names. Addresses are another matter: through
  `web` a box can use a name of its own that resolves to Anthropic's servers. Add Anthropic's
  published inbound address ranges (its API docs list them) to `internal-net` (web then refuses them for every listener; the
  `@anthropic` tunnels are unaffected). Through `web` a box also chooses the server name: a
  name that fronts for Anthropic on a shared edge, or an encrypted inner name (ECH), would not
  be recognised. An Anthropic address given as an IP entry, or a site
  fronting for Anthropic, can't be recognised either: don't list one.
- **Bounds**, per intercepting listener: the box's side is HTTP/1.1 only (Claude Code's own
  choice; HTTP/2 would let one connection hold many requests), a request up to 16 MiB arriving
  whole within a minute, 16 connections per host, idle ones closed after a minute: at most
  256 MiB of requests held per listener, plus the check's own copies of the body it reads (about
  three to four times the body, per worker thread, collected after each large request).
  Answers are streamed, with about 4 MiB held back per connection when a box stops reading. Measured
  (`LOAD=9 WORKERS=20 test/intercept-e2e.sh`): three listeners each at their cap with 15 MiB
  requests, 20 worker threads, nine rounds: Envoy peaked at 1.9 GiB and stayed there. The
  total grows by about 256 MiB per intercepting listener at its cap, plus the check's copies per
  worker thread, so with 20 threads the unit's `MemoryMax` (4G) would be reached with ten or so
  listeners at their cap at once (fewer on a host with more threads) (each a
  different box: a box has one socket); raise it for a site with that many. Nothing acts site-wide, so one box's load doesn't make another
  listener refuse. The check runs on Envoy's worker threads, which every listener shares: the
  worst 16 MiB body costs under 0.8 s of one (measured with the compiler off, as in
  Envoy, on a current desktop CPU; a slower one takes longer), so a box sending such bodies on all 16 connections can slow other listeners while it
  does. The unit's `MemoryMax` (4G) is the host's
  backstop.

### Applying

| Command | Who | What |
|---|---|---|
| `sudo airlock-envoy-apply` | root | Check, render, validate and apply `/etc/airlock-envoy/site.conf` |
| `sudo airlock-envoy-apply [--yes] FILE` | root | Show FILE's change, ask (`--yes` skips), install it as the site file, apply |
| `airlock-envoy-apply --check [FILE]` | root (any user, for a site file with no `credential` or `ca`: Envoy's validate needs those files; an `intercept` line is checked against stand-in certificates) | Check everything and show the change, without applying |
| `sudo airlock-envoy-apply --publish-ca` | root | Copy the interception CA beside the socket of each listener with an `intercept` line, nothing else (`airlock-envoy-ca mint` and `rotate` run it) |
| `airlock-envoy-apply --list [FILE]` | any user who can read FILE | Print each listener's destinations (and its `intercept` state) |
| `airlock-envoy-apply --render [FILE]` | any user who can read FILE | Print the Envoy config |
| `airlock-envoy-apply --render-web [FILE]` | any user who can read FILE | Print the web Envoy's config |
| `airlock-envoy-apply --clients NAME [FILE]` | any user who can read FILE | Print listener NAME's client manifest |
| `airlock-envoy-apply --render-mint [FILE]` | any user who can read FILE | Print the GitHub App tokens apply would mint (`mint.conf`) |

An apply validates the new config with `envoy --mode validate` (as the service account), prints
the change in allowed destinations, swaps the config in atomically and restarts Envoy only if
the config changed or Envoy is down. If Envoy will not start with the new config, the previous
one goes back. Details, including what happens to sockets when listeners are added, moved or
removed: [docs/site-file.md](docs/site-file.md#what-an-apply-does).

**Keep the site file in version control.** Two ways to land it:

- **A config repo that deploys `/etc`** (rsync, Ansible, a deploy script): keep it at
  `etc/airlock-envoy/site.conf`. Run `sudo airlock-envoy-apply --check <repo file>` before
  deploying, so a bad file never lands, and `airlock-envoy-apply` after it changes.
- **A file kept elsewhere** (a dotfiles repo): `sudo airlock-envoy-apply ~/dotfiles/site.conf`.
  It shows the change and asks before installing it, since anything running as you can edit
  that file. Do not symlink it into place: `/etc/airlock-envoy/site.conf` is applied without
  asking, so apply refuses it unless it is a regular file owned and writable only by root (and
  so is its directory).

The built-in `anthropic` list lives in `airlock-envoy-apply`. To update it, rerun
`install-service.sh` from an updated clean clone.

## Plain HTTP and credentials

For a service that needs a credential, or that sits on a shared front end, the box speaks
**plain HTTP** to Envoy and Envoy is the TLS client. Envoy:

1. checks method and path against a preset;
2. fixes the `Host` and server name, so no other site on the same address is reachable;
3. adds the credential;
4. verifies the service's certificate.

The box never holds the credential, and the plain-HTTP leg is a Unix socket, never a wire.

```
http  api.github.com      rules github-api  credential github-api
http  github.com          rules git         credential github-git
http  metrics.example.net rules victoria-metrics
dev   @anthropic web http://api.github.com http://github.com
client dev alice
```

### The `http` line

```
http <host>[:port][@variant] rules <preset> [credential <name>] [ca <name>] [socket <path>]
     [projects <id>[,<id>...]] [repos <owner>/<repo>[,<owner>/<repo>...]] [repos-read <owner>/<repo>[,<owner>/<repo>...]]
     [protect <branch>[,<branch>...]]
     [endpoints <path>[,<path>...]] [tools|deny-tools <endpoint>:<tool>[,<endpoint>:<tool>...]]
```

It is site-wide and must come above any listener that uses it. A listener lists it as
`http://<host>` (or `http://<host>@<variant>`). The port defaults to 443.

- **An IPv4 host** (a Kubernetes API server named by address, as kubeconfigs do): Envoy sends
  no server name, and the certificate must name that address (an IP SAN). A listener cannot
  list an address both as `http://` and as a CONNECT entry.
- **`ca <name>`**: check the host's certificate against `/etc/airlock-envoy/ca/<name>.pem`
  alone instead of the system CAs, for a service with its own CA (a cluster's). Apply refuses
  a listener whose ca isn't set. The ca is the whole trust anchor: anything it signs for that
  address passes. (A k3s server CA also signs the node's kubelet certificate; Envoy never dials
  that, being pinned to the API port.)
- **`socket <path>`**: the host is a service on this machine behind a Unix socket (a local log
  store, say), so it needs no network port at all. Envoy speaks plain HTTP to the socket, with
  `Host` set to `<host>`, and the preset still checks each request. The name is only what
  the box asks for (`http://<host>/`); nothing resolves it. A socket host has no port, `ca` or
  `credential`. Envoy's account must be allowed to connect (the socket's owner or an ACL).
  **One user only:** like a credential, a socket upstream may be reached by one user's
  listeners alone (apply refuses it on two users' listeners, directly or through an include), so
  the service is never handed to every user of a shared listener by one line.
  It is read when the request comes, so the service can start after Envoy, and a missing socket
  is a 503 for that request. In the client manifest its port shows as 443 and is not used.
  Headers the box sends that no rule removes (`Authorization` included) reach the service as
  they are, as with any host without a credential: the service itself decides what they mean.
  **Where the socket may be:**
  - not in Envoy's own directories (`/run/airlock-envoy/`, `/run/airlock-envoy-*`,
    `/var/log/airlock-envoy*`, `/etc/airlock-envoy*`,
    `/var/lib/airlock-envoy*`), under `/proc` or `/sys`, where Envoy's unit can't see (`/home`,
    `/root`, `/run/user`, `/tmp`, `/var/tmp`, `/dev`), nor a system service's (`/run/systemd`,
    `/run/dbus`: a box could write to the journal or the bus through it);
  - written as its real path: no link anywhere on it, a loop included (whoever owns the
    directory holding a link could repoint it after the apply);
  - only where no ordinary user could put a socket of their own: every directory on the way
    owned by root or a system account (below `UID_MIN`, or systemd's `DynamicUser` range; not
    nobody), not by Envoy's own accounts, and writable by its owner alone; the socket, once
    there, owned by such an account;
  - every directory one Envoy can pass through (others' `x`, or group `x` with one of Envoy's
    groups; ACLs aren't read, so access granted only by an ACL is refused), and none on a FUSE
    filesystem (its owner reports whatever it likes). The socket's own permissions aren't
    checked (an ACL for Envoy's account is the usual grant): if Envoy can't connect, each
    request gets a 503.

  Apply checks each part as it runs, on that machine, as the user running it: a part it can't
  look into refuses, and a directory not there yet is checked at the next apply.
  ```
  http store.example socket /run/example-store/store.sock rules victoria-logs
  auditor @anthropic http://store.example
  ```
- **Variants**: `http <host>@<variant> ...` is a second definition of the same host, with its
  own rules, credential and projects (a second identity, or narrower rules for one profile). A
  listener uses one definition per host, or several with `repos` or `repos-read` (below).
  ```
  http api.github.com        rules github-api    credential gh-dev
  http api.github.com@agent  rules github-issues credential agent-app projects PVT_kwDOAB12cd
  dev    @anthropic http://api.github.com
  agent  @anthropic http://api.github.com@agent
  ```
- **`projects`** (GitHub presets only): lets Projects v2 item writes through for those project
  IDs. See [docs/presets.md](docs/presets.md#projects-v2).
- **`repos`** (the `git`, `git-read`, `forgejo` and GitHub presets): the box's requests may name only those
  repos (`<owner>/*` for all of an owner's) to read, clone or write; on GitHub, GraphQL is
  refused, so `gh` works through `gh api` (REST). A listed repo's fork network stays readable
  through it. See [docs/presets.md](docs/presets.md#repo-scoping-repos).
  ```
  http github.com      rules git        credential github-git repos example-org/*,alice/tools
  http api.github.com  rules github-api credential github-api repos example-org/*,alice/tools
  ```
- **`repos-read`** (the same presets but `git-read`, which is read only already): repos the box
  may only read, on the same line as `repos` or alone. Their reads (GET and HEAD) and git fetch
  pass with the line's credential; a push, or an API write under the repo's path, gets 403
  "this repo is read only" (other writes, the generic refusal). So one token that may write some
  repos serves a box that should only read others. A repo is in one of the two lists
  (`<owner>/*` takes every repo of that owner). A writable repo can still act on a read-only
  one by reference (closing keywords, mentions). See
  [docs/presets.md](docs/presets.md#read-only-repos-repos-read).
  ```
  http api.github.com  rules github-api credential gh-api repos example-org/app repos-read alice/tools
  ```
- **`protect`** (the `git` and `forgejo` presets): branches a push may not create, update,
  force or delete (`<name>`, or `<prefix>/*` for every branch under it; any case). Envoy reads
  the push's ref updates before anything goes upstream and refuses the whole push if one names a
  protected branch; git shows the reason and `! [remote rejected]`. Opt-in per line, and per
  repo through two definitions of the host (one with `protect`, one without). Defense in depth:
  the server's own branch protection stays the main guard where it has one. See
  [docs/presets.md](docs/presets.md#protected-branches-protect).
  ```
  http github.com@deploy rules git credential gh-git repos example-org/config protect main,release/*
  http github.com@work   rules git credential gh-git repos example-org/app
  ```
- **`endpoints`** (the `mcp` preset, required there): the MCP servers' paths on the host, each
  matched exactly. Nothing else on the host is reachable, OAuth discovery included: the
  credential comes from Envoy. **`tools`** lets only the named tools be called on an endpoint;
  **`deny-tools`** refuses the named ones. An endpoint takes one list or none. See
  [docs/presets.md](docs/presets.md#mcp).
  ```
  http mcp.example.com rules mcp credential mcp-token endpoints /alpha/mcp,/beta/mcp
       tools /alpha/mcp:search,/alpha/mcp:read_page deny-tools /beta/mcp:delete_thing
  ```
  (one line in the site file; split here for reading)
- **A credential per repo**: a listener may list several definitions of one host if each has
  `repos` (or `repos-read`) and no repo is in two of them. Each repo's requests carry its own definition's
  credential (say an organisation's App for its repos and a personal token for your own).
  See [docs/presets.md](docs/presets.md#several-credentials-on-one-host).
  ```
  http api.github.com@org  rules github-api    credential org-app  repos example-org/*
  http api.github.com@me   rules github-issues credential alice-pat repos alice/tools
  agent  @anthropic http://api.github.com@org http://api.github.com@me
  ```
- **No tunnelling around it.** A host the listener lists as `http://` gets no CONNECT route in
  it, `web` included (the web Envoy refuses it as a server name too); a host defined only for
  other listeners is an ordinary `web` host here, without the credential. Other names on the
  same front end (`www.`, aliases) are still ordinary `web` hosts; without the credential, that
  matters only for a preset without one on a public name.

### Credentials and CAs

All as root. Secrets come from stdin or a prompt, never the command line.

```
printf %s "$TOKEN" | sudo airlock-envoy-cred set github-api      # or omit the pipe for a prompt
sudo airlock-envoy-cred set github-git --format basic:x-access-token
sudo airlock-envoy-cred revoke github-api
sudo airlock-envoy-cred list
sudo airlock-envoy-cred ca cluster < ca.pem
```

- `set <name> [--format bearer|token|raw|basic:<user>]`: the default is `bearer`. For GitHub
  git use `basic:x-access-token`. Envoy uses the new value from the next request, no restart.
  `--file` turns a pass credential back into a file one, applied in one step
  ([docs/unlock.md](docs/unlock.md)).
- `remove <name>`: forgets a pass credential (locked first), or removes a GitHub App no line
  uses once nothing minted with it is left to revoke ([docs/github-app.md](docs/github-app.md)).
- `revoke <name>`: writes a value that grants nothing. Deleting the file would not work:
  Envoy keeps the last good value. Revoke it at the issuer too.
- `list`: file credentials (name, format, date), pass credentials (name, pass entry, format)
  and the CAs, never values. GitHub Apps are in `sudo airlock-envoy-cred status`.
- `ca <name>`: CA certificates only. It prints each one's SHA-256 fingerprint to compare with
  the source. Envoy reads CA files when it starts, so changing a ca already in use needs
  `sudo systemctl restart airlock-envoy`.

Apply refuses a listener whose credential isn't set.

**Pass credentials (unlocked for the working day).** A credential can instead live in the
operator's `pass` store, so it is not on disk in usable form and Envoy holds it only while
unlocked:

```
sudo airlock-envoy-cred add github-api --pass work/github-token   # locked until unlocked
airlock-envoy-cred migrate github-git --pass work/github-git      # a file credential -> pass (applies)
airlock-envoy-cred unlock [--for 2h]   # as yourself, on the host: pass show, then sudo
airlock-envoy-cred lock                # every pass credential, now
airlock-envoy-cred status
```

`unlock` reads only the entries of the pass credentials the applied config uses, and hands them
to Envoy (a tmpfs, root:airlock-envoy 0640) until `max_lifetime` (default 10h, at most 26h),
the next `expire_at` (both in `/etc/airlock-envoy/unlock.conf`; with `day_starts`, the
`expire_at` after the working day, for the same end whenever you unlock) or `--for`, whichever
is first.
Locked, a request using one gets **423 Locked** from Envoy itself (`x-airlock-envoy: locked`,
"credential <name> is locked on this host: ... do not retry"); nothing goes upstream. A box can
never unlock: see [docs/unlock.md](docs/unlock.md) for the boundary, the expiry and the limits.
File credentials work as before; the backend is per credential.

**GitHub App credentials (minted per line).** A credential can be a GitHub App installation:
each site-file line that uses it gets its own short-lived installation token, minted for that
line's repos with that line's permissions (and a read-only one for its `repos-read`), renewed
before it expires, revoked when replaced or locked. A separate service account
(`airlock-envoy-mint`) holds the App's key; Envoy only ever reads the tokens.

```
sudo airlock-envoy-cred add-app work-app --app-id 123 --org example-org --key pass:work/app.pem
sudo airlock-envoy-cred add-app work-app --app-id 123 --org example-org --key file < app.pem
http api.github.com@w rules github-api credential work-app repos example-org/app repos-read example-org/docs
http github.com@w     rules git        credential work-app repos example-org/app protect main
sudo -u airlock-envoy-mint /usr/local/sbin/airlock-envoy-mint check   # the installation's permissions vs what the lines ask
```

A pass key unlocks with the other pass credentials. Lines name their repos (no `<owner>/*`),
one owner each. See [docs/github-app.md](docs/github-app.md).

**Credentials are never logged.** Envoy's access log sees request headers *after* the credential
is added, so no rendered log format names a request header (a test checks this), and Envoy runs
at log level `warn`. The admin config dump shows secrets as `[redacted]`.

**A credential is only as secret as the upstream keeps it.** An upstream that echoes request
headers (an echo service, a debug endpoint, a misconfigured app) hands the injected value back
to the box. Use the `any` preset only for upstreams you trust not to reflect headers.

### Clients in the box

claude-airlock sets these up at launch from the client manifest:

| Client | Setup in the box |
|---|---|
| curl, anything that honours `http_proxy` | `http://<host>/` URLs |
| git | Keep ssh remotes on the host; in the box only, rewrite them, e.g. `url.http://github.com/.insteadOf git@github.com:` |
| gh | `http_unix_socket /run/airlock-envoy/<user>/<listener>.sock` in a box gh config, and any placeholder `GH_TOKEN` (Envoy replaces it) |
| kubectl | A box kubeconfig with `server: http://<host>` and no user (kubectl takes `http_proxy`; Envoy adds the token) |

**The client manifest.** Apply writes `/run/airlock-envoy/<user>/<listener>.clients` next to each
box socket (root, 0644, in the directory only that user may enter). It has one line per
plain-HTTP host, `<host> <upstream port> <rules> <credential: yes|no>`, and nothing secret (no
credential names or values). A box launcher reads it because the site file is root's. The socket
unit copies it from `/etc/airlock-envoy/clients/` when the socket starts (at boot too) and
removes it when the socket stops. A listener without plain-HTTP hosts gets one with comments
only. `airlock-envoy-apply --clients <listener>` prints it.

## Presets

Every preset is default deny: its routes, then 403. Full routes, the GitHub GraphQL check, the
headers Envoy strips from box requests, and the limits are in [docs/presets.md](docs/presets.md).

| Preset | Allows | Refuses (main points) |
|---|---|---|
| `victoria-metrics` | The query paths | Everything else |
| `victoria-logs` | The LogsQL query paths | Everything else |
| `git-read` | git fetch | Push |
| `git` | git fetch **and push to any branch the token can write**, including force-push, branch deletion and a push to `main` (so a merge, with no GraphQL check), but the branches of `protect` | Everything but smart HTTP |
| `forgejo` | Forgejo or Gitea for a bot account: git fetch and push, API reads, PR create and edit (including base and state), comments, labels, reviewers | Merge, reviews and approval, files written through the API, branch and tag API, releases, settings, hooks, keys, tokens, deletes, admin, the web UI, wiki git, token query parameters and form bodies |
| `kubernetes-read` | A Kubernetes API server, read only, plus `kubectl auth can-i` and `whoami` | Every write, protocol upgrades, escaped paths, exec, attach, port-forward, `proxy` subresources |
| `github-issues` | Reads; issue create, edit, close, reopen; comments, labels, assignees, reactions. GitHub numbers PRs as issues, so these also reach a PR's title, body, state, comments, labels and assignees | PR create, base, reviewers and code; merge, approve, auto-merge, settings, hooks, keys, deletes, Projects (unless `projects`) |
| `github-api` | The same, plus PR create, edit (including base branch), close, reopen, draft state, reviewers | Merge, approve, auto-merge, settings, hooks, keys, deletes, Projects (unless `projects`) |
| `mcp` | MCP servers (Streamable HTTP) at the line's `endpoints`: POST (JSON, up to 1 MiB), the GET event stream, DELETE; with `tools` or `deny-tools`, only the tools allowed | Every other path and method, query strings, OAuth discovery, the old HTTP+SSE transport |
| `any` | GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS | Every other method (TRACE among them) |

With `git`, protect branches on the server (rulesets or branch protection), add `protect`, or
use `git-read`.
With `forgejo`, which branches and tags a push may touch is the server's protection. Both
GitHub presets check every `POST /graphql` write against an allowlist.

**What the presets don't bound** (the site's job):

- **Repo scoping is opt-in.** Without `repos`, a box can read any repo the token can (a GitHub
  token also reads every public repo), and write issues and comments in any it may write: it
  could copy a private repo into another repo's issue. Only the token's (or App installation's)
  repo list bounds this. With `repos` (or `repos-read`), GraphQL is refused, and a listed repo still reads its
  fork network (parent and forks) and can reach other repos by reference
  ([docs/presets.md](docs/presets.md#repo-scoping-repos)).
- **Label and comment writes also land on PRs**, where org automation (an auto-merge label, a
  comment-triggered workflow) can turn them into merges or deploys.
- **Assignment can start an agent.** Where an org has the Copilot coding agent on, assigning an
  issue to Copilot (`replaceActorsForAssignable`, REST assignees) makes GitHub write code and
  open a PR, even from an issues-only box. The presets do not refuse this: turn the agent off
  where the token reaches.
- **`kubernetes-read` reads whatever the token's RBAC allows**, Secrets included if it may.
- **`mcp` bounds endpoints and tool names, not what a tool does**: an allowed tool runs with the
  credential's rights, on whatever arguments the box sends. Only `tools/call` is checked; other
  methods (`resources/read`, `prompts/get`) pass on every listed endpoint.
- **`forgejo`**: a push may create, force-push or delete any branch or tag the server doesn't
  protect; edits reach other people's issues, PRs and comments; set `DISABLE_QUERY_AUTH_TOKEN`
  on the server too.

## Operating it

### Status

```
airlock-envoy-apply --status
```

Shows Envoy, the web Envoy, the kill switch, and each box socket with its state, its user and
who may connect. Any user may run it, and sees the files of their own directory only. As root it
also says whether the running config and socket drop-ins are the site file's; they are not after
a failed apply ("Applied: NO").

### The interception CA

Decrypting the Anthropic tunnel (to see and check its requests) needs certificates the boxes
trust for those hosts. `airlock-envoy-ca` makes them: a new CA that may vouch only for the
built-in `anthropic` host names (a name constraint: not the names under them, no IP address, no
URI or email name; probes prove it before anything is installed), one certificate per host
(ending when the CA does, on openssl 3.4 and later), and the CA key, kept in memory only,
destroyed before the install. The run asks once before the key exists, then makes, signs,
checks and destroys without a pause, so the key is never there across a wait for an answer.
Nothing can sign with it afterwards; a new set is a new run.

```
airlock-envoy-ca mint --dry-run     # every step and its commands; changes nothing
sudo airlock-envoy-ca mint          # steps through, on a terminal; 90 days (--days)
sudo airlock-envoy-ca status        # fingerprint, expiry, each leaf, what Envoy serves
sudo airlock-envoy-ca rotate        # a new set in place: boxes trusting the old CA fail until restarted
```

`airlock-envoy-ca-check.timer` checks it daily: a journal warning and a failed unit from 14 days
before expiry (critical from 3), for a broken set, when Envoy serves another certificate or
its admin socket doesn't answer, and for a key directory a killed run left in `/dev/shm` (only
SIGKILL skips the clean-up; the next run removes it first), so a notifier hooked to the unit
(`OnFailure=`) hears of it.
Envoy uses the set only for a listener that intercepts; until then it is inert.

### The kill switch

```
sudo airlock-envoy-apply --stop       # cut all box egress, and keep it cut
sudo airlock-envoy-apply --start      # lift it, apply, start everything
```

`--stop` stops Envoy and every box socket and writes `/etc/airlock-envoy/stopped`. While that
file exists, the units do not start: not at boot, not on a box connection, not by `systemctl
start`. An apply or `install-service.sh` still updates the config but starts nothing (only the
mint timer, while a GitHub App's tokens need minting or revoking).

`--start` makes new socket files, so boxes need a relaunch afterwards.

`--stop` cuts egress only. Unlocked pass credentials stay unlocked until their expiry, and
`airlock-envoy-mint.timer` keeps renewing GitHub App tokens; with Envoy down nothing can use them.
To drop them as well, `airlock-envoy-cred lock` (a pass-key App's tokens are revoked too).

Stopping units by hand also cuts egress, but only until the next apply, which treats a stopped
or failed Envoy or box socket as something to recover (a crash looks the same).

### Recovery

- Box sockets outlive Envoy. Restarts, updates and crashes drop open connections, never the
  socket a running box holds. While Envoy is down, box connections are closed; once it is back,
  the same socket works again, with no relaunch.
- Envoy restarts after failures with no start limit, backing off from 2 s to a minute between
  tries (systemd 254 and later; older ones retry every 2 s), so after a crash loop it comes back
  by itself once the cause is gone. An apply also restarts it at once.

How the two socket layers make this work: [docs/design.md](docs/design.md#two-layers-of-sockets).

### Logs

| Log | What |
|---|---|
| `/var/log/airlock-envoy/access.jsonl` | The audit log: every allowed and refused request and tunnel, with the listener and user (connections refused over the per-listener cap show only in Envoy's stats) |
| `/var/log/airlock-envoy-web/web.jsonl` | The web Envoy: profile, server name, chain, upstream address |

Both are JSON lines, readable by root and the account that writes each only. logrotate rotates each at
100 MiB or once a day (checked every 15 minutes, so a flood can still outgrow that between
checks) and removes rotated files by age only, at a rotation once they are older than 180 days;
nothing ships them anywhere (with `log-journal on`, the journal gets a copy of each line).
Field-by-field detail: [docs/audit-log.md](docs/audit-log.md).

A refusal tells the box why: the 403's body names the listener and what would change it (a
host not in its list, a host that isn't one of its plain-HTTP destinations, or a method and
path its rules don't allow), so boxed Claude can report the cause instead of guessing.

## What this does not stop

- **Data sent to Anthropic itself.** The box holds a Claude login and can talk to
  `api.anthropic.com`, so it can put data into requests there, including with an API key for
  someone else's account, or by asking server-side tools such as web fetch to reach a URL.
  Without [interception](#interception), the proxy cannot see or stop this. With it, the
  server-side reach-out is refused and every request is logged, but what the box writes into
  a prompt still goes to Anthropic.
- **The login in the box.** The tunnel carries the box's own credential; it does not hold or
  inject one.
- **Data sent anywhere public, through `web`.** A listener with `web` can reach any public host;
  the web log names each one. Narrow a profile to exact entries when that matters.
- **The resolver, through `web`.** It is allowed by address, on every port, and a hostile public
  name can point at it. Harmless for a loopback resolver that strips private answers (Unbound
  `private-address`). A resolver on a LAN address (a home router) exposes whatever that host
  serves on 443 to `web`.
- **A NAT64 prefix of your own.** The well-known `64:ff9b::/96` is denied, but `web` is IPv4 only
  anyway. If IPv6 comes back, add a network-specific NAT64 prefix to `internal-net`.
- **A different site inside a matched TLS session.** Once the SNI matches, the HTTP `Host` is
  encrypted. Asking `api.anthropic.com` for another Anthropic site's `Host` is refused today by
  the CDN (403), which is its policy, not this proxy's.
- **A host name that resolves to the host itself or its LAN.** CONNECT entries are not checked
  for what they resolve to.
- **What the presets don't bound**: see [Presets](#presets) and
  [docs/presets.md](docs/presets.md#limits).

## Reference

### What the install sets up

| Path | Owner, mode | What |
|---|---|---|
| `/run/airlock-envoy/<user>/<listener>.sock` | airlock-envoy, ACL: owner and `<user>` rw | The socket a box gets, one per listener |
| `/run/airlock-envoy/<user>/<listener>.clients` | root, 0644 | The listener's client manifest |
| `/run/airlock-envoy/<user>/<listener>.ca.crt` | root, 0644 | The interception CA, for a listener with an `intercept` line (copied from `/etc/airlock-envoy/clients/`) |
| `/run/airlock-envoy/<user>/` | root, 0700, ACL: `<user>` r-x | That user's sockets and manifests; no other user may enter or list it |
| `/run/airlock-envoy/` | root, 0755 | Made by each socket's start, for the users' directories |
| `/etc/systemd/system/airlock-envoy-proxy@<listener>.socket.d/client.conf` | root, 0644 | The listener's socket path and its user's uid, from the site file |
| `/etc/systemd/system/airlock-envoy-proxy@<listener>.socket.d/ca.conf` | root, 0644 | Copies the listener's interception CA beside its socket when it starts (none: nothing) |
| `/etc/airlock-envoy/site.conf` | yours to write; root:airlock-envoy 0640 when installed by apply | This host's listeners |
| `/etc/airlock-envoy/envoy.yaml`, `allowed` | root:airlock-envoy, 0640 | Rendered config; what was last applied |
| `/etc/airlock-envoy/stopped` | root, 0644 | The kill switch, while it exists |
| `/run/airlock-envoy-internal/` | airlock-envoy, 0700 | Envoy's own sockets, including admin; never given to anyone |
| `/var/log/airlock-envoy/access.jsonl` | airlock-envoy, 0600 (dir 0750) | The audit log (rotated: `access.jsonl-<time>`, then `.gz`) |
| `/etc/airlock-envoy/credentials/<name>.yaml` | root:airlock-envoy, 0640 (dir 0750) | Credentials for plain-HTTP destinations, written by `airlock-envoy-cred` |
| `/etc/airlock-envoy/ca/<name>.pem` | root, 0644 (dir root:airlock-envoy 0750) | CAs for plain-HTTP hosts with `ca <name>` |
| `/etc/airlock-envoy/clients/` | root:airlock-envoy, 0750 | Each listener's client manifest, copied into its user's directory when its socket starts |
| `/etc/airlock-envoy/site.conf.prev` | as `site.conf` | The site file a `--site` install replaced |
| `/etc/airlock-envoy/pass/<name>` | root, 0600 (dir 0700) | A pass credential: its pass entry and format, no secret |
| `/etc/airlock-envoy/unlock.conf` | yours to write (optional) | `max_lifetime`, `expire_at`, `day_starts` for unlocks |
| `/run/airlock-envoy-cred/secrets/<name>.yaml` | root:airlock-envoy, 0640 (dir 0750; a tmpfs) | Each pass credential, unlocked or the locked marker |
| `/run/airlock-envoy-cred/state`, `.lock` | root, 0644 / 0600 | Locked or unlocked, until when; one verb at a time |
| `/etc/airlock-envoy-mint/`, `apps/` | root:airlock-envoy-mint, 0750 | GitHub Apps (`apps/<name>`, a file key `apps/<name>.pem`, 0640) and `mint.conf` (0640, written by apply) |
| `/run/airlock-envoy-mint/` | root, 0755 (tmpfiles.d) | `keys/` (root:airlock-envoy-mint 0750, unlocked keys 0440) and `.lock` are root's; `tokens/` (airlock-envoy-mint:airlock-envoy 2750, tokens 0640), `minted/` and `installations/` (0700) the mint account's |
| `/usr/local/sbin/airlock-envoy-apply`, `airlock-envoy-cred`, `airlock-envoy-mint`, `airlock-envoy-ca` | root, 0755 | The apply tool, the credential helper, the minter, the interception CA |
| `/etc/airlock-envoy/intercept/` | root:airlock-envoy, 0750 | The interception set: `ca.crt` (0644) and `<host>.yaml` (0640, a leaf and its key as an SDS secret) |
| `/etc/airlock-envoy/logrotate.conf` | root, 0644 | Log rotation, run by its own timer (not `/etc/logrotate.d`) |
| `/usr/local/share/airlock-envoy/github-graphql.lua`, `git-protect.lua`, `mcp-tools.lua`, `anthropic-intercept.lua` | root, 0644 | The GitHub GraphQL write check; the push check of `protect`; the MCP tool check; the request check of an intercepted tunnel |
| `/var/lib/airlock-envoy/logrotate.status` | root | Log rotation's state |
| `/etc/airlock-envoy-web/envoy.yaml` | root:airlock-envoy-web, 0640 (dir 0750) | The web Envoy's config, while a listener lists `web` (before the web account: `/etc/airlock-envoy/envoy-web.yaml`, removed by apply) |
| `/etc/systemd/system/airlock-envoy-web.service.d/site.conf` | root, 0644 | Web's kernel filter: the site's `internal-net`, the resolvers allowed |
| `/run/airlock-envoy-web/<listener>.sock` | airlock-envoy-web, 0660 (dir 0750; admin.sock 0600) | The web Envoy's socket for each web profile: only the main Envoy connects, its account being the one member of the `airlock-envoy-web` group |
| `/var/log/airlock-envoy-web/web.jsonl` | airlock-envoy-web, 0600 (dir 0750) | The web Envoy's log (before the web account it was in `/var/log/airlock-envoy`; `install-service.sh` moves it and the rotated ones) |

### Units

| Unit | Role |
|---|---|
| `airlock-envoy.service` | The main Envoy; `airlock-envoy-cred boot` runs as root before it starts (locked pass credentials, App token files) |
| `airlock-envoy-proxy@<listener>.socket` | A box socket, in its user's directory |
| `airlock-envoy-proxy@<listener>.service` | `systemd-socket-proxyd`, relaying box connections to Envoy |
| `airlock-envoy-web.service` | The web Envoy, as `airlock-envoy-web`, enabled only while a listener lists `web` |
| `airlock-envoy-logrotate.timer`, `.service` | Every 15 minutes, logrotate with `/etc/airlock-envoy/logrotate.conf` and its own state (`/var/lib/airlock-envoy/`) |
| `airlock-envoy-cred-expire.timer`, `.service` | Every 30 s while unlocked: locks at the deadline. Started by `unlock`, stopped by `lock` |
| `airlock-envoy-ca-check.timer`, `.service` | Daily: `airlock-envoy-ca check`; the unit fails 14 days before the interception CA expires (and when the set is broken) |
| `airlock-envoy-mint.timer`, `.service` | Every 5 minutes, as `airlock-envoy-mint`: mints, renews and revokes App tokens. Enabled by apply while a line uses an App, and until every token is revoked after the last goes |

### Limits at a glance

| Limit | Value |
|---|---|
| Box connections at once, per listener | 128 |
| Time to send request headers | 10 s |
| Idle connection with no request open | closed after about a minute |
| Idle CONNECT tunnel | cut after 1 h without bytes |
| Plain-HTTP stream | 5 minutes, except git, Kubernetes reads and MCP (see [docs/presets.md](docs/presets.md#limits)) |
| GitHub GraphQL, per listener | 10 requests/s (bursts of 20), 64 KiB bodies, 8192 tokens, 50 mutation fields |
| MCP POST bodies | 1 MiB |
| MCP POSTs with `tools` or `deny-tools`, per listener | 10 requests/s (bursts of 20) |

### Tests

`test/run-all.sh` runs every suite. See [docs/testing.md](docs/testing.md).

This repository is public. Keep site details out of it, commit messages included: names of
people and hosts, domains, addresses, anything from one site's config; use stand-ins (`alice`,
`example.org`, `10.0.0.10`). `scripts/private-names-check` checks against your own list of
patterns, kept outside the repo (one regex per line in `~/.config/claude-airlock/private-names`,
or the file `AIRLOCK_PRIVATE_NAMES` or `git config airlock.privateNames` names). The hooks in
`hooks/` run it on each commit (`git config core.hooksPath hooks`; without a pattern file they
warn and check nothing); before publishing, run it
over what you're about to push: `scripts/private-names-check --range origin/main..main`.

## Licence

AGPL-3.0-or-later.
