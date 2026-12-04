# Security policy

airlock-envoy is the only way out of a claude-airlock box that uses it, and it holds the
credentials the box must never see. Its security is the whole product. We want to hear about
weaknesses in it.

## Reporting a vulnerability

**Report privately. Do not open a public issue for a security bug.**

- Use GitHub's private vulnerability reporting: the repository's **Security** tab (shown as
  **Security and quality**), then **Report a vulnerability**. If that button is missing,
  open an issue asking for a private contact, with no details of the problem in it.
- Include what a box (or another local user) can do, which rule it gets past, and a proof of
  concept if you have one. The audit log lines for the request help; redact anything secret
  in them first (the log keeps a request's whole path, query string included).

Please allow a reasonable window to fix and release before any public disclosure. We aim to
acknowledge a report within a few days.

A hole in the box itself (its firewall, its mounts, its user) belongs to
[claude-airlock](https://github.com/appletalk/claude-airlock/blob/main/SECURITY.md); report it
there. A bug in Envoy itself goes to the Envoy project.

## Threat model in one paragraph

Assume the agent in the box is adversarial (prompt injection, a bad tool call) and can send
anything down its socket. Envoy decides what leaves: exact hosts for a CONNECT tunnel, a
preset's methods and paths for plain HTTP with a credential Envoy adds, and public addresses
only for `web`. It decrypts no TLS except a listener's tunnels to Anthropic where the site file
says `intercept` (it then checks each request), and holds no secret the box can read. It bounds
**where a box can reach and what it can do with a credential**; it does not bound what the box
sends to a destination it is allowed to reach. Each socket belongs to one user. The design and the
sandboxing are in [docs/design.md](docs/design.md).

## In scope

Anything that lets a box, or another local user, get more than the site file grants. For
example:

- **Allowlist bypass:** a CONNECT tunnel to a host or port the listener does not list, or one
  whose TLS server name does not match the destination.
- **Preset bypass:** a method or path a preset should refuse; a write past the GitHub GraphQL
  check; a push to a branch `protect` covers; a repo outside `repos`, or a write to one in
  `repos-read`; an MCP tool `tools` or `deny-tools` should refuse. See
  [docs/presets.md](docs/presets.md).
- **Credential exposure:** an injected credential reaching the box, the audit log, another
  user or the process table; a pass credential usable after `lock`, its deadline or a reboot,
  or any path from a box to unlocking one ([docs/unlock.md](docs/unlock.md)); a minted GitHub
  App token wider than its line ([docs/github-app.md](docs/github-app.md)).
- **`web` reaching private addresses:** a request through `web` that reaches a non-public
  address (the built-in ranges or the site's `internal-net`), an internal name, or the
  resolver beyond what the README documents; or a web unit that starts without its kernel
  filter enforcing ([docs/design.md](docs/design.md#how-web-decides)).
- **Crossing users or sockets:** one user reaching another user's socket, manifest or
  credentials, or anyone reaching Envoy's admin interface or the web Envoy's sockets.
- **Interception bypass:** on a listener with `intercept ... on`, a request to Anthropic that
  gets past the check (a refused endpoint or reach-out rule in `enforce`, a body it should
  refuse as unreadable), a way to Anthropic around the intercepted tunnel that the README doesn't
  list, or the interception CA vouching for any other name.
- **Audit gaps:** a request Envoy forwarded or refused with no log line, or a line that names
  the wrong destination or decision ([docs/audit-log.md](docs/audit-log.md)).
- **The kill switch and the sandboxing:** anything that starts egress again while
  `/etc/airlock-envoy/stopped` exists; `airlock-envoy-cred lock` leaving a pass credential, or
  a pass-key App's tokens, usable; Envoy, the relay or the mint getting out of its systemd
  sandbox (the relay's lack of network, the web Envoy's lack of access, on its own account, to
  the main Envoy's sockets, config, credentials and log; [docs/design.md](docs/design.md#sandboxing)).
- **The root tools:** `airlock-envoy-apply`, `airlock-envoy-cred`, `airlock-envoy-mint` or
  `airlock-envoy-ca` doing more than documented on crafted input (a site file, a client
  manifest, a credential file), or the install trusting something it should verify (the Envoy
  binary is checked against the pinned release key).

## Known limitations, not vulnerabilities

These are documented trade-offs: see
[What this does not stop](README.md#what-this-does-not-stop) in the README, and
[What the presets don't bound](docs/presets.md#what-the-presets-dont-bound). A report that
only restates one is not a finding. A way to *worsen* one, or a practical exploit that changes
the risk, is very welcome. In short:

- Data a box sends to a destination it may reach is not inspected: Envoy decrypts no TLS but
  intercepted Anthropic tunnels, and even there what the box writes into a prompt goes to
  Anthropic.
- `web` reaches any public host; narrow a profile to exact entries when that matters.
- CONNECT entries are not checked for what their names resolve to.
- A secret a client puts in a query string is logged, because the log keeps the whole path.
- One listener can keep part of a shared worker thread busy, within the documented limits.

## Supported versions

This is a single-branch project; fixes land on `main`. Update by pulling and running
`make install` again, from a clean clone that no box mounts:

- Envoy itself is pinned in `ENVOY_VERSION` and moves only when that pin is bumped; each
  release binary is checked against the pinned maintainers' key before it is installed. To
  move Envoy alone, see [Updating Envoy](README.md#updating-envoy).
- `make install` also reinstalls the service, its tools, the Lua checks and the built-in
  allowlist from the clone, then applies. Envoy restarts: open tunnels drop, while the box
  sockets stay.
