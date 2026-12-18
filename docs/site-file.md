# The site file in detail

`/etc/airlock-envoy/site.conf` defines this host's listeners. The README has the overview and
the keyword table; this page has every rule. `configs/site.conf.example` is a worked example,
and `airlock-envoy-apply --help` is the built-in summary of listeners and modes. The `http`
line's options are in the README's [The `http` line](../README.md#the-http-line), each preset's
in [presets.md](presets.md).

## Destinations

- **`host:port`**: CONNECT to exactly this host and port. Only TLS whose server name (SNI) is
  that host passes, so another site on the same address is out of reach (as for `anthropic`).
- **`IPv4:port`**: CONNECT to exactly this address and port. Only TLS that sends *no* server name
  passes. Clients send none for an address (checked for curl, Python and Go, which kubectl
  uses). A kubeconfig with `tls-server-name` set does send one, and is refused.
  - Meant for hosts you run, such as a Kubernetes API server addressed by IP. On a shared edge,
    the HTTP `Host` inside TLS could still pick another site.
  - Loopback, `0.0.0.0/8`, link-local and multicast addresses are refused.
  - A host name is not checked for what it resolves to, so a name that resolves to the host
    itself or its LAN reaches it.
- **`@name`**: everything listener `name` allows. It must be defined above, so there are no
  cycles, and a listener cannot be extended once something includes it. Repeat a name to
  continue it on another line.
- **`web`**: the public internet, any host name on port 443 (see
  [design.md](design.md#how-web-decides)). A listener's exact entries still win. So
  `infra metrics.example.net:443 web` with `internal-name example.net` reaches metrics and the
  public web, but no other `example.net` name.
- **`http://<host>`** or **`http://<host>@<variant>`**: a plain-HTTP destination defined by an
  `http` line above (see the README).

## `client <listener> <user>`

A line of its own, anywhere in the file. It names the one user whose boxes may connect. A
listener with a socket has exactly one; a listener only included by others has none (see below).

**Where the socket goes.** `/run/airlock-envoy/<user>/<listener>.sock`, in a directory only that
uid may enter (root's, 0700 with an ACL), with an ACL on the socket for that uid alone (or,
with [`socket-owner client`](#socket-owner), the socket that uid's own).

- An ACL by uid, not a group. A rootless container drops its user's supplementary groups, so a
  group made for the purpose would not work; and the user's primary group, which a box's
  processes do keep under rootless podman's keep-id, would admit more than the one uid the
  agent runs as.
- The directory is root's, so nothing running as the user can swap the socket.
- Names are not secret. Other users see user and listener names (in `/run/airlock-envoy/`, the
  units' drop-ins, systemd), but cannot enter, list or connect.

**Who may be a client.** Checked at `--check` and at apply:

- The user must exist and be a login account: uid from `UID_MIN` to `UID_MAX` in
  `/etc/login.defs` (else 1000 to 60000), and not root or nobody.
- The uid must be outside every other user's subordinate uids in `/etc/subuid`, whose rootless
  containers could take that uid on, and with it the sockets. Ranges served by NSS instead of
  the file are not seen. `/etc/subuid` is read as shadow reads it (decimal, hex, octal); a line
  it can't read refuses the apply.
- **Make clients local accounts** (`/etc/passwd`). The ACLs name the user by uid, and a socket
  starts (at boot too) only while the name still has that uid. Box sockets start early at boot,
  before a directory service (SSSD, LDAP) answers, so a socket whose user can't be looked up then
  stays down until the next apply.

**Removing or renumbering a client.** Take its `client` lines out and apply first. An apply that
finds the applied client gone, renumbered or inside someone's subordinate uids refuses, and
stops that listener's socket.

**Listeners without a client.** A listener that another one includes may go without one. It is
then a definition only, with no socket, Envoy listener or upstreams of its own (the built-in
`anthropic` is one). A listener that nothing includes must have a client, so a forgotten line is
an error, not a socket no one can use. The built-in `anthropic` cannot be given a client: define
your own (say `alice-anthropic @anthropic`) and name its client.

**Naming.** Name listeners after their user (`alice-infra`, `agent-infra`) so the name in a box's
config says whose it is.

**A credential belongs to one user.** If listeners of two users would reach the same credential
(directly or through an include), apply refuses. Give the second user a variant
(`http <host>@<variant> ... credential <its own>`).

**So does a socket upstream.** If listeners of two users would reach the same socket
(`http <host> socket <path>`, directly or through an include, under one host name or several),
apply refuses. A socket host has no credential to tie it to a user, so this is what keeps a
local service meant for one user (an audit store for an auditor) from reaching every user of a
shared listener. List it on that user's own listeners.

The audit log names the user (`user`) on every request line.

## Socket upstreams

`http <host> socket <path> rules <preset>` points a plain-HTTP host at a service on this machine
behind a Unix socket. The name is only what the box asks for (`http://<host>/`); nothing
resolves it.

- Envoy's account must be allowed to connect (the socket's owner or an ACL).
- **One user only:** like a credential, a socket upstream may be reached by one user's
  listeners alone (see [above](#client-listener-user)).
- The socket is opened when a request comes, so the service can start after Envoy; a missing
  socket, or one Envoy can't connect to, is a 503 for that request. In the client manifest its
  port shows as 443 and is not used.
- Headers the box sends that no rule removes (`Authorization` included) reach the service as
  they are, as with any host without a credential: the service itself decides what they mean.

**Where the socket may be.** Apply refuses a path:

- in Envoy's own directories (`/run/airlock-envoy/`, `/run/airlock-envoy-*`,
  `/var/log/airlock-envoy*`, `/etc/airlock-envoy*`, `/var/lib/airlock-envoy*`), under `/proc`
  or `/sys`, where Envoy's unit can't see (`/home`, `/root`, `/run/user`, `/tmp`, `/var/tmp`,
  `/dev`), or in a system service's (`/run/systemd`, `/run/dbus`: a box could write to the
  journal or the bus through it);
- with a link anywhere on it, a loop included (whoever owns the directory holding a link could
  repoint it after the apply);
- where an ordinary user could put a socket of their own: every directory on the way must be
  owned by root or a system account (below `UID_MIN`, or systemd's `DynamicUser` range; not
  nobody), not by Envoy's own accounts, and writable by its owner alone; the socket, once
  there, owned by such an account;
- through a directory Envoy can't pass (others' `x`, or group `x` with one of Envoy's groups;
  ACLs aren't read, so access granted only by an ACL is refused), or on a FUSE filesystem (its
  owner reports whatever it likes).

The socket's own permissions aren't checked (an ACL for Envoy's account is the usual grant).
Apply checks each part as it runs, on that machine, as the user running it: a part it can't
look into refuses, and a directory not there yet is checked at the next apply.

## `internal-name` and `internal-net`

Site-wide lines, not listeners. They say what `web` treats as internal, beyond the built-ins.

- **Built-in names**: `localhost`, `local`, `localdomain`, `internal`, `lan`, `home.arpa`, and
  their subdomains.
- **Built-in addresses**: everything not public (private, loopback, link-local, CGNAT,
  documentation, multicast, IPv6 ULA and the address-mapping prefixes; the list is in
  `airlock-envoy-web.service`).
- Use `internal-net` for internal ranges that are publicly routable (a company's own blocks) and
  for **your own public addresses**, which lead back in to your services. It takes IPv4 or IPv6
  CIDRs.
- CIDRs are checked strictly: systemd skips an entry it can't parse, and a skipped deny would
  fail open.

## `log-journal`

`log-journal on` sends every access log line to the journal too, beside the files (default
`off`). For a reader that should take Envoy's lines from the journal rather than from Envoy's
own directory: [audit-log.md](audit-log.md#the-journal-copy).

## `socket-owner`

`socket-owner client` (site-wide, default `service`) makes each box socket its client's own:
owned by that uid, mode 0600, no ACL. The same one uid may connect, and the directory is
unchanged. It is for boxes under a runtime that reads only owner, group and mode on a mounted
socket and ignores ACLs (gVisor): there the ACL grant on a socket owned by Envoy's account is
refused inside the sandbox.

- Owning the socket lets the client change its mode, not move or replace it (the directory is
  root's), and on the host no other account can enter the directory to use a mode it opened.
- What the owner gains is no new reach (a client may connect, so it can always relay for
  others with a process of its own), but ways to do it that outlast its own processes, until
  the socket next restarts:
  - It may hard-link the socket into a directory it can write on the same filesystem, and open
    the link's mode to other accounts (the kernel's `fs.protected_hardlinks` refuses that link
    to anyone but the owner). The user's own runtime directory is a mount of its own, so a link
    there fails; any other directory the client can write on the mount that holds `/run` would
    do. Check as the client: `find /run -xdev -type d -writable` (it should print nothing).
  - It may open the socket's mode and hand another account's process an open handle to the
    file (a descriptor passed over a Unix socket): that process can then connect on its own,
    past the directory.
  - A box is given the socket file, not the directory, so a mode the client opens on the host
    admits the other uids inside that user's boxes. (claude-airlock refuses to launch with a
    client-owned socket that group or others can reach.)
- The launcher must accept a proxy socket owned by its own user (claude-airlock does when the
  directory is one only root writes; an older one refuses to launch). Update it first.
- Changing the line restarts every box socket: running boxes need a relaunch.

## `intercept`

`intercept <listener> anthropic prepare|on [paths off|log|enforce] [content off|log|enforce] [allow <rule>,...]`
decrypts that listener's tunnels to the built-in `anthropic` hosts and checks every request
(certificates from `airlock-envoy-ca`). `prepare` only publishes the CA beside the listener's
socket; `on` intercepts. The levers, the order for turning it on and off, the bounds and what
it doesn't stop: the README's [Interception](../README.md#interception). With `on`, the
listener may not also list another name under `anthropic.com`, `claude.com` or `claude.ai`
(as `host:port` or `http://`), and its `web` profile refuses those names.

`intercept-required prepare|on <user>...` (one line, every user on it) makes interception
mandatory for those users: apply refuses the site file if a listener of theirs that reaches
Anthropic has no `intercept` line at that level or above (`prepare` accepts `prepare` or `on`),
or if a named user has no listener at all.

## Syntax

- Lowercase names, explicit ports, no wildcards, URLs, IPv6 destinations or Windows line endings.
- `#` starts a comment.
- Listener names: `a-z`, `0-9` and `-`, starting with a letter, up to 32 characters.
- Reserved: `admin` (Envoy's admin socket), `client`, `http`, `intercept`,
  `intercept-required`, `internal-name`, `internal-net`, `log-journal`, `socket-owner`, and the built-in
  `anthropic`. `web` is a destination, not a listener name.
- A bad line stops the apply with its line number.

## What an apply does

`sudo airlock-envoy-apply`:

1. Renders the config and checks it with `envoy --mode validate`, run as the service account.
2. Prints the change in allowed destinations against the last apply.
3. Swaps the config in atomically and restarts Envoy, only if the config changed or Envoy is
   down. With the kill switch on, nothing is started.
4. Writes each socket's drop-in and starts a socket for each new listener.
5. Moves the socket of a listener whose user changed. It is stopped before any Envoy runs the new
   config, so the old user's box never reaches the listener as it now is, and started in the new
   user's directory once Envoy runs it. Boxes set to the old path need a relaunch.
6. Removes the socket of each listener that is gone (and a user's directory once it has none),
   so a box set to it no longer launches.

Before step 3 it also prepares the credentials: each pass credential's locked tmpfs file, and
for GitHub App lines each token's file (locked or unavailable until minted) and a check of the
lines against the App's installation, refusing a line that doesn't fit. After it, it installs
`mint.conf`, enables the mint timer and mints; with no App line left, a last run revokes every
token, and the timer stops once none is left ([github-app.md](github-app.md)).

If Envoy does not start with the new config, the previous one goes back.

- `--check` does all the checking and shows the change without applying.
- `--list`, `--render`, `--render-web`, `--render-mint` and `--clients` work as any user; so does
  `--check` for a site file with no `credential` or `ca` (Envoy's validate needs those files).
- `--status` is described in the README.
- **A file from elsewhere**: any site file named on the command line other than the literal
  `/etc/airlock-envoy/site.conf` counts as from elsewhere, symlinks into `/etc` included. When it
  would change the allowed destinations, apply shows the change and asks (`--yes` skips) before
  installing it.

## Installing a site file with the service

`sudo install/install-service.sh --site FILE [--yes]` installs FILE as the site file in the same
step as the service. Use it when the site file needs this version (a format the installed
tools can't read), such as an install whose sockets have no `client` lines yet:

- FILE is checked by this version, its change shown, and the install asks (`--yes` skips). A
  file it rejects changes nothing.
- The file it replaces is kept as `site.conf.prev`.
- If the apply fails after that (say Envoy won't start), egress stays shut and `--status` says
  "Applied: NO". Fix the cause and rerun `install-service.sh` (no `--site`).
- `install-service.sh` takes no client user: a user name on its command line is ignored with a
  warning. Sockets outside a user's directory (directly in `/run/airlock-envoy/`) and the global
  ACL drop-in are removed; boxes need their new socket path and a relaunch.
