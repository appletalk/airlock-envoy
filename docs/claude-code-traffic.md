# Claude Code's traffic to Anthropic: observations

Notes from a lab run (2026-11-30) that put a TLS-inspecting Envoy between Claude Code and
Anthropic, to see what a proxy in front of it has to allow and what it can check. Claude Code
2.1.330 with a subscription (claude.ai) login, Envoy 1.40.2. These are observations of one
version, not a documented interface: paths and behaviour change between releases.

## Hosts

With telemetry, error reporting and the auto-updater off (`DISABLE_TELEMETRY`,
`DISABLE_ERROR_REPORTING`, `DISABLE_AUTOUPDATER`) and claude.ai MCP servers off
(`ENABLE_CLAUDEAI_MCP_SERVERS=false`), a session needs only `api.anthropic.com` and, for the login
and its token refresh, `platform.claude.com`. On `platform.claude.com` only `/v1/oauth/token` and
`/v1/oauth/hello` were seen.

## What goes to `api.anthropic.com`

- Model calls: `POST /v1/messages` (with `?beta=true`).
- Remote Control: `/v1/code/sessions/...` (create, bridge, worker, heartbeat, events and their
  delivery, presence, an events stream) and `/v1/sessions/{id}` (GET, PATCH, archive). Polling and
  streamed responses; no WebSocket upgrade was seen. Note that `/v1/sessions` is also a prefix of
  the Managed Agents API: a path allowlist has to name exact paths, not prefixes.
- Startup: `/api/claude_cli/bootstrap`, `/api/hello`, `/api/directory/server-urls`,
  `/api/claude_code_penguin_mode` (the fast mode availability check), `/api/claude_code_grove`
  (the model-training consent notice), `/v1/privacy-consents/...`, OAuth profile and roles.
- Feature flags: `POST /api/eval/sdk-...`. Remote Control depends on them.
- The organization's plugins, marketplaces and skills (`/api/oauth/organizations/{id}/...`),
  including skill downloads.
- WebFetch's domain check: `GET /api/web/domain_info?domain=<host>` before the fetch itself (the
  fetch then goes through the client's own proxy). Only the hostname is sent.
- Telemetry (`/api/event_logging/...`) when it is allowed.

## Things a proxy in the middle runs into

- **Compression.** Claude Code asks for compressed answers; streams came back gzip, JSON answers
  brotli. A proxy that reads responses (for token usage, say) has to unpack them; Envoy's
  decompressor filter does that toward the client only. Its `advertise_accept_encoding`
  (default on) rewrites the client's `Accept-Encoding` even with request decompression off.
- **Protocol.** Claude Code used HTTP/1.1 even with HTTP/2 offered.
- **TLS.** `api.anthropic.com` and `platform.claude.com` negotiate TLS 1.3 with the
  `X25519MLKEM768` post-quantum hybrid. Envoy's upstream TLS defaults to a maximum of TLS 1.2
  and offers only X25519/P-256 there: set the maximum to 1.3 (and the groups) or the proxy
  quietly removes the post-quantum key exchange the client would get directly.
- **Remote Control's event upload** (`POST /v1/code/sessions/<id>/worker/events`) carries the
  session's own events, including its MCP server and tool names. Content rules meant for model
  requests (refusing server-side tools, for example) must not be applied to it, or replies stop
  reaching the other device.
- **Errors.** A 403 from the proxy shows in the client prefixed with "Please run /login".
- **Certificates.** Strict verifiers (Python 3.13+) refuse a certificate without an authority
  key identifier; newer OpenSSL releases don't add one by default.

## `ANTHROPIC_BASE_URL` is not a substitute for interception

Pointing `ANTHROPIC_BASE_URL` at a plain-HTTP proxy lets the proxy read requests without a CA,
but:

- Remote Control disappears (`/remote-control` becomes an unknown command; with
  `DISABLE_TELEMETRY` set the client says it isn't available);
- some model calls still go to `api.anthropic.com` directly (two of four in the run);
- startup, feature flags, plugins, skills and telemetry ignore the base URL;
- Claude Code sends even an `http://` base URL through `HTTPS_PROXY` unless `NO_PROXY` covers it.

With a tunnel to `api.anthropic.com` beside it, the client's login still reaches the API
unread. Without any tunnel, chat still worked with those other calls failing, which is a closed
setup for anyone who can do without Remote Control and the organization's plugins and skills.
One of the two model calls answered 429 in every run of that setup; the cause is unknown.
