-- airlock-envoy: the request check of an intercepted Anthropic tunnel (intercept <listener>
-- anthropic on). Inlined into the rendered config by airlock-envoy-apply, on each intercepting
-- listener's internal listeners. The route's metadata says which host this is and what each
-- family of rules does there: off, log (a request a rule would refuse passes; its log line names
-- every rule it tripped, in "would_refuse") or enforce (refused with 400 invalid_request_error, never sent
-- upstream; its log line says which rule, in "refused", and the type that tripped it).
--
-- paths: the endpoints Claude Code uses (PATHS below, per host), method and path without the
-- query. A DRAFT list, written from the lab's summary (2026-11-30): run it on log first and
-- complete it from what the log shows before enforcing it.
--
-- content: what the API would fetch or reach on the box's behalf. The whole body is read by a
-- JSON parser (json_to_metadata keeps only scalars, and a text search is beaten by \u escapes,
-- which JSON allows in keys and values), and every object at every depth is looked at, so
-- nesting (a batch's requests[].params.tools) hides nothing. A "type" is compared in lower case
-- without surrounding space:
-- - anywhere: a type naming a server-side web tool, dated or not (web_search, web_fetch,
--   web_search_<date>...; the results of earlier searches in the conversation, *_tool_result, are not
--   tools and pass), a type starting with mcp (the MCP connector: Anthropic's servers reach a
--   URL) or agent_toolset (Managed Agents' bundle, web tools on by default), a type
--   github_repository (a session resource Anthropic clones), and a key named mcp_servers;
-- - where it means a fetch: a type url under a "source" key (a document or image the server
--   fetches), a type other than limited under "networking" (a sandbox's egress), and a
--   "packages" key under "config" (an environment's package installs). Scoped so that a tool's
--   input in the conversation that merely says {"type":"url"} doesn't refuse every later turn.
-- Also content: WebFetch's domain check (GET /api/web/domain_info: a name the box chooses,
-- handed to a service that may resolve it, a possible DNS channel), and what can't be read: a
-- compressed body, a body that isn't one JSON object (or is too deep, or has too many values),
-- a body on GET, HEAD or OPTIONS (over HTTP/2 a GET can carry one without content-length).
-- Remote Control's event upload (POST /v1/code/sessions/<id>/worker/events) relays the
-- session's own events, which name its MCP servers and tools: the reach-out rules are skipped
-- there (the body is still read as JSON).
--
-- Any error in the check refuses the request, whatever the modes: never pass what wasn't
-- checked. What this check adds to the log is counts, model names, plain-name tool types and
-- query keys, never a body. (The access log itself also keeps the path, the host and a few of
-- the client's headers cut short: user agent, beta list, upgrade; never a credential.) Plain Lua 5.1
-- (LuaJIT, as in Envoy), no modules.

-- Envoy's unit sets MemoryDenyWriteExecute: see github-graphql.lua.
if jit then jit.off() end

local M = {}
local NS = "airlock.intercept"
local find, sub, byte, char, floor, lower, match = string.find, string.sub, string.byte, string.char, math.floor, string.lower, string.match

-- Bounds on the work one request can cause (the check runs on Envoy's worker threads, which
-- every listener shares): 16 MiB a request, the nesting, the values walked, and the decoding
-- below (every key and value counts), and strings skipped in a masked copy (one gsub, in C); a
-- worst-case 16 MiB body costs under 0.8 s of one worker (JIT off, measured by
-- test/anthropic-intercept-check.lua), and its copies (the body read, the masked copy) about
-- three to four times its size, collected after each large body. The route's
-- request_body_buffer_limit (the same size) stops a larger body first, with 413.
M.MAX_BODY = 16777216
M.MAX_DEPTH = 256
M.MAX_VALUES = 150000
-- Keys and type values are decoded (escapes resolved); every other string is only skipped. A key
-- longer than MAX_KEY_RAW bytes as sent can't decode to any key this looks at (the longest is 11
-- characters, 66 bytes fully escaped), so it isn't decoded. Decoding escapes costs the most, and real requests barely have any in keys and
-- types: past MAX_ESCAPED of them in one request it is refused.
M.MAX_KEY_RAW = 66
M.MAX_TYPE_RAW = 64   -- a model name longer than this is logged as "other"
M.MAX_ESCAPED = 16384   -- escapes decoded in keys and types, per request
local escaped_left = 0

-- ---- paths (from a lab run's log of a real session; a new client version can add some) ------
-- Each entry: methods ("*" for any) and a Lua pattern for the path without its query, anchored.
-- An id is a run of letters, digits, _ and -.
local ID = "[%w_%-]+"
M.PATHS = {
  ["api.anthropic.com"] = {
    -- model calls and token counting
    { "POST", "^/v1/messages$" },
    { "POST", "^/v1/messages/count_tokens$" },
    -- Remote Control: the session's worker, its heartbeat, events, their delivery and stream,
    -- client presence, the bridge; archived when it stops, unarchived when it comes back
    { "POST", "^/v1/code/sessions$" },
    { "*", "^/v1/code/sessions/" .. ID .. "$" },
    { "*", "^/v1/code/sessions/" .. ID .. "/[%w_]+$" },
    { "*", "^/v1/code/sessions/" .. ID .. "/worker/[%w_]+$" },
    { "*", "^/v1/code/sessions/" .. ID .. "/worker/events/[%w_]+$" },
    { "*", "^/v1/code/sessions/" .. ID .. "/client/[%w_]+$" },
    { "GET|PATCH", "^/v1/sessions/" .. ID .. "$" },
    { "POST", "^/v1/sessions/" .. ID .. "/archive$" },
    { "POST", "^/v1/sessions/" .. ID .. "/unarchive$" },
    -- Not GET /v1/sessions: the account's session list, which the cross-session messaging tools
    -- read to find other sessions (Remote Control itself never asked for it). Left out, a box
    -- can't see the account's other sessions, its own Claude or a process holding its login.
    -- startup, fast mode, the training-consent notice, the account
    { "GET", "^/api/claude_cli/bootstrap$" },
    { "GET|HEAD", "^/api/hello$" },
    { "GET", "^/api/directory/server%-urls$" },
    { "*", "^/api/claude_code_penguin_mode$" },
    { "*", "^/api/claude_code_grove$" },
    { "*", "^/api/oauth/profile$" },
    { "*", "^/api/oauth/claude_cli/roles$" },
    { "GET", "^/api/oauth/usage$" },
    -- feature flags
    { "*", "^/api/eval/sdk%-" .. ID .. "$" },
  },
  ["platform.claude.com"] = {
    { "POST", "^/v1/oauth/token$" },
    { "POST", "^/v1/oauth/token/revoke$" },
    { "*", "^/v1/oauth/hello$" },
  },
}

function M.path_known(host, method, path)
  local list = M.PATHS[host]
  if not list then return false end
  path = match(path, "^[^?]*")
  for _, e in ipairs(list) do
    local ok = e[1] == "*"
    if not ok then
      for m in string.gmatch(e[1], "[^|]+") do if m == method then ok = true break end end
    end
    if ok and find(path, e[2]) then return true end
  end
  return false
end

-- ---- strict-enough JSON, walked whole -------------------------------------------------------

local ESC = { [34] = '"', [92] = "\\", [47] = "/", [98] = "\b", [102] = "\f", [110] = "\n", [114] = "\r", [116] = "\t" }

local function ws(s, i)
  local _, e = find(s, "^[ \t\r\n]*", i)
  return e + 1
end

-- The body with every escape (a backslash and the character after it) masked as "xx", made once
-- per request by gsub in C: the same length, so its indices are the body's, and in it every
-- string ends at the next quote. Keys and types are decoded from the body itself.
local masked = ""
-- s at i is '"'; the index after the closing quote: one search, in C, in the masked body.
local function skip_string(s, i)
  local q = find(masked, '"', i + 1, true)
  if not q then error("unterminated string") end
  return q + 1
end

local function read_string(s, i)  -- decoded string, index after it
  local a = find(s, '["\\]', i + 1)
  if not a then error("unterminated string") end
  if byte(s, a) == 34 then return sub(s, i + 1, a - 1), a + 1 end  -- no escapes: the common case
  local out, j = {}, i + 1
  while true do
    a = find(s, '["\\]', j)
    if not a then error("unterminated string") end
    out[#out + 1] = sub(s, j, a - 1)
    if byte(s, a) == 34 then return table.concat(out), a + 1 end
    escaped_left = escaped_left - 1
    if escaped_left < 0 then error("too much escaping") end
    local c = byte(s, a + 1)
    if c == 117 then
      local hex = sub(s, a + 2, a + 5)
      if not find(hex, "^%x%x%x%x$") then error("bad escape") end
      local n = tonumber(hex, 16)
      if n < 0x80 then out[#out + 1] = char(n)
      elseif n < 0x800 then out[#out + 1] = char(0xC0 + floor(n / 64), 0x80 + n % 64)
      else out[#out + 1] = char(0xE0 + floor(n / 4096), 0x80 + floor(n / 64) % 64, 0x80 + n % 64) end
      j = a + 6
    elseif ESC[c] then
      out[#out + 1] = ESC[c]
      j = a + 2
    else error("bad escape") end
  end
end

M.read_string = read_string   -- for the unit test

-- The reach-out rule a type trips, or nil. Only its first 64 bytes past leading white space are
-- looked at, lowered and trimmed: a few calls in C whatever its length, so a type value of any
-- size or padding costs the same (a model-written tool input may hold a long "type"). The
-- names are prefixes; the exact ones (url, limited) and the results' exemption only apply
-- to a value that short.
function M.verdict_for_type(v, parent)
  local a = find(v, "%S")
  if not a then return nil end
  local t = lower(sub(v, a, a + 63))
  t = sub(t, 1, #t - find(string.reverse(t), "%S") + 1)
  local whole = #v - a + 1 <= 64 and not find(v, "%S", a + 64)
  -- web_search and web_fetch tools (dated or not); their results and errors in the conversation
  -- (web_search_tool_result, web_search_result, web_search_result_location, web_fetch_result,
  -- *_error...) are not tools and pass
  -- The rule its place trips (under source or networking), apart from what its name trips: a
  -- value can trip both, and the second must not hide behind the first (an allowed one).
  local scoped
  if parent == "source" and whole and t == "url" then scoped = "url-source" end
  if parent == "networking" and not (whole and t == "limited") then scoped = "sandbox-egress" end
  local named
  if (find(t, "^web_search") or find(t, "^web_fetch")) and not (whole and (find(t, "_result") or find(t, "_error"))) then named = "server-web-tool"
  elseif find(t, "^mcp") then named = "mcp"
  elseif find(t, "^agent_toolset") then named = "agent-toolset"
  elseif whole and t == "github_repository" then named = "remote-resource" end
  if named then return named, scoped end
  return scoped
end

-- ctx: why (the first rule tripped) and what (the type or key that tripped it), trips (every
-- rule tripped, once each, in order, with its first what: an allowed rule must not hide a later
-- one), types and count (the top-level tools, for the log), n (values walked, capped).
-- tools_entry: this value is an entry of the top-level tools list. parent: the key this value
-- sits under (lower case).
local function trip(ctx, why, what)
  if not why then return end
  if not ctx.why then ctx.why, ctx.what = why, what end
  if not ctx.seen[why] then
    ctx.seen[why] = true
    ctx.trips[#ctx.trips + 1] = { why, what }
  end
end

-- A key, decoded if short enough to matter (else "": it matches nothing), and the index after it.
local function read_key(s, i)
  local e = skip_string(s, i)
  if e - i - 2 > M.MAX_KEY_RAW then return "", e end
  return read_string(s, i)
end
-- A model name for the log: plain characters, short; else "other".
function M.model_name(v)
  if type(v) == "string" and #v <= 64 and find(v, "^[%w%._:%-]+$") then return v end
  return "other"
end

local walk
walk = function(s, i, depth, ctx, tools_entry, parent)
  if depth > M.MAX_DEPTH then error("too deep") end
  ctx.n = ctx.n + 1
  if ctx.n > M.MAX_VALUES then error("too many values") end
  local b = byte(s, i)
  if b == 34 then return skip_string(s, i) end
  if b == 91 then
    i = ws(s, i + 1)
    if byte(s, i) == 93 then return i + 1 end
    while true do
      i = ws(s, walk(s, i, depth + 1, ctx, false, parent))
      local c = byte(s, i)
      if c == 93 then return i + 1 end
      if c ~= 44 then error("comma expected") end
      i = ws(s, i + 1)
    end
  end
  if b == 123 then
    i = ws(s, i + 1)
    if byte(s, i) == 125 then return i + 1 end
    while true do
      if byte(s, i) ~= 34 then error("key expected") end
      local key
      key, i = read_key(s, i)
      ctx.n = ctx.n + 1   -- every key counts, also those whose value isn't walked (type, model)
      if ctx.n > M.MAX_VALUES then error("too many values") end
      i = ws(s, i)
      if byte(s, i) ~= 58 then error("colon expected") end
      i = ws(s, i + 1)
      local k = lower(key)
      if k == "mcp_servers" then trip(ctx, "mcp", "mcp_servers") end
      if k == "packages" and parent == "config" then trip(ctx, "sandbox-egress", "packages") end
      if key == "type" and byte(s, i) == 34 then
        local v
        v, i = read_string(s, i)
        local named, scoped = M.verdict_for_type(v, parent)
        trip(ctx, named, v)
        trip(ctx, scoped, v)
        if tools_entry and #ctx.types < 32 then ctx.types[#ctx.types + 1] = v end
      elseif depth == 1 and key == "model" and byte(s, i) == 34 then
        -- The model, for the log (Envoy's json_to_metadata would parse the whole body in memory
        -- first, unbounded).
        local e = skip_string(s, i)
        if e - i - 2 <= M.MAX_TYPE_RAW then ctx.model = M.model_name((read_string(s, i))) else ctx.model = "other" end
        i = e
      elseif depth == 1 and key == "stream" and (find(s, "^true", i) or find(s, "^false", i)) then
        ctx.stream = find(s, "^true", i) ~= nil
        i = walk(s, i, depth + 1, ctx, false, k)
      elseif depth == 1 and key == "tools" and byte(s, i) == 91 then
        i = ws(s, i + 1)
        if byte(s, i) == 93 then
          i = i + 1
        else
          while true do
            ctx.count = ctx.count + 1
            i = ws(s, walk(s, i, depth + 2, ctx, true, "tools"))
            local c = byte(s, i)
            if c == 93 then i = i + 1 break end
            if c ~= 44 then error("comma expected") end
            i = ws(s, i + 1)
          end
        end
      else
        i = walk(s, i, depth + 1, ctx, false, k)
      end
      i = ws(s, i)
      local c = byte(s, i)
      if c == 125 then return i + 1 end
      if c ~= 44 then error("comma expected") end
      i = ws(s, i + 1)
    end
  end
  local _, e = find(s, "^[%w%.%+%-]+", i)
  if not e then error("value expected") end
  return e + 1
end

-- The body's facts: why/what (a reach-out rule), types, count. Errors if it isn't one JSON
-- object (or is too deep, or has too many values).
function M.check_body(s)
  local ctx = { types = {}, count = 0, n = 0, trips = {}, seen = {} }
  escaped_left = M.MAX_ESCAPED
  -- Not an object: refused before any copy is made.
  local i = ws(s, 1)
  if byte(s, i) ~= 123 then error("not a JSON object") end
  masked = (s:gsub("\\.", "xx"))
  local ok, r = pcall(walk, s, i, 1, ctx, false, nil)
  masked = ""
  if not ok then error(r, 0) end
  i = r
  if ws(s, i) <= #s then error("text after the object") end
  return ctx
end

-- Only plain names reach the log: a tool type or a query key is the client's text.
function M.plain(v)
  if type(v) == "string" and find(v, "^[a-z0-9_]+$") and #v <= 64 then return v end
  return "other"
end

M.FAMILY = {
  ["unknown-path"] = "paths",
  ["server-web-tool"] = "content", ["mcp"] = "content", ["url-source"] = "content",
  ["agent-toolset"] = "content", ["remote-resource"] = "content", ["sandbox-egress"] = "content",
  ["domain-check"] = "content", ["encoded-body"] = "content", ["unreadable-body"] = "content",
  ["body-on-read"] = "content", ["too-large"] = "content",
  ["check-error"] = "always",
}
-- What an allow may name (apply checks it too): the reach-out rules, never the body rules.
M.ALLOWABLE = {
  ["server-web-tool"] = true, ["mcp"] = true, ["url-source"] = true, ["agent-toolset"] = true,
  ["remote-resource"] = true, ["sandbox-egress"] = true, ["domain-check"] = true,
}
M.MSG = {
  ["unknown-path"] = "this endpoint is not on the list for this host",
  ["server-web-tool"] = "server-side web tools are refused here",
  ["mcp"] = "MCP servers reached by the API are refused here",
  ["url-source"] = "content the API fetches by URL is refused here",
  ["agent-toolset"] = "agent toolsets (server-side tools) are refused here",
  ["remote-resource"] = "resources the API fetches are refused here",
  ["sandbox-egress"] = "sandbox network access and package installs are refused here",
  ["domain-check"] = "the web domain check is refused here (no web fetch from this host)",
  ["encoded-body"] = "compressed request bodies are refused here",
  ["unreadable-body"] = "a request body that is not one readable JSON object is refused here",
  ["body-on-read"] = "a body on GET, HEAD or OPTIONS is refused here",
  ["too-large"] = "the request body is over the size limit here",
  ["check-error"] = "the request check failed, so the request is refused",
}

-- What to do about a rule tripped, given the route's modes: "refuse", "warn" or nil.
-- modes.allow: a set of content rules this listener lets through as warnings (its own tools).
function M.decide(why, modes)
  local fam = M.FAMILY[why]
  if fam == "always" or fam == nil then return "refuse" end
  local mode = modes[fam] or "enforce"
  if mode == "enforce" and fam == "content" and modes.allow and modes.allow[why] and M.ALLOWABLE[why] then
    return "warn"
  end
  if mode == "enforce" then return "refuse" end
  if mode == "log" then return "warn" end
  return nil
end

function M.refusal_body(why)
  return '{"type":"error","error":{"type":"invalid_request_error","message":"airlock-envoy: '
    .. (M.MSG[why] or M.MSG["check-error"]) .. ' (' .. why .. ')"}}'
end

-- ---- the filter ----------------------------------------------------------------------------

-- A run of the check: why, what (plain), and the warnings; or a refusal.
-- (Handles go stale when h:body() waits for the body: take them after it.)
local function check_request(h)
  local headers = h:headers()
  -- The route's settings, read before body(), which yields.
  local meta = h:metadata()
  local host = meta:get("host") or ""
  local modes = { paths = meta:get("paths") or "enforce", content = meta:get("content") or "enforce" }
  local allow = meta:get("allow") or ""
  if allow ~= "" then
    modes.allow = {}
    for r in string.gmatch(allow, "[^,]+") do modes.allow[r] = true end
  end
  local method = headers:get(":method") or ""
  local path = headers:get(":path") or ""
  local enc = lower(headers:get("content-encoding") or "")
  local warns = {}
  local function rule(why, what)  -- true: stop here, refused
    local d = M.decide(why, modes)
    if d == "refuse" then return { why = why, what = what } end
    if d == "warn" then warns[#warns + 1] = why end
    return nil
  end
  local out = { warns = warns }

  local q = match(path, "%?(.*)$")
  local keys = {}
  if q then
    for kv in string.gmatch(q, "[^&]+") do
      if #keys < 16 then keys[#keys + 1] = M.plain(lower(match(kv, "^[^=]*"))) end
    end
  end
  out.query_keys = table.concat(keys, "&")
  local bare = match(path, "^[^?]*")
  local lbare = lower(bare)

  local r
  if not M.path_known(host, method, path) then
    r = rule("unknown-path"); if r then out.refuse = r return out end
  end
  if modes.content == "off" then return out end
  if find(lbare, "^/api/web/domain_info") then
    r = rule("domain-check"); if r then out.refuse = r return out end
  end
  local read = method == "GET" or method == "HEAD" or method == "OPTIONS"
  if not read and enc ~= "" and enc ~= "identity" then
    r = rule("encoded-body"); if r then out.refuse = r end
    return out   -- a body that can't be read isn't read
  end
  local body = h:body()
  if body == nil or body:length() == 0 then return out end
  if read then r = rule("body-on-read"); if r then out.refuse = r end return out end
  if body:length() > M.MAX_BODY then r = rule("too-large"); if r then out.refuse = r end return out end
  local okp, ctx = pcall(M.check_body, body:getBytes(0, body:length()))
  -- The body's copies (read, masked) are garbage now: collect them while they're the only
  -- large thing on this worker's Lua heap, instead of letting them pile up between requests.
  if body:length() > 1048576 then collectgarbage("collect") end
  if not okp then r = rule("unreadable-body"); if r then out.refuse = r end return out end
  if ctx.why and find(bare, "^/v1/code/sessions/[%w_%-]+/worker/events$") then
    local names = {}
    for _, t in ipairs(ctx.trips) do names[#names + 1] = t[1] end
    out.exempt = "remote-control-events:" .. table.concat(names, ",")
    ctx.why, ctx.trips = nil, {}
  end
  local shown = {}
  for k, ty in ipairs(ctx.types) do if k <= 32 then shown[#shown + 1] = M.plain(lower(ty)) end end
  out.tool_count, out.typed_tools = ctx.count, table.concat(shown, ",")
  out.model, out.stream = ctx.model, ctx.stream
  -- Every rule the body tripped, in order: the first that refuses refuses; the others warn.
  for _, t in ipairs(ctx.trips) do
    r = rule(t[1], M.plain(lower(t[2] or ""))); if r then out.refuse = r return out end
  end
  return out
end
M.check_request = check_request

-- The answer goes out even if noting the reason fails: never let a refusal turn into a pass.
local function refuse(h, why, what)
  pcall(function()
    local dm = h:streamInfo():dynamicMetadata()
    dm:set(NS, "refused", why)
    if what then dm:set(NS, "refused_type", what) end
  end)
  h:respond({ [":status"] = "400", ["content-type"] = "application/json", ["x-airlock-envoy"] = "refused" },
    M.refusal_body(why))
end

-- The path as logged: without its query, and a Remote Control session's id (cse_..., session_...)
-- masked: the log's readers have no use for it, and with a login it would address that session.
-- By position (the segment after /v1/code/sessions/ or /v1/sessions/, whatever its characters,
-- its kind prefix kept) and by shape anywhere (cse_ or session_ and 16 or more id characters).
local IDC = "[%w_%-]"
local ID16 = string.rep(IDC, 16) .. IDC .. "*"
local function mask_segment(pre, seg)
  local kind = match(seg, "^(%l+)_")
  return pre .. (kind and (kind .. "_MASKED") or "MASKED")
end
function M.mask_path(p)
  local bare = match(p or "", "^[^?]*")
  bare = string.gsub(bare, "^(/v1/code/sessions/)([^/]+)", mask_segment)
  bare = string.gsub(bare, "^(/v1/sessions/)([^/]+)", mask_segment)
  bare = string.gsub(bare, "[Cc][Ss][Ee]_" .. ID16, "cse_MASKED")
  bare = string.gsub(bare, "[Ss][Ee][Ss][Ss][Ii][Oo][Nn]_" .. ID16, "session_MASKED")
  return bare
end

function envoy_on_request(h)
  -- Every line gets the masked path first (the log reads it from here, never the raw one), even
  -- on the routes Envoy answers itself (maskonly: nothing else to do there).
  pcall(function()
    h:streamInfo():dynamicMetadata():set(NS, "path", M.mask_path(h:headers():get(":path")))
  end)
  local okmo, maskonly = pcall(function() return h:metadata():get("maskonly") end)
  if okmo and maskonly == "yes" then return end
  local ok, out = pcall(check_request, h)
  if not ok then return refuse(h, "check-error") end
  local okm = pcall(function()
    local dm = h:streamInfo():dynamicMetadata()
    if out.query_keys and out.query_keys ~= "" then dm:set(NS, "query_keys", out.query_keys) end
    if #out.warns > 0 then dm:set(NS, "would_refuse", table.concat(out.warns, ",")) end
    if out.exempt then dm:set(NS, "exempt", out.exempt) end
    if out.tool_count then dm:set(NS, "tool_count", out.tool_count) end
    if out.typed_tools and out.typed_tools ~= "" then dm:set(NS, "typed_tools", out.typed_tools) end
    if out.model then dm:set(NS, "model", out.model) end
    if out.stream ~= nil then dm:set(NS, "stream", out.stream) end
  end)
  if not okm then return refuse(h, "check-error") end
  if out.refuse then return refuse(h, out.refuse.why, out.refuse.what) end
end

-- Token counts from the response's usage, read as the chunks pass (a streamed answer keeps
-- streaming). The last value of each wins: message_delta carries the final counts. Model text
-- can't fake a key: inside a JSON string its quotes are escaped, and the pattern wants a bare
-- quote right after the name. Only on api.anthropic.com (the route's metadata says), and only
-- once the decompressors have unpacked the answer.
function M.scan_usage(chunks, found)
  local tail = ""
  for _, s in ipairs(chunks) do
    s = tail .. s
    for k, v in string.gmatch(s, '"([%a_]+_tokens)"%s*:%s*(%d+)') do found[k] = tonumber(v) end
    tail = sub(s, -96)
  end
  return found
end

function envoy_on_response(h)
  if h:metadata():get("usage") ~= "yes" then return end
  local ct = h:headers():get("content-type") or ""
  local enc = h:headers():get("content-encoding") or ""
  if enc ~= "" and enc ~= "identity" then return end
  if not (find(ct, "text/event-stream", 1, true) or find(ct, "application/json", 1, true)) then return end
  local found, tail = {}, ""
  for chunk in h:bodyChunks() do
    local s = tail .. chunk:getBytes(0, chunk:length())
    for k, v in string.gmatch(s, '"([%a_]+_tokens)"%s*:%s*(%d+)') do found[k] = tonumber(v) end
    tail = sub(s, -96)
  end
  local dm = h:streamInfo():dynamicMetadata()
  for _, k in ipairs({ "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens" }) do
    if found[k] ~= nil then dm:set(NS, k, found[k]) end
  end
end

return M
