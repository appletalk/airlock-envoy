-- Unit tests for install/anthropic-intercept.lua: run with `luajit test/anthropic-intercept-check.lua`
-- from the repo root. The bodies are the interception spike's (lab-tested), plus the modes.
local T = dofile("install/anthropic-intercept.lua")
local fails, n = 0, 0
local function ok(c, name) n = n + 1; if c then print("ok   " .. name) else print("FAIL " .. name); fails = fails + 1 end end

-- ---- the body walk ----------------------------------------------------------------------------
local function why(b) local okp, ctx = pcall(T.check_body, b); if not okp then return "unreadable" end return ctx.why or "pass", ctx end

local refused = {
  { "server-web-tool", '{"model":"m","tools":[{"name":"Read","input_schema":{}},{"type":"web_search_20250305","name":"w"}],"messages":[]}' },
  { "server-web-tool", '{"model":"m","tools":[{"type":"web_fetch_20250910","name":"w"}],"messages":[]}' },
  { "server-web-tool", '{"model":"m","tools":[{"\\u0074ype":"web_search_20250305","name":"w"}],"messages":[]}' },
  { "server-web-tool", '{"model":"m","tools":[{"type":"web\\u005fsearch_20250305","name":"w"}],"messages":[]}' },
  { "server-web-tool", '{"model":"m","tools":[{"type":"web_fetch_20250910","name":"w"}],"tools":[],"messages":[]}' },
  { "server-web-tool", '{"model":"m","tools":[],"tools":[{"type":"web_fetch_20260318","name":"w"}],"messages":[]}' },
  { "server-web-tool", '{"model":"m","tools":[{"type":"web_search","name":"w"}],"messages":[]}' },
  { "server-web-tool", '{"requests":[{"custom_id":"a","params":{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}],"messages":[]}}]}' },
  { "mcp", '{"model":"m","mcp_servers":[{"type":"url","url":"https://example.org/sse","name":"x"}],"messages":[]}' },
  { "mcp", '{"model":"m","tools":[{"type":"mcp_toolset","mcp_server_name":"x"}],"messages":[]}' },
  { "mcp", '{"model":"m","mcp_servers":[{"name":"x"}],"messages":[]}' },
  { "url-source", '{"model":"m","messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://example.org/a.pdf"}}]}]}' },
  { "agent-toolset", '{"name":"a","model":"m","tools":[{"type":"agent_toolset_20260401","configs":[{"type":"web_search","enabled":true}]}]}' },
  { "remote-resource", '{"agent":"a","resources":[{"type":"github_repository","url":"https://example.org/o/r"}]}' },
  { "sandbox-egress", '{"name":"e","config":{"type":"cloud","networking":{"type":"unrestricted"}}}' },
  { "sandbox-egress", '{"name":"e","config":{"type":"cloud","packages":{"pip":["x"]}}}' },
}
for _, c in ipairs(refused) do
  local w = why(c[2])
  ok(w == c[1], "refused as " .. c[1] .. ": " .. c[2]:sub(1, 70) .. (w ~= c[1] and (" (got " .. w .. ")") or ""))
end
-- spelling games on the reach-out keys and types
ok(why('{"model":"m","MCP_Servers":[{"name":"x"}]}') == "mcp", "MCP_Servers (any case) refused as mcp")
ok(why('{"model":"m","tools":[{"type":"web_fetch_x_result","name":"w"}]}') == "pass", "a made-up type with _result passes as a result (no tool the API knows; nothing reaches out)")
ok(why('{"model":"m","tools":[{"type":"web_fetch_20990101","name":"w"}]}') == "server-web-tool", "a future-dated web tool type: a web tool")
ok(why('{"model":"m","messages":[{"role":"assistant","content":[{"type":"web_fetch_tool_result","tool_use_id":"t","content":{}}]}]}') == "pass", "a *_tool_result passes")
-- the decoder: 1, 2 and 3 byte characters
ok(T.read_string('"a\\u00e9b"', 1) == "a\195\169b", "\\u00e9 decodes to two bytes")
ok(T.read_string('"\\u20ac"', 1) == "\226\130\172", "\\u20ac decodes to three bytes")
ok(T.read_string('"\\u0074ype"', 1) == "type", "\\u0074 decodes to one byte")
for _, b in ipairs({
  '{"model":"m","messages":[{"role":"assistant","content":[{"type":"web_search_tool_result","tool_use_id":"x","content":[]}]}],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"type":{"type":"string"}}}}]}',
  '{"model":"m","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"x","input":{"type":"url","networking":"on"}}]}]}',
  '{"name":"e","config":{"type":"cloud","networking":{"type":"limited"}}}',
  '{"model":"m","messages":[{"role":"user","content":[{"type":"web_fetch_tool_result","tool_use_id":"t","content":{}}]}]}',
  ' {"model":"m","n":-1.5e+3,"a":[true,false,null,{}],"s":"\\"type\\":\\"web_search\\" \\u00e9"}\n',
}) do
  local w = why(b)
  ok(w == "pass", "passes: " .. b:sub(1, 70) .. (w ~= "pass" and (" (got " .. w .. ")") or ""))
end
for _, b in ipairs({ "not json", "[1,2]", '{"model":"m"} {"tools":[]}', '{"model":"m",', "",
                     '{"a":' .. string.rep("[", 300) .. string.rep("]", 300) .. '}' }) do
  ok(why(b) == "unreadable", "unreadable: " .. b:sub(1, 40))
end
-- the value cap: just under passes, just over is unreadable
do
  local save = T.MAX_VALUES
  T.MAX_VALUES = 1000
  -- the object, its key, the array and the numbers: 1 + 1 + 1 + 997 = 1000
  ok(why('{"a":[' .. string.rep("0,", 996) .. '0]}') == "pass", "a body at the value cap passes")
  ok(why('{"a":[' .. string.rep("0,", 997) .. '0]}') == "unreadable", "a body over the value cap is unreadable")
  T.MAX_VALUES = save
end
do
  local _, ctx = why('{"model":"m","tools":[{"name":"Read"},{"type":"bash_20250124","name":"b"},{"type":"text_editor_20250728","name":"e"}]}')
  ok(ctx.count == 3 and ctx.types[1] == "bash_20250124" and ctx.types[2] == "text_editor_20250728", "the top-level tools counted, their types kept")
end

-- web search and fetch results and errors in the conversation are not tools
for _, ty in ipairs({ "web_search_tool_result", "web_search_result", "web_search_result_location", "web_fetch_result",
                      "web_fetch_tool_result", "web_search_tool_result_error", "web_fetch_tool_error" }) do
  ok(why('{"messages":[{"content":[{"type":"' .. ty .. '","x":1}]}]}') == "pass", ty .. " in the conversation passes")
end
-- what the walk validates: commas, colons, escapes in what it decodes
for _, b in ipairs({ '{"a":1 "b":2}', '{"a" 1}', '{"a":[1 2]}', '{"\\u00zz":1}', '{"type":"\\u12"}' }) do
  ok(why(b) == "unreadable", "malformed, refused: " .. b)
end
ok(why('{"tools":[{"type":"  web_search_20250305\\t "}]}') == "server-web-tool", "a web tool type padded with spaces and a tab: a web tool")
ok(why('{"model":"m","tools":[{"type":" WEB_SEARCH_20260318 ","name":"w"}],"messages":[]}') == "server-web-tool", "a padded type in capitals: a web tool")
ok(why('{"x":{"type":"web_search' .. string.rep(" ", 200) .. '_tool_result"}}') == "server-web-tool", "a long value only ending in _tool_result: still a web tool")
ok(why('{"source":{"type":"url' .. string.rep(" ", 100) .. 'x"}}') == "pass", "a long type under source that merely starts with url: not a URL source")
ok(why('{"source":{"type":" URL  "}}') == "url-source", "a padded url under source, in capitals: a URL source")
ok(why('{"networking":{"type":"limited  "}}') == "pass", "limited with trailing spaces: still limited")
ok(why('{"networking":{"type":"limited' .. string.rep("x", 100) .. '"}}') == "sandbox-egress", "a long networking type: not limited")
ok(why('{"model":"m","tools":[{"type":"WEB_SEARCH_20260318","name":"w"}],"messages":[]}') == "server-web-tool", "a web tool type in capitals: a web tool")
-- the decoding bounds, the model and stream for the log
ok(why('{"' .. string.rep("a", 200) .. '":1,"model":"m"}') == "pass", "a long key: skipped, not decoded")
ok(why('{"model":"m","tools":[{"type":"web_search_' .. string.rep("x", 600) .. '","name":"w"}]}') == "server-web-tool", "a long web tool type: a web tool")
ok(why('{"messages":[{"content":[{"type":"tool_use","input":{"type":"' .. string.rep("Refactor the layer. ", 200) .. '"}}]}]}') == "pass", "a model-written tool input with a long type: passes")
do
  local _, ctx = why('{"model":"claude-opus-5-5","stream":true,"messages":[]}')
  ok(ctx.model == "claude-opus-5-5" and ctx.stream == true, "model and stream read at the top level")
  _, ctx = why('{"model":"a b\\"c","stream":false}')
  ok(ctx.model == "other" and ctx.stream == false, "a model name with odd characters logged as other")
  _, ctx = why('{"x":{"model":"inner"},"messages":[]}')
  ok(ctx.model == nil, "a nested model is not the request's")
end
-- a fully escaped key at the length limit is still read; a URL source in an array is still a source
local esc = function(k) return (k:gsub(".", function(c) return string.format("\\u%04x", c:byte()) end)) end
ok(#esc("mcp_servers") == 66 and why('{"' .. esc("mcp_servers") .. '":[{"name":"x"}]}') == "mcp", "mcp_servers fully escaped (66 bytes) refused as mcp")
ok(why('{"' .. esc("source") .. '":{"' .. esc("type") .. '":"url"}}') == "url-source", "source and type fully escaped: url-source")
ok(why('{"model":"m","messages":[{"content":[{"type":"document","source":[{"type":"url","url":"https://example.org/a"}]}]}]}') == "url-source", "a URL source inside an array: url-source")
-- the escaping budget: past it, unreadable; a real-looking body with escapes in values passes
do
  local keys = {}
  for k = 1, 9000 do keys[k] = '"' .. esc("k" .. k % 10) .. '":1' end
  ok(why("{" .. table.concat(keys, ",") .. "}") == "unreadable", "over 16384 escapes decoded in keys: unreadable")
  local msgs = {}
  for k = 1, 2000 do msgs[k] = '{"role":"user","content":"line\\n\\t\\"quoted\\" \\u00e9 ' .. k .. '"}' end
  ok(why('{"model":"m","messages":[' .. table.concat(msgs, ",") .. ']}') == "pass", "escapes in 2000 message values cost nothing against the budget")
end
-- strings full of backslashes and quotes, made valid by escaping, never hide what follows them
do
  math.randomseed(7)
  local bad = 0
  for _ = 1, 2000 do
    local parts = {}
    for p = 1, math.random(1, 6) do
      local r = math.random()
      parts[p] = r < 0.3 and string.rep("\\", math.random(1, 200)) or r < 0.5 and '"' or r < 0.6 and '\\"' or "ab"
    end
    local v = table.concat(parts):gsub("\\", "\\\\"):gsub('"', '\\"')
    if why('{"a":"' .. v .. '","b":["' .. v .. '"],"tools":[{"type":"web_search_20250305","name":"w"}]}') ~= "server-web-tool" then bad = bad + 1 end
  end
  ok(bad == 0, "2000 strings of backslash runs and quotes: every body read, the tool after them found (" .. bad .. " misread)")
end
-- worst-case work at the size limit, with the compiler off as in Envoy. The documented figure
-- (0.8 s) is this host's; a slower one (a CI runner) sets CPU_LIMIT=<seconds>.
LIMIT = tonumber(os.getenv("CPU_LIMIT") or "0.8")
do
  if jit then jit.off() end
  local function timed(body)
    local t = os.clock(); pcall(T.check_body, body); return os.clock() - t
  end
  local unit = '{"type":"a"},'
  local objs = '{"a":[' .. string.rep(unit, math.floor((T.MAX_BODY - 16) / #unit)) .. '0]}'
  local esc = '{"' .. string.rep("\\u0041", math.floor((T.MAX_BODY - 16) / 6)) .. '":1}'
  local quotes = '{"m":"' .. string.rep('\\"', math.floor((T.MAX_BODY - 16) / 2)) .. '"}'
  local runs = '{"m":"' .. string.rep(string.rep("\\", 62) .. 'a\\"', math.floor((T.MAX_BODY - 16) / 66)) .. '"}'
  -- a conversation whose tool result holds a JSON text: escaped quotes all through it
  local inner = string.rep('{\\"id\\":\\"x\\",\\"v\\":[1,2,3],\\"s\\":\\"text\\"},', 20000)
  local results = {}
  for k = 1, 20 do results[k] = '{"type":"tool_result","tool_use_id":"t' .. k .. '","content":"[' .. inner .. '0]"}' end
  local convo = '{"model":"m","messages":[{"role":"user","content":[' .. table.concat(results, ",") .. ']}]}'
  for _, c in ipairs({ { "16 MiB of small objects (the value cap stops it)", objs }, { "a 16 MiB escaped key (not decoded)", esc },
                       { "a 16 MiB string of escaped quotes", quotes }, { "16 MiB of backslash runs and escaped quotes", runs },
                       { string.format("a %.0f MiB conversation with JSON in its tool results", #convo / 1048576), convo },
                       { "16 MiB of repeated type keys", '{"x":{' .. string.rep('"type":"a",', math.floor((T.MAX_BODY - 32) / 11)) .. '"z":0}}' },
                       { "16 MiB of tools with types", '{"tools":[' .. string.rep('{"type":"a"},', math.floor((T.MAX_BODY - 32) / 13)) .. '0]}' },
                       { "16 MiB of space-padded type values", '{"x":{' .. string.rep('"type":"a' .. string.rep(" ", 120) .. 'b",', math.floor((T.MAX_BODY - 32) / 133)) .. '"z":0}}' },
                       { "16 MiB of type values with trailing spaces", '{"x":{' .. string.rep('"type":"a' .. string.rep(" ", 126) .. '",', math.floor((T.MAX_BODY - 32) / 138)) .. '"z":0}}' },
                       { "16 MiB of type values all spaces but one", '{"x":{' .. string.rep('"type":"' .. string.rep(" ", 126) .. 'a",', math.floor((T.MAX_BODY - 32) / 138)) .. '"z":0}}' },
                       { "16 MiB of space-led type values, some ending in an escape", '{"x":{' .. string.rep('"type":"' .. string.rep(" ", 100) .. 'a",', 9000) .. string.rep('"type":"' .. string.rep(" ", 100) .. 'a\\t",', 1000) .. string.rep('"type":"' .. string.rep(" ", 100) .. 'a",', math.floor((T.MAX_BODY - 32) / 112) - 10000) .. '"z":0}}' },
                       { "16 MiB of repeated model keys", '{' .. string.rep('"model":"a",', math.floor((T.MAX_BODY - 32) / 12)) .. '"z":0}' } }) do
    local t = timed(c[2])
    ok(t < LIMIT, string.format("%s: %.2f s (under %.1f s)", c[1], t, LIMIT))
  end
end

-- ---- paths ------------------------------------------------------------------------------------
local A, P = "api.anthropic.com", "platform.claude.com"
for _, c in ipairs({
  { true,  A, "POST", "/v1/messages?beta=true" },
  { true,  A, "POST", "/v1/messages/count_tokens" },
  { true,  A, "POST", "/v1/code/sessions/cse_017abc/worker/events" },
  { true,  A, "GET",  "/v1/sessions/sess_01x" },
  { true,  A, "GET",  "/api/eval/sdk-abc123" },
  { true,  A, "GET",  "/api/claude_cli/bootstrap" },
  { true,  P, "POST", "/v1/oauth/token" },
  { true,  P, "POST", "/v1/oauth/token/revoke" },
  { true,  A, "POST", "/v1/code/sessions" },
  { true,  A, "POST", "/v1/code/sessions/cse_017abc/worker/events/delivery" },
  { true,  A, "GET",  "/v1/code/sessions/cse_017abc/worker/events/stream" },
  { true,  A, "POST", "/v1/code/sessions/cse_017abc/client/presence" },
  { true,  A, "POST", "/v1/sessions/session_017abc/unarchive" },
  { true,  A, "GET",  "/api/oauth/usage" },
  { false, A, "GET",  "/v1/sessions" },
  { false, A, "GET",  "/v1/sessions?limit=50" },
  { false, A, "GET",  "/v1/code/sessions" },
  { false, A, "POST", "/v1/code/sessions/cse_017abc/worker/events/delivery/x" },
  { false, A, "GET",  "/api/frame/contract/latest" },
  { false, A, "GET",  "/v1/messages" },
  { false, A, "POST", "/v1/sessions" },
  { false, A, "POST", "/v1/agents" },
  { false, A, "POST", "/v1/environments/x" },
  { false, A, "GET",  "/api/web/domain_info?domain=example.org" },
  { false, A, "POST", "/v1/messages/../../v1/agents" },
  { false, A, "POST", "/v1/code/sessions/a/b/c/d" },
  { false, P, "GET",  "/v1/organizations" },
  { false, P, "POST", "/v1/messages" },
  { false, "example.org", "POST", "/v1/messages" },
}) do
  ok(T.path_known(c[2], c[3], c[4]) == c[1], (c[1] and "known: " or "unknown: ") .. c[2] .. " " .. c[3] .. " " .. c[4])
end

-- ---- modes --------------------------------------------------------------------------------------
ok(T.decide("unknown-path", { paths = "log", content = "enforce" }) == "warn", "paths log: an unknown path warns")
ok(T.decide("unknown-path", { paths = "enforce", content = "off" }) == "refuse", "paths enforce: refused")
ok(T.decide("unknown-path", { paths = "off", content = "enforce" }) == nil, "paths off: nothing")
ok(T.decide("mcp", { paths = "enforce", content = "log" }) == "warn", "content log: a reach-out warns")
ok(T.decide("check-error", { paths = "off", content = "off" }) == "refuse", "a check error refuses whatever the modes")
ok(T.decide("no-such-rule", { paths = "off", content = "off" }) == "refuse", "an unknown rule name refuses")
ok(T.refusal_body("mcp"):find('"type":"invalid_request_error"', 1, true) ~= nil, "a refusal is invalid_request_error")
local aw = { ["server-web-tool"] = true, ["domain-check"] = true, ["unreadable-body"] = true, ["unknown-path"] = true }
ok(T.decide("server-web-tool", { paths = "log", content = "enforce", allow = aw }) == "warn", "allow: a named reach-out rule warns under content enforce")
ok(T.decide("mcp", { paths = "log", content = "enforce", allow = aw }) == "refuse", "allow: a rule not named still refuses")
ok(T.decide("unreadable-body", { paths = "log", content = "enforce", allow = aw }) == "refuse", "allow: a body rule can't be allowed")
ok(T.decide("unknown-path", { paths = "enforce", content = "enforce", allow = aw }) == "refuse", "allow: a paths rule can't be allowed")
ok(T.decide("check-error", { paths = "off", content = "enforce", allow = { ["check-error"] = true } }) == "refuse", "allow: a check error still refuses")

-- ---- the logged path: no query, session ids masked ------------------------------------------
ok(T.mask_path("/v1/code/sessions/cse_01AbCdEfGhIjKlMnOpQrStUv/worker/events?x=1") == "/v1/code/sessions/cse_MASKED/worker/events", "mask: a Remote Control session id and the query")
ok(T.mask_path("/v1/sessions/session_01AbCdEfGhIjKlMnOpQrStUv/unarchive") == "/v1/sessions/session_MASKED/unarchive", "mask: a session_ id")
ok(T.mask_path("/v1/messages/count_tokens") == "/v1/messages/count_tokens", "mask: an ordinary path unchanged")
ok(T.mask_path("/x/cse_short/session_id") == "/x/cse_short/session_id", "mask: short words after cse_ or session_ unchanged")
ok(T.mask_path(nil) == "", "mask: no path")
ok(T.mask_path("/v1/code/sessions/cse_01AbCd-EfGh_IjKlMnOpQr-StUv/worker") == "/v1/code/sessions/cse_MASKED/worker", "mask: an id with - and _ in it, by position")
ok(T.mask_path("/v1/sessions/0123456789abcdef/archive") == "/v1/sessions/MASKED/archive", "mask: an id with no kind prefix, by position")
ok(T.mask_path("/x/CSE_01AbCdEfGhIjKlMnOpQrStUv-rest/y") == "/x/cse_MASKED/y", "mask: another case, a suffix after - kept nowhere")
ok(T.mask_path("/v1/code/sessions") == "/v1/code/sessions", "mask: the collection itself unchanged")

-- ---- the filter, with a fake handle ------------------------------------------------------------
local function handle(o)
  local resp, dm = nil, {}
  local h = {}
  local hdr = { [":method"] = o.method or "POST", [":path"] = o.path or "/v1/messages", ["content-encoding"] = o.enc }
  function h:headers() return { get = function(_, k) return hdr[k] end } end
  function h:metadata()
    local m = { host = o.host or A, paths = o.paths, content = o.content, allow = o.allow, maskonly = o.maskonly, usage = "yes" }
    return { get = function(_, k) return m[k] end }
  end
  function h:body()
    if o.throw then error("boom") end
    if not o.body then return nil end
    return { length = function() return #o.body end, getBytes = function(_, a, l) return o.body:sub(a + 1, a + l) end }
  end
  function h:streamInfo() return { dynamicMetadata = function() return { set = function(_, ns, k, v) dm[ns .. ":" .. k] = v end } end } end
  function h:respond(hd, b) resp = { status = hd[":status"], body = b, marker = hd["x-airlock-envoy"] } end
  envoy_on_request(h)
  return resp, dm
end
local web = '{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}],"messages":[]}'
local r, dm = handle({ body = web, paths = "log", content = "enforce" })
ok(r and r.status == "400" and r.marker == "refused" and dm["airlock.intercept:refused"] == "server-web-tool"
   and dm["airlock.intercept:refused_type"] == "web_search_20250305", "content enforce: a web tool refused with 400, the rule and type logged")
r, dm = handle({ body = web, paths = "log", content = "log" })
ok(r == nil and dm["airlock.intercept:would_refuse"] == "server-web-tool", "content log: passes, would_refuse says why")
r, dm = handle({ body = web, paths = "log", content = "enforce", allow = "server-web-tool,domain-check" })
ok(r == nil and dm["airlock.intercept:would_refuse"] == "server-web-tool", "allow server-web-tool: passes, would_refuse says so")
local mcpb = '{"model":"m","mcp_servers":[{"type":"url","url":"https://x.example","name":"x"}],"messages":[]}'
-- an allowed rule hides nothing after it (or before it): every rule tripped is decided
local both1 = '{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}],"mcp_servers":[{"type":"url","url":"https://x.example","name":"x"}],"messages":[]}'
local both2 = '{"model":"m","mcp_servers":[{"type":"url","url":"https://x.example","name":"x"}],"tools":[{"type":"web_search_20250305","name":"w"}],"messages":[]}'
local both3 = '{"model":"m","tools":[{"type":"web_fetch_20250910","name":"f"}],"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x.example/a.pdf"}}]}]}'
for i, b in ipairs({ both1, both2, both3 }) do
  local rr, dd = handle({ body = b, paths = "log", content = "enforce", allow = "server-web-tool,domain-check" })
  ok(rr and rr.status == "400" and (dd["airlock.intercept:refused"] == "mcp" or dd["airlock.intercept:refused"] == "url-source"),
     "allow server-web-tool: a forbidden rule in the same body still refuses (case " .. i .. ")")
end
-- one type value tripping two rules: by its name and by its place (networking)
for _, nb in ipairs({ '{"model":"m","tools":[{"type":"web_search_20250305","name":"w"}],"environment":{"networking":{"type":"web_search_x"}},"messages":[]}',
                      '{"model":"m","config":{"networking":{"type":"mcp_unrestricted"}},"messages":[]}' }) do
  local r2, d2 = handle({ body = nb, paths = "log", content = "enforce", allow = "server-web-tool,mcp,domain-check" })
  ok(r2 and r2.status == "400" and d2["airlock.intercept:refused"] == "sandbox-egress", "allow: a type tripping a named and a scoped rule still refuses on the scoped one")
end
local rr, dd = handle({ body = both1, paths = "log", content = "log" })
ok(rr == nil and dd["airlock.intercept:would_refuse"] == "server-web-tool,mcp", "content log: every rule tripped is named")
r, dm = handle({ body = mcpb, paths = "log", content = "enforce", allow = "server-web-tool,domain-check" })
ok(r and r.status == "400" and dm["airlock.intercept:refused"] == "mcp", "allow server-web-tool: an MCP server still refused")
r, dm = handle({ path = "/v1/code/sessions/cse_01AbCdEfGhIjKlMnOpQrStUv/worker?q=1", body = '{"model":"m"}', paths = "log", content = "enforce" })
ok(dm["airlock.intercept:path"] == "/v1/code/sessions/cse_MASKED/worker", "the filter logs the masked path")
r, dm = handle({ path = "/v1/code/sessions/cse_01AbCdEfGhIjKlMnOpQrStUv/x", body = web, paths = "enforce", content = "enforce", maskonly = "yes" })
ok(r == nil and dm["airlock.intercept:path"] == "/v1/code/sessions/cse_MASKED/x" and dm["airlock.intercept:refused"] == nil, "maskonly (a route Envoy answers itself): the path masked, nothing checked")
r, dm = handle({ body = web, paths = "log", content = "off" })
ok(r == nil and dm["airlock.intercept:would_refuse"] == nil, "content off: passes, nothing said")
r, dm = handle({ path = "/v1/agents", body = '{"model":"m"}', paths = "log", content = "enforce" })
ok(r == nil and dm["airlock.intercept:would_refuse"] == "unknown-path", "paths log: an unknown path passes, would_refuse says so")
r, dm = handle({ path = "/v1/agents", body = '{"model":"m"}', paths = "enforce", content = "enforce" })
ok(r and r.status == "400" and dm["airlock.intercept:refused"] == "unknown-path", "paths enforce: an unknown path refused")
r, dm = handle({ path = "/v1/agents", body = web, paths = "log", content = "log" })
ok(r == nil and dm["airlock.intercept:would_refuse"] == "unknown-path,server-web-tool", "both on log: both warnings")
r, dm = handle({ body = '{"model":"m"}', throw = true, paths = "off", content = "off" })
ok(r == nil, "content off: the body isn't read (no error from it)")
r, dm = handle({ body = '{"model":"m"}', throw = true, paths = "log", content = "enforce" })
ok(r and r.status == "400" and dm["airlock.intercept:refused"] == "check-error", "an error in the check refuses (fail closed)")
r, dm = handle({ body = '{"model":"m"}', throw = true, paths = "log", content = "log" })
ok(r and dm["airlock.intercept:refused"] == "check-error", "an error refuses even with content on log")
for _, e in ipairs({ "gzip", "br", "deflate", "zstd", "Identity, gzip" }) do
  r, dm = handle({ body = "x", enc = e })
  ok(r and dm["airlock.intercept:refused"] == "encoded-body", "a body with content-encoding " .. e .. " refused")
end
r, dm = handle({ body = "not json" })
ok(r and dm["airlock.intercept:refused"] == "unreadable-body", "an unreadable body refused")
r, dm = handle({ method = "GET", path = "/api/hello", body = '{"a":1}' })
ok(r and dm["airlock.intercept:refused"] == "body-on-read", "a body on GET refused")
for _, m in ipairs({ "HEAD", "OPTIONS" }) do
  r, dm = handle({ method = m, path = "/api/hello", body = '{"a":1}', paths = "log" })
  ok(r and dm["airlock.intercept:refused"] == "body-on-read", "a body on " .. m .. " refused")
end
r, dm = handle({ method = "GET", path = "/API/Web/Domain_Info?domain=example.org", paths = "log" })
ok(r and dm["airlock.intercept:refused"] == "domain-check", "the domain check in another case refused")
r, dm = handle({ method = "GET", path = "/api/web/domain_info?domain=example.org", paths = "log" })
ok(r and dm["airlock.intercept:refused"] == "domain-check" and dm["airlock.intercept:query_keys"] == "domain", "the web domain check refused, its query key logged")
local rc = '{"events":[{"type":"system","subtype":"init","mcp_servers":[],"tools":["mcp__x__y"]}]}'
r, dm = handle({ path = "/v1/code/sessions/cse_017abc/worker/events", body = rc })
ok(r == nil and dm["airlock.intercept:exempt"] == "remote-control-events:mcp", "Remote Control's event upload: exempt, marked")
r, dm = handle({ path = "/v1/code/sessions/cse_017abc/worker/events/x", body = rc, paths = "log" })
ok(r and dm["airlock.intercept:refused"] == "mcp", "the same body on a look-alike path refused")
r, dm = handle({ path = "/v1/code/sessions/cse_017abc/worker/events", body = "not json" })
ok(r and dm["airlock.intercept:refused"] == "unreadable-body", "an unreadable event upload still refused")
r, dm = handle({ body = '{"model":"m","tools":[{"name":"Read"},{"type":"bash_20250124","name":"b"},{"type":"Evil Type!","name":"x"}]}' })
ok(r == nil and dm["airlock.intercept:tool_count"] == 3 and dm["airlock.intercept:typed_tools"] == "bash_20250124,other", "tool count and plain-name types logged")
r, dm = handle({ path = "/v1/messages?beta=true&x%22=1", body = '{"model":"m"}' })
ok(r == nil and dm["airlock.intercept:query_keys"] == "beta&other", "query keys plain names only")
r, dm = handle({ host = P, path = "/v1/oauth/token", body = "grant_type=refresh_token&refresh_token=SECRET", content = "off", paths = "enforce" })
ok(r == nil and dm["airlock.intercept:would_refuse"] == nil, "platform: the token refresh passes, its body unread (content off)")

do
  local save = T.MAX_BODY
  T.MAX_BODY = 100
  r, dm = handle({ body = '{"model":"' .. string.rep("m", 120) .. '"}' })
  ok(r and dm["airlock.intercept:refused"] == "too-large", "a body over MAX_BODY refused")
  T.MAX_BODY = save
end
-- the 64-byte look: a result name or "limited" counts only when it is the whole value
ok(why('{"x":{"type":"web_search_result' .. string.rep("x", 70) .. '"}}') == "server-web-tool", "web_search_result followed by more than 64 bytes: a web tool")
ok(why('{"networking":{"type":"limited' .. string.rep(" ", 60) .. 'x"}}') == "sandbox-egress", "limited followed by more: not limited")
ok(why('{"x":{"type":"web_search_res"}}') == "server-web-tool", "web_search_res (not _result): a web tool")
-- Remote Control's exemption is that one path, not any path ending like it
do
  local rc = '{"events":[{"type":"system","mcp_servers":[]}]}'
  local function at(path) local r, dm = handle({ path = path, body = rc, paths = "log" }); return r, dm end
  local r1 = at("/v1/code/sessions/cse_1/worker/events")
  local r2 = at("/v1/agents/x/worker/events")
  ok(r1 == nil and r2 ~= nil, "the exemption: /v1/code/sessions/<id>/worker/events only")
end
-- a route without the check's settings: everything enforced (fail closed)
do
  local resp
  local h = {}
  local hdr = { [":method"] = "POST", [":path"] = "/v1/agents" }
  function h:headers() return { get = function(_, k) return hdr[k] end } end
  function h:metadata() return { get = function() return nil end } end
  function h:body() local b = '{"model":"m"}'; return { length = function() return #b end, getBytes = function() return b end } end
  function h:streamInfo() return { dynamicMetadata = function() return { set = function() end } end } end
  function h:respond(hd) resp = hd[":status"] end
  envoy_on_request(h)
  ok(resp == "400", "no route settings: an unlisted path refused (missing levers read as enforce)")
end
-- the metadata can't be written: the request is refused all the same, and the answer goes out
do
  local resp
  local h = {}
  local hdr = { [":method"] = "POST", [":path"] = "/v1/messages" }
  function h:headers() return { get = function(_, k) return hdr[k] end } end
  function h:metadata() local m = { host = A, paths = "log", content = "enforce" }; return { get = function(_, k) return m[k] end } end
  function h:body() local b = '{"model":"m"}'; return { length = function() return #b end, getBytes = function() return b end } end
  function h:streamInfo() return { dynamicMetadata = function() return { set = function() error("no metadata") end } end } end
  function h:respond(hd) resp = hd[":status"] end
  envoy_on_request(h)
  ok(resp == "400", "metadata that can't be written: refused (check-error), the answer still sent")
end

-- nothing of a body stays on the Lua heap once its check is over: refused, malformed or passed
do
  local n = 16 * 1048576
  local make = {
    { "not an object", function() return "[" .. string.rep("x", n) .. "]" end },
    { "a BOM first", function() return "\239\187\191{" .. string.rep("x", n) .. "}" end },
    { "malformed", function() return '{"a":"' .. string.rep("x", n) .. '" "b":1}' end },
    { "valid", function() return '{"a":"' .. string.rep("x", n) .. '"}' end },
  }
  for _, c in ipairs(make) do
    collectgarbage("collect"); collectgarbage("collect")
    local base = collectgarbage("count")
    do local body = c[2](); pcall(T.check_body, body) end
    collectgarbage("collect"); collectgarbage("collect")
    local kb = collectgarbage("count") - base
    ok(kb < 8192, string.format("after a 16 MiB body (%s): %.0f KiB left on the heap (LuaJIT keeps a few MiB of its own; a kept copy would be 16)", c[1], kb))
  end
end

-- the filter collects after a large body: what the check made is gone when it returns
do
  -- escapes in it, so the masked copy is a string of its own (one without any is the same string)
  local body = '{"model":"m","messages":[{"role":"user","content":"' .. string.rep("ab\\n", 3584 * 1024) .. '"}]}'
  local h = {}
  local hdr = { [":method"] = "POST", [":path"] = "/v1/messages" }
  function h:headers() return { get = function(_, k) return hdr[k] end } end
  function h:metadata() local m = { host = A, paths = "log", content = "enforce" }; return { get = function(_, k) return m[k] end } end
  function h:body() return { length = function() return #body end, getBytes = function() return body end } end
  function h:streamInfo() return { dynamicMetadata = function() return { set = function() end } end } end
  function h:respond() end
  collectgarbage("collect"); collectgarbage("collect")
  local base = collectgarbage("count")
  collectgarbage("stop")   -- nothing collects here but the filter itself
  envoy_on_request(h)
  local kb = collectgarbage("count") - base
  collectgarbage("restart")
  ok(kb < 12288, string.format("a 14 MiB request through the filter: %.0f KiB left after it (without its collection, the copies stay: tens of MiB)", kb))
end

-- ---- usage --------------------------------------------------------------------------------------
local found = T.scan_usage({ 'data: {"usage":{"input_tokens":12,"cache_read_inp', 'ut_tokens":7}}\n',
  'data: {"text":"\\"output_tokens\\": 999"}\n', 'data: {"usage":{"output_tokens":34}}\n' }, {})
ok(found.input_tokens == 12 and found.cache_read_input_tokens == 7 and found.output_tokens == 34, "usage across chunk edges, not fooled by model text")

print(fails .. " failed of " .. n)
os.exit(fails == 0 and 0 or 1)
