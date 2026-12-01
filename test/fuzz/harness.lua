-- Fuzz harness for install/anthropic-intercept.lua's body walk (test/fuzz/run.py drives it).
-- Reads framed bodies on stdin ("<length>\n<bytes>"), answers one line each:
--   "ok <rule>,<rule>,..."   the rules the walk tripped (empty: none)
--   "err <message>"          the walk refused the body as unreadable (fails closed)
-- and the time it took, in microseconds, as the last word.
local T = dofile("install/anthropic-intercept.lua")
local clock = os.clock
io.stdout:setvbuf("line")
while true do
  local hdr = io.read("*l")
  if not hdr then break end
  local n = tonumber(hdr)
  local body = n > 0 and io.read(n) or ""
  local t0 = clock()
  local okp, ctx = pcall(T.check_body, body)
  local us = math.floor((clock() - t0) * 1e6)
  if okp then
    local names = {}
    for _, t in ipairs(ctx.trips) do names[#names + 1] = t[1] end
    io.write("ok ", table.concat(names, ","), " ", us, "\n")
  else
    io.write("err ", (tostring(ctx):gsub("%s", "_")), " ", us, "\n")
  end
end
