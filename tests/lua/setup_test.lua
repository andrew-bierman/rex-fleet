-- Unit tests for lua/rex_fleet/init.lua. Run from the repo root with
-- any Lua 5.1+: lua tests/lua/setup_test.lua SCRATCH_DIR
package.path = "./lua/?.lua;./lua/?/init.lua;" .. package.path

local count = 0

local function fresh()
  package.loaded["rex_fleet"] = nil
  return require("rex_fleet")
end

local function eq(got, want, what)
  count = count + 1
  if got ~= want then
    error(("%s: got %s, want %s"):format(what, tostring(got), tostring(want)), 2)
  end
end

local function rejects(want, ...)
  local fleet = fresh()
  local ok, err = pcall(fleet.setup, ...)
  eq(ok, false, "setup must reject " .. want)
  eq(tostring(err):find(want, 1, true) ~= nil, true, "message " .. tostring(err))
  eq(fleet.bin(), "fleet", "a rejected setup changes nothing")
end

local fleet = fresh()
eq(fleet.bin(), "fleet", "before setup")
eq(fleet.setup(), fleet, "setup returns the module")
eq(fleet.bin(), "fleet", "setup without arguments")

-- The scratch tree stands in for Amber's plugin directory: <plugins>/<owner>/<repo>.
local plugins = assert(arg[1], "usage: setup_test.lua SCRATCH_DIR") .. "/a b"
local dir = plugins .. "/andrew-bierman/rex-fleet"
fleet.setup({}, { dir = dir })
eq(fleet.bin(), "fleet", "no built binary: fall back to PATH")

assert(os.execute("mkdir -p '" .. plugins .. "/.amber/bin'"))
assert(io.open(plugins .. "/.amber/bin/fleet", "w")):close()
for _ = 1, 2 do
  fleet.setup({}, { dir = dir })
  eq(fleet.bin(), plugins .. "/.amber/bin/fleet", "Amber's built binary, idempotently")
end
fleet.setup({ bin = "/opt/fleet" }, { dir = dir })
eq(fleet.bin(), "/opt/fleet", "opts.bin wins")
fleet.setup({}, {})
eq(fleet.bin(), "fleet", "a later setup starts over")
for _, odd in ipairs({ "", "/", "rex-fleet", 42 }) do
  fleet.setup({}, { dir = odd })
  eq(fleet.bin(), "fleet", "unusable dir " .. tostring(odd))
end

rejects("table or nil for opts", "nope")
rejects("table or nil for ctx", {}, "nope")
rejects("opts.bin", { bin = 42 })
rejects("opts.bin", { bin = "" })

print(("ok %d checks (%s)"):format(count, _VERSION))
