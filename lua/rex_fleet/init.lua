-- rex-fleet: Amber Lua 5.1 shim for the `fleet` CLI binary.
-- `fleet` is a standalone Rust CLI; this module provides the `setup(opts, ctx)`
-- entrypoint expected by Amber. Loading it does nothing; setup only checks whether
-- Amber's build left a `fleet` binary.

local M = {}

local state = {
  bin = "fleet",
}

-- Amber gives setup the plugin's checkout (`<plugins>/<owner>/<repo>`) but not the
-- `<plugins>/.amber` prefix its build steps install into. A local `dir` plugin has no
-- such prefix, so the path only counts when the binary is there.
local function amber_bin(dir)
  local plugins = type(dir) == "string" and dir:match("^(.*)/[^/]+/[^/]+/?$")
  if not plugins then
    return nil
  end
  local path = plugins .. "/.amber/bin/fleet"
  local file = io.open(path, "rb")
  if not file then
    return nil
  end
  file:close()
  return path
end

function M.bin()
  return state.bin
end

function M.setup(opts, ctx)
  if opts ~= nil and type(opts) ~= "table" then
    error("rex-fleet: setup(opts, ctx) expects a table or nil for opts", 0)
  end
  if ctx ~= nil and type(ctx) ~= "table" then
    error("rex-fleet: setup(opts, ctx) expects a table or nil for ctx", 0)
  end

  local bin = opts and opts.bin
  if bin ~= nil and (type(bin) ~= "string" or bin == "") then
    error("rex-fleet: opts.bin must be a non-empty string", 0)
  end
  state.bin = bin or (ctx and amber_bin(ctx.dir)) or "fleet"

  return M
end

return M
