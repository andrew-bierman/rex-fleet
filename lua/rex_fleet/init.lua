-- rex-fleet: Amber Lua 5.1 shim for the `fleet` CLI binary.
-- `fleet` is a standalone Rust CLI; this module provides the `setup(opts, ctx)`
-- entrypoint expected by Amber without performing I/O, network calls, or
-- self-location probes at load time.

local M = {}

local state = {
  bin = "fleet",
}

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
  if not bin and ctx and type(ctx.prefix) == "string" and ctx.prefix ~= "" then
    bin = ctx.prefix .. "/bin/fleet"
  end
  state.bin = bin or "fleet"

  return M
end

return M
