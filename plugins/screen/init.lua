local M = {}

function M.setup(opts)
  opts = opts or {}
  local repo_root = opts.repo_root or ((os.getenv("HOME") or "") .. "/Developer/rex-stream")
  local p2p_bin = opts.p2p_bin or (repo_root .. "/bazel-bin/core/p2p/rex-p2p_/rex-p2p")

  local function assert_local_context(ctx)
    if ctx and ctx.server ~= nil then
      error("rex-stream: run this action on your local Rex server (not on a remote host) to avoid double-hopping video", 0)
    end
  end

  local function pick_host(explicit)
    if explicit and explicit ~= "" then return explicit end
    local res = rex.call("hosts.list") or {}
    local items = {}
    for _, h in ipairs(res.hosts or {}) do
      table.insert(items, { id = h.label, title = h.label, icon = "server", detail = (h.endpoints and h.endpoints[1]) or "" })
    end
    if #items == 0 then
      error("rex-stream: no Rex hosts configured", 0)
    end
    return rex.ui.pick{ title = "Screen Share (QUIC)", placeholder = "Choose a Mac", items = items }
  end

  local function launch_viewer(ctx, target, extra_args, label)
    local cmd = { p2p_bin, "screen" }
    for _, a in ipairs(extra_args or {}) do
      table.insert(cmd, a)
    end
    table.insert(cmd, target)
    local title = label or ("Screen: " .. target)
    local block_spec = {
      flavor = "com.superlogical.terminal.shell",
      label = title,
      options = {
        command = cmd,
        exit = { on_completion = true },
      },
    }
    if ctx and ctx.session_id then
      local res, err = rex.call("session.new_layer", {
        session_id = ctx.session_id,
        bounds = { 0.1, 0.08, 0.8, 0.78 },
        focus = true,
        layout = { block = block_spec },
      })
      if err == nil and res ~= nil then
        return { ok = true, host = target, layer_id = res.layer_id }
      end
    end
    local _, err = rex.session.new_window{
      window_label = title,
      focus = true,
      layout = rex.layout.block(block_spec),
    }
    if err ~= nil then error("rex-stream: " .. tostring(err), 0) end
    return { ok = true, host = target }
  end

  rex.action{
    name = "rex_stream_screen_native",
    title = "Screen Share: Native GPU Window (10-bit P3)…",
    description = "Open a 60 fps zero-copy Metal 10-bit Display P3 HEVC window over Go QUIC / Rex.",
    category = "Screen Share",
    keywords = "screen share native gpu metal hdr p3 10bit hevc quic remote desktop",
    args = { host = "string?", max_relay_mb = "number?" },
    run = function(ctx, args)
      assert_local_context(ctx)
      local target = pick_host(args.host)
      if not target then return end
      local extra = { "--native-window" }
      if args.max_relay_mb then
        table.insert(extra, "--max-relay-mb")
        table.insert(extra, tostring(args.max_relay_mb))
      end
      return launch_viewer(ctx, target, extra, "Screen (GPU): " .. target)
    end,
  }

  rex.action{
    name = "rex_stream_screen_connect",
    title = "Screen Share: Floating Rex Pane (Kitty)…",
    description = "Stream a remote Mac inside a floating Rex layer (works on Mac, iPhone, and iPad).",
    category = "Screen Share",
    keywords = "screen share vnc remote desktop hevc quic thunderbolt p2p mac float kitty",
    args = { host = "string?", max_relay_mb = "number?" },
    run = function(ctx, args)
      assert_local_context(ctx)
      local target = pick_host(args.host)
      if not target then return end
      local extra = {}
      if args.max_relay_mb then
        table.insert(extra, "--max-relay-mb")
        table.insert(extra, tostring(args.max_relay_mb))
      end
      return launch_viewer(ctx, target, extra, "Screen: " .. target)
    end,
  }

  rex.action{
    name = "rex_stream_app_teleport",
    title = "Screen Share: App Teleport (Single Window)…",
    description = "Stream a single app window from a remote Mac in a floating Rex layer via Go QUIC + HEVC.",
    category = "Screen Share",
    keywords = "screen share app teleport single window remote mac hevc quic float",
    args = { host = "string?", app = "string?" },
    run = function(ctx, args)
      assert_local_context(ctx)
      local target = pick_host(args.host)
      if not target then return end
      local app = args.app
      if not app or app == "" then
        app = rex.ui.input and rex.ui.input{ title = "App Teleport", placeholder = "App name (e.g. Safari, Finder, Xcode)" } or "Safari"
      end
      if not app or app == "" then return end
      return launch_viewer(ctx, target, { "--app", app }, "App: " .. app .. " (" .. target .. ")")
    end,
  }
end

return M
