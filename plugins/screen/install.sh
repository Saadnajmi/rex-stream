#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REX_CFG="${XDG_CONFIG_HOME:-$HOME/.config}/rex"
INIT_LUA="$REX_CFG/init.lua"
PLUGIN_DIR="$REX_CFG/plugins/rex-stream"

START_MARK="-- >>> rex-stream >>>"
END_MARK="-- <<< rex-stream <<<"

if [[ "${1:-}" == "--uninstall" ]]; then
  rm -rf "$PLUGIN_DIR"
  if [[ -f "$INIT_LUA" ]]; then
    python3 - "$INIT_LUA" "$START_MARK" "$END_MARK" <<'PY'
import sys, pathlib, re
p = pathlib.Path(sys.argv[1])
start, end = sys.argv[2], sys.argv[3]
txt = p.read_text(encoding="utf-8")
pat = re.compile(r"\n?" + re.escape(start) + r".*?" + re.escape(end) + r"\n?", re.S)
p.write_text(pat.sub("\n", txt).lstrip("\n"), encoding="utf-8")
PY
  fi
  echo "Uninstalled rex-stream plugin from $PLUGIN_DIR and cleaned $INIT_LUA"
  rex config reload 2>/dev/null || true
  exit 0
fi

mkdir -p "$PLUGIN_DIR"
cp "$REPO_ROOT/plugins/screen/init.lua" "$PLUGIN_DIR/init.lua"

BLOCK="$START_MARK
dofile(os.getenv(\"HOME\") .. \"/.config/rex/plugins/rex-stream/init.lua\").setup({
  repo_root = \"$REPO_ROOT\",
})
$END_MARK"

mkdir -p "$REX_CFG"
touch "$INIT_LUA"

python3 - "$INIT_LUA" "$START_MARK" "$END_MARK" "$BLOCK" <<'PY'
import sys, pathlib, re
p = pathlib.Path(sys.argv[1])
start, end, block = sys.argv[2], sys.argv[3], sys.argv[4]
txt = p.read_text(encoding="utf-8") if p.exists() else ""
pat = re.compile(re.escape(start) + r".*?" + re.escape(end), re.S)
if pat.search(txt):
    txt = pat.sub(block, txt, count=1)
else:
    if txt and not txt.endswith("\n"):
        txt += "\n"
    txt += "\n" + block + "\n"
p.write_text(txt, encoding="utf-8")
PY

echo "Installed rex-stream plugin into $PLUGIN_DIR and updated $INIT_LUA"
echo "Reloading Rex config..."
rex config reload 2>/dev/null || true
