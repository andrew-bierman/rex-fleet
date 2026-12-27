#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cache="$HOME/.cache"
mkdir -p "$cache"
scratch="$(mktemp -d "$cache/gr.XXXXXX")"
real_rex="${GROK_REX_REAL_BINARY:-}"
real_prefix="$scratch/home/real"
cleanup() {
  if [[ -n "$real_rex" && -S "$real_prefix/run/server.sock" ]]; then
    REX_RUNTIME_DIR="$real_prefix/run" REX_CONFIG="$real_prefix/config/init.lua" \
      "$real_rex" --autostart=false -S "unix://$real_prefix/run/server.sock" server stop >/dev/null 2>&1 || :
  fi
  find "$scratch" -depth -delete
}
trap cleanup EXIT
export HOME="$scratch/home" TMPDIR="$scratch" XDG_CONFIG_HOME="$scratch/xdg-config"
export XDG_CACHE_HOME="$scratch/xdg-cache" XDG_DATA_HOME="$scratch/xdg-data" XDG_STATE_HOME="$scratch/xdg-state"
unset REX_HOME REX_SERVER REX_CLIENT REX_SESSION REX_BLOCK REX_CONFIG REX_RUNTIME_DIR XDG_RUNTIME_DIR
mkdir -p "$HOME" "$scratch/bin"

fail() { printf 'install-grok-rex test: %s\n' "$*" >&2; exit 1; }
fixture="$scratch/fixture"
next_fixture="$scratch/fixture-next"
prefix="$HOME/rex"
old_endpoint=https://pilot.invalid:443
new_endpoint=https://replacement.invalid:443
export GROK_FIXTURE_EXECUTIONS="$scratch/executions"
cat > "$fixture" <<'FIXTURE'
#!/usr/bin/env python3
import json
import os
from pathlib import Path
import platform
import re
import signal
import socket
import sys
import time

args = sys.argv[1:]
runtime = Path(os.environ["REX_RUNTIME_DIR"])
sock = runtime / "server.sock"
endpoint = "unix://" + str(sock)
config = Path(os.environ["REX_CONFIG"])
active = runtime / "active.json"
with open(os.environ["GROK_FIXTURE_EXECUTIONS"], "a") as log:
    log.write("call\n")


def apply_config():
    rows = []
    for line, declaration in enumerate(config.read_text().splitlines(), 1):
        if declaration.startswith("--"):
            continue
        fields = re.findall(r'(id|label|endpoint)=("(?:[^"\\]|\\.)*")', declaration)
        host = {key: json.loads(value) for key, value in fields}
        host["endpoints"] = [host.pop("endpoint")]
        host["source"] = f"init.lua:{line}"
        rows.append(dict(host=host, held=False, **{"from": "home"}))
    active.write_text(json.dumps(rows))


def crash(point):
    # Stand in for SIGKILL or power loss: the installer gets no chance to roll back.
    if os.getenv("GROK_FIXTURE_CRASH") == point:
        os.kill(os.getppid(), signal.SIGKILL)
        sys.exit(1)


def interrupt(point):
    # A signal to the installer alone, while it waits for this call.
    if os.getenv("GROK_FIXTURE_INTERRUPT") == point:
        os.kill(os.getppid(), signal.SIGTERM)
        time.sleep(1)


def injected(mode):
    return os.getenv("GROK_FIXTURE_FAILURE") == mode and "replacement.invalid" in config.read_text()


if "version" in args:
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    response = dict(rex_version=os.getenv("GROK_FIXTURE_VERSION", "1.0.1"),
                    platform="linux_" + arch, api_revision=31)
elif "check" in args:
    response = dict(exists=True, diagnostics=["warning"] if os.getenv("GROK_FIXTURE_CHECK_WARNING") else [])
elif "start" in args:
    crash("before-start")
    assert "--tailscale=false" in args and args[args.index("--config") + 1] == str(config)
    sock.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(sock))
    if injected("start"):
        sys.exit(1)  # A timed-out start: the socket is there, but nothing serves it.
    apply_config()
    crash("after-start")
    response = dict(started=True)
elif "status" in args:
    if not active.exists():
        interrupt("status")
        sys.exit(1)
    listener = dict(endpoint=endpoint, transport="unix", primary=True, admission="peer_credentials")
    response = dict(endpoint=endpoint, rex_version="1.0.1", api_revision=31, you=dict(uid=os.getuid()),
                    tailscale=dict(state="disabled"), listeners=[listener])
elif "reload" in args:
    if "replacement.invalid" not in config.read_text():
        interrupt("reload")  # The rollback's reload: the second signal.
    apply_config()
    interrupt("reload")
    crash("after-reload")
    if injected("reload"):
        sys.exit(1)
    response = dict(diagnostics=[])
elif "list" in args:
    rows = json.loads(active.read_text())
    if injected("stale") or os.getenv("GROK_FIXTURE_CONFLICT"):
        rows[0]["host"]["endpoints"] = ["https://overridden.invalid:443"]
    warnings = ["ignored declaration"] if injected("warning") else []
    response = dict(hosts=rows, warnings=warnings, home=dict(
        this_machine=True, reached=not injected("unreached"), endpoint=endpoint))
elif "stop" in args:
    if not active.exists():
        sys.exit("rex server is not running")
    sock.unlink()
    active.unlink()
    sys.exit(0)
else:
    sys.exit(2)
print(json.dumps(response))
FIXTURE
cp "$fixture" "$next_fixture"
printf '\n# Candidate binary for rollback tests\n' >> "$next_fixture"
chmod +x "$fixture" "$next_fixture"

install() {
  bash "$root/scripts/install-grok-rex.sh" --version 1.0.1 --prefix "$prefix" "$@"
}
reject() {
  local expected="$1" output
  shift
  if output="$(install "$@" 2>&1)"; then fail "invalid installation succeeded"; fi
  [[ "$output" == *"$expected"* ]] || fail "expected '$expected', got '$output'"
}

install --binary "$fixture" --host Pilot "$old_endpoint" | grep -q 'Live reachability is pending'
cmp "$fixture" "$prefix/bin/rex"
cp "$prefix/config/init.lua" "$scratch/known.lua"
cp "$prefix/run/active.json" "$scratch/known.json"
install --binary "$fixture" --host Pilot "$old_endpoint" >/dev/null
cmp "$scratch/known.lua" "$prefix/config/init.lua"
[[ ! -e "$prefix/previous.tar" ]] || fail "identical install created a backup"

# Modules in the current directory must not shadow the standard library.
mkdir -p "$scratch/hostile"
printf '%s\n' 'import os' 'open(os.environ["GROK_HOSTILE_MARKER"], "w").close()' 'raise SystemExit("hostile module ran")' \
  > "$scratch/hostile/uuid.py"
cp "$scratch/hostile/uuid.py" "$scratch/hostile/json.py"
(cd "$scratch/hostile" && GROK_HOSTILE_MARKER="$scratch/hostile-ran" \
  install --binary "$fixture" --host Pilot "$old_endpoint" >/dev/null) || fail "install failed beside a hostile module"
[[ ! -e "$scratch/hostile-ran" ]] || fail "imported a module from the current directory"
cmp "$scratch/known.lua" "$prefix/config/init.lua"

reject 'unique ignoring case' --binary "$fixture" --host Pilot "$old_endpoint" --host pilot "$new_endpoint"
reject 'origins must be unique' --binary "$fixture" --host Pilot "$old_endpoint" --host Other https://PILOT.invalid
for endpoint in http://pilot.invalid 'https://user:secret@pilot.invalid' 'https://pilot.invalid/path' \
  'https://pilot.invalid:0' 'https://pilot.invalid:65536' 'https://pilot.invalid?secret' 'https://192.999.1.2'; do
  reject 'HTTPS' --binary "$fixture" --host Pilot "$endpoint"
done
reject 'host label' --binary "$fixture" --host 'Bad Label' "$old_endpoint"
REX_HOME='https://home.invalid' reject 'unset REX_HOME' --binary "$fixture" --host Pilot "$old_endpoint"
GROK_FIXTURE_VERSION=0.9.0 reject 'version, API revision or platform' --binary "$fixture" --host Pilot "$old_endpoint"
GROK_FIXTURE_CHECK_WARNING=1 reject 'config check reported diagnostics' --binary "$fixture" --host Pilot "$old_endpoint"
GROK_FIXTURE_CONFLICT=1 reject 'differs from the managed declarations' --binary "$fixture" --host Pilot "$old_endpoint"
cmp "$scratch/known.lua" "$prefix/config/init.lua"

unmanaged="$HOME/unmanaged"
mkdir -m 700 -p "$unmanaged/config"
chmod 700 "$unmanaged"
printf '%s\n' 'operator config' > "$unmanaged/config/init.lua"
prefix="$unmanaged" reject 'unmanaged or incomplete' --binary "$fixture" --host Pilot "$old_endpoint"
grep -qx 'operator config' "$unmanaged/config/init.lua"

cat > "$scratch/bin/curl" <<'CURL'
#!/usr/bin/env bash
set -euo pipefail
while [[ "$1" != --output ]]; do shift; done
cp "$GROK_FIXTURE_ARTIFACT" "$2"
CURL
chmod +x "$scratch/bin/curl"
export GROK_FIXTURE_ARTIFACT="$fixture"
fixture_digest="$(sha256sum "$fixture" | cut -d ' ' -f 1)"
artifact_url='https://release.invalid/rex/1.0.1/rex-linux'
calls="$(wc -l < "$GROK_FIXTURE_EXECUTIONS")"
PATH="$scratch/bin:$PATH" reject 'SHA-256 mismatch' --artifact-url "$artifact_url" \
  --sha256 "$(printf '%064d' 0)" --host Pilot "$old_endpoint"
[[ "$(wc -l < "$GROK_FIXTURE_EXECUTIONS")" == "$calls" ]] || fail "executed unverified download"
PATH="$scratch/bin:$PATH" install --artifact-url "$artifact_url" --sha256 "$fixture_digest" --host Pilot "$old_endpoint" >/dev/null

check_rollback() {
  GROK_FIXTURE_FAILURE="$1" reject "$2" --binary "$next_fixture" --host Pilot "$new_endpoint"
  cmp "$fixture" "$prefix/bin/rex"
  cmp "$scratch/known.lua" "$prefix/config/init.lua"
  cmp "$scratch/known.json" "$prefix/run/active.json"
  [[ ! -e "$prefix/previous.tar" ]] || fail "rollback published a backup"
}
check_rollback reload 'config reload failed'
check_rollback stale 'differs from the managed declarations'
check_rollback warning 'unreachable or returned warnings'
check_rollback unreached 'unreachable or returned warnings'
# A second signal must not cut the rollback short: the server would keep the rejected hosts.
GROK_FIXTURE_INTERRUPT=reload check_rollback none 'interrupted by signal 15'
[[ ! -e "$prefix/install-journal.json" ]] || fail "an interrupted install did not finish its rollback"

fresh="$HOME/fresh"
prefix="$fresh" GROK_FIXTURE_FAILURE=stale reject 'differs from the managed declarations' \
  --binary "$fixture" --host Pilot "$new_endpoint"
for item in bin/rex config/init.lua installed.json run/server.sock; do
  [[ ! -e "$fresh/$item" ]] || fail "fresh rollback left $item"
done

# A start that fails and leaves a dead socket is reported as such, and a retry works.
half="$HOME/half-started"
prefix="$half" GROK_FIXTURE_FAILURE=start reject 'socket-only Rex start failed' \
  --binary "$fixture" --host Pilot "$new_endpoint"
for item in bin/rex config/init.lua installed.json install-journal.json; do
  [[ ! -e "$half/$item" ]] || fail "rollback of a failed start left $item"
done
prefix="$half" install --binary "$fixture" --host Pilot "$new_endpoint" >/dev/null || fail "no retry after a failed start"

install --binary "$next_fixture" --host Pilot "$new_endpoint" >/dev/null
tar -xOf "$prefix/previous.tar" config/init.lua | cmp "$scratch/known.lua"
tar -xOf "$prefix/previous.tar" bin/rex | cmp "$fixture"
cp "$prefix/previous.tar" "$scratch/backup.tar"
install --binary "$next_fixture" --host Pilot "$new_endpoint" >/dev/null
cmp "$scratch/backup.tar" "$prefix/previous.tar"
python3 - "$scratch/known.json" "$prefix/run/active.json" <<'IDS'
import json
import sys
from pathlib import Path
old, new = (json.loads(Path(file).read_text())[0]["host"] for file in sys.argv[1:])
assert old["id"] == new["id"] and old["endpoints"] != new["endpoints"]
IDS

# A killed installer leaves no trap to run, so the next run must undo its half-done work.
crashed() {
  if GROK_FIXTURE_CRASH="$1" install "${@:2}" >/dev/null 2>&1; then fail "crash at $1 was not injected"; fi
  [[ -e "$prefix/install-journal.json" ]] || fail "crash at $1 left no journal"
}
recovered() {
  [[ ! -e "$prefix/install-journal.json" ]] || fail "journal left after recovery"
  [[ -z "$(find "$prefix" -maxdepth 1 -name '.install-*')" ]] || fail "stage directory left after recovery"
}
for point in before-start after-start; do
  prefix="$HOME/killed-$point"
  crashed "$point" --binary "$fixture" --host Pilot "$old_endpoint"
  # A different endpoint: the retry must not depend on repeating the same request.
  install --binary "$fixture" --host Pilot "$new_endpoint" >/dev/null || fail "no retry after a crash $point"
  cmp "$fixture" "$prefix/bin/rex"
  recovered
done
prefix="$HOME/killed-upgrade"
install --binary "$fixture" --host Pilot "$old_endpoint" >/dev/null
cp "$prefix/config/init.lua" "$scratch/before-crash.lua"
crashed after-reload --binary "$next_fixture" --host Pilot "$new_endpoint"
cmp -s "$next_fixture" "$prefix/bin/rex" || fail "the crash came before the upgrade was published"
install --binary "$fixture" --host Pilot "$old_endpoint" >/dev/null || fail "no retry after a crashed upgrade"
cmp "$fixture" "$prefix/bin/rex"
cmp "$scratch/before-crash.lua" "$prefix/config/init.lua"
grep -q pilot.invalid "$prefix/run/active.json" || fail "the server kept the crashed upgrade's hosts"
recovered
# Recovery never touches a file that differs from what the dead install published.
prefix="$HOME/killed-edited"
crashed before-start --binary "$fixture" --host Pilot "$old_endpoint"
printf '%s\n' 'operator config' > "$prefix/config/init.lua"
reject 'unmanaged or incomplete' --binary "$fixture" --host Pilot "$old_endpoint"
grep -qx 'operator config' "$prefix/config/init.lua"
prefix="$HOME/rex"

cp "$prefix/run/active.json" "$scratch/expected-registry.json"
rm "$prefix/run/active.json"
python3 - "$root" "$prefix" "$next_fixture" "$new_endpoint" <<'SOCKETS'
import os
from pathlib import Path
import socket
import subprocess
import sys

root, prefix, binary, origin = sys.argv[1:]
path = Path(prefix, "run", "server.sock")
os.umask(0o077)
for kind, error in (
    (socket.SOCK_STREAM, "local Rex server status failed"),
    (socket.SOCK_DGRAM, "private Rex socket state could not be determined"),
):
    path.unlink()
    with socket.socket(socket.AF_UNIX, kind) as listener:
        listener.bind(str(path))
        if kind == socket.SOCK_STREAM:
            listener.listen(1)
        inode = path.stat().st_ino
        result = subprocess.run(
            ["bash", f"{root}/scripts/install-grok-rex.sh", "--version", "1.0.1",
             "--prefix", prefix, "--binary", binary, "--host", "Pilot", origin],
            capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 1 and error in result.stderr, result.stderr
        assert path.stat().st_ino == inode, "setup replaced an unverified socket"

path.unlink()
with socket.socket(socket.AF_UNIX) as stale:
    stale.bind(str(path))
SOCKETS
# The dead socket makes the status check fail, but a signal during that check still stops setup.
GROK_FIXTURE_INTERRUPT=status reject 'interrupted by signal 15' --binary "$next_fixture" --host Pilot "$new_endpoint"
install --binary "$next_fixture" --host Pilot "$new_endpoint" >/dev/null
cmp "$scratch/expected-registry.json" "$prefix/run/active.json"
cmp "$scratch/backup.tar" "$prefix/previous.tar"

if [[ -z "$real_rex" ]]; then
  echo "install-grok-rex test: SKIPPED the real-Rex case (set GROK_REX_REAL_BINARY to an absolute path)" >&2
else
  export GROK_REX_REAL_BINARY="$real_rex" GROK_REX_REAL_REJECT_MARKER="$scratch/real-rejected"
  prefix="$real_prefix" install --binary "$real_rex" --host Pilot "$old_endpoint" >/dev/null
  real() {
    REX_RUNTIME_DIR="$real_prefix/run" REX_CONFIG="$real_prefix/config/init.lua" \
      XDG_CONFIG_HOME="$real_prefix/config" XDG_STATE_HOME="$real_prefix/state" \
      "$real_rex" --autostart=false -S "unix://$real_prefix/run/server.sock" "$@"
  }
  real server status --json | jq -e '.tailscale.state == "disabled" and all(.listeners[]; .transport == "unix")' >/dev/null
  real hosts list --json >"$scratch/real-before.json"
  cp "$real_prefix/config/init.lua" "$scratch/real-before.lua"
  cat > "$scratch/real-with-readback-fault" <<'FAULT'
#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import sys

args = sys.argv[1:]
if "hosts" not in args or "list" not in args:
    os.execv(os.environ["GROK_REX_REAL_BINARY"], [os.environ["GROK_REX_REAL_BINARY"], *args])
report = subprocess.check_output([os.environ["GROK_REX_REAL_BINARY"], *args])
parsed = json.loads(report)
if parsed["hosts"][0]["host"]["endpoints"] == ["https://replacement.invalid:443"]:
    Path(os.environ["GROK_REX_REAL_REJECT_MARKER"]).touch()
    parsed["hosts"][0]["host"]["endpoints"] = ["https://pilot.invalid:443"]
print(json.dumps(parsed))
FAULT
  chmod +x "$scratch/real-with-readback-fault"
  prefix="$real_prefix" reject 'differs from the managed declarations' \
    --binary "$scratch/real-with-readback-fault" --host Pilot "$new_endpoint"
  [[ -e "$GROK_REX_REAL_REJECT_MARKER" ]] || fail "real Rex never loaded the new endpoint"
  cmp "$real_rex" "$real_prefix/bin/rex"
  cmp "$scratch/real-before.lua" "$real_prefix/config/init.lua"
  real hosts list --json | cmp "$scratch/real-before.json"
  prefix="$real_prefix" install --binary "$real_rex" --host Pilot "$new_endpoint" >/dev/null
  real hosts list --json | jq -e '.hosts[0].host.endpoints == ["https://replacement.invalid:443"]' >/dev/null
  real hosts list --json | jq -S '.hosts' >"$scratch/real-registry.json"
  cp "$real_prefix/previous.tar" "$scratch/real-backup.tar"
  real server stop >/dev/null
  python3 - "$real_prefix/run/server.sock" <<'STALE'
import os
from pathlib import Path
import socket
import sys
import time

path = Path(sys.argv[1])
for _ in range(50):
    if not path.exists():
        break
    time.sleep(0.1)
os.umask(0o077)
with socket.socket(socket.AF_UNIX) as stale:
    stale.bind(str(path))
STALE
  prefix="$real_prefix" install --binary "$real_rex" --host Pilot "$new_endpoint" >/dev/null
  real server status --json | jq -e '.tailscale.state == "disabled" and all(.listeners[]; .transport == "unix")' >/dev/null
  real hosts list --json | jq -S '.hosts' | cmp "$scratch/real-registry.json"
  cmp "$scratch/real-backup.tar" "$real_prefix/previous.tar"
  echo "GROK_REX_REAL_OK"
fi

echo "INSTALL_GROK_REX_OK"
