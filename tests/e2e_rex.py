#!/usr/bin/env python3
"""rex-fleet against real Rex servers and a real host registry, with no `rex` shim (Python 3.9+).

tests/e2e.rs answers `rex hosts list|check` from fixture files. This suite registers hosts
with `rex hosts add` instead, so host discovery, reachability and `-S LABEL` routing are all
Rex's own.

`rex hosts` ignores --server, REX_SERVER and XDG_RUNTIME_DIR: it always talks to the home
server, found through REX_RUNTIME_DIR. Everything here runs with REX_RUNTIME_DIR inside the
fixture, and `require_private_home` checks what Rex itself reports before a host is added.
Without that check a mistake would edit the developer's own host list.

Usage: tests/e2e_rex.py FLEET_BINARY
"""

import json
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parent.parent
FLEET_LABELS = ["alpha", "bravo", "ghost"]


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def equal(got, want, what):
    if got != want:
        raise AssertionError(f"{what}: got {got!r}, want {want!r}")


def check(condition, what):
    if not condition:
        raise AssertionError(what)


class Fixture:
    """Two disposable Rex servers. `alpha` is the home server, `bravo` a second host."""

    def __init__(self, root, rex, fleet):
        self.root, self.rex_bin, self.fleet_bin = root, rex, fleet
        self.servers = {}
        self.sockets = {"alpha": root / "rt/server.sock", "bravo": root / "b.sock"}
        for name in ("config/rex", "cache", "data", "state", "rt", "work dir"):
            (root / name).mkdir(mode=0o700, parents=True)
        self.config = root / "config/rex/init.lua"
        self.plugins = root / "data/rex/plugins"
        self.plugin_bin = self.plugins / ".amber/bin/fleet"
        self.plugin_bin.parent.mkdir(parents=True)
        self.plugin_bin.symlink_to(fleet)
        self.config.write_text(plugin_config(self.plugins), encoding="utf-8")
        self.env = {
            "HOME": str(root),
            "PATH": f"{Path(rex).parent}:/usr/local/bin:/usr/bin:/bin",
            "SHELL": "/bin/sh",
            "TMPDIR": str(root),
            "LC_ALL": "C",
            "REX_RUNTIME_DIR": str(root / "rt"),
            "XDG_RUNTIME_DIR": str(root / "rt"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "XDG_CACHE_HOME": str(root / "cache"),
            "XDG_DATA_HOME": str(root / "data"),
            "XDG_STATE_HOME": str(root / "state"),
            "REX_FLEET_DIR": str(root / "fleet"),
        }

    def endpoint(self, label):
        return f"unix://{self.sockets[label]}"

    def start(self, label):
        log = (self.root / f"{label}.log").open("w")
        with log:
            server = subprocess.Popen(
                [self.rex_bin, "--autostart=false", "server", "run",
                 "--listen", self.endpoint(label), "--config", str(self.config),
                 "--state-dir", str(self.root / f"{label}-state"),
                 "--block-dir", str(self.root / f"{label}-blocks"),
                 "--restore=false", "--tailscale=false", "--no-fs", "--log-level=warn"],
                env=self.env, cwd=self.root, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                start_new_session=True,
            )
        self.servers[label] = server
        deadline = time.monotonic() + 10
        while not self.sockets[label].is_socket():
            if server.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"Disposable Rex server {label} did not start")
            time.sleep(0.05)
        identity = self.rex_json("whoami", "--json", on=label)
        equal((identity["endpoint"], identity["pid"], identity["session_count"],
               identity["tailscale"]["state"]),
              (self.endpoint(label), server.pid, 0, "disabled"), f"{label} identity")
        return identity

    def rex(self, *args, on="alpha", rc=0, timeout=30):
        """Run rex against one fixture server by socket address."""
        result = subprocess.run(
            [self.rex_bin, "--server", self.endpoint(on), "--autostart=false", *args],
            env=self.env, cwd=self.root, text=True, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=timeout,
        )
        if rc is not None and result.returncode != rc:
            raise AssertionError(
                f"rex {args} exited {result.returncode}, want {rc}:\n{result.stdout}{result.stderr}")
        return result

    def rex_json(self, *args, **kwargs):
        return json.loads(self.rex(*args, **kwargs).stdout)

    def fleet(self, *args, rc=0, timeout=60):
        result = subprocess.run(
            [self.fleet_bin, "run", *args], env=self.env, cwd=self.root, text=True,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
        )
        if result.returncode != rc:
            raise AssertionError(
                f"fleet {args} exited {result.returncode}, want {rc}:\n{result.stdout}{result.stderr}")
        return result

    def sessions(self, label):
        return [s["session_id"] for s in self.rex_json("session", "ls", "--json", on=label)["sessions"]]

    def last_run(self):
        """Records of the newest run: (host events by label, run_finish)."""
        lines = [json.loads(line) for path in sorted((self.root / "fleet/runs").iterdir())
                 for line in path.read_text(encoding="utf-8").splitlines()]
        run = [r for r in lines if r["run_id"] == lines[-1]["run_id"]]
        equal((run[0]["kind"], run[-1]["kind"]), ("run_start", "run_finish"), "record order")
        return {r["host"]: r for r in run if r["kind"] == "host_event"}, run[-1]

    def output(self, event):
        return (self.root / "fleet" / event["output_ref"]).read_text(encoding="utf-8").strip()

    def require_private_home(self):
        listing = self.rex_json("hosts", "list", "--json")
        equal((listing["home"]["endpoint"], listing["hosts"]), (self.endpoint("alpha"), []),
              "refusing to edit hosts: Rex's home is not the empty fixture")


def plugin_config(plugins, tail=""):
    """An init.lua that loads this checkout and sets it up twice with Amber's real context."""
    # JSON strings of plain paths are valid Lua strings.
    return f"""
local root = {json.dumps(str(REPO), ensure_ascii=False)}
package.path = root .. "/lua/?.lua;" .. root .. "/lua/?/init.lua;" .. package.path
local fleet = require("rex_fleet")
local plugins = {json.dumps(str(plugins), ensure_ascii=False)}
local ctx = {{ name = "andrew-bierman/rex-fleet", dir = plugins .. "/andrew-bierman/rex-fleet" }}
ctx.module_dir, ctx.data_dir = ctx.dir, plugins .. "/state"
assert(fleet.setup({{}}, ctx) == fleet)
assert(fleet.setup({{}}, ctx) == fleet)
assert(fleet.bin() == plugins .. "/.amber/bin/fleet", fleet.bin())
{tail}
"""


def test_config_check(fx):
    report = fx.rex_json("config", "check", str(fx.config), "--json")
    equal((report["exists"], report.get("diagnostics") or []), (True, []), "config check")
    # The shim only locates the binary. An action appearing here needs schema tests too.
    equal(report.get("actions") or [], [], "rex-fleet registers no actions")

    broken = fx.root / "broken.lua"
    broken.write_text(plugin_config(fx.plugins, 'fleet.setup("nope")'), encoding="utf-8")
    result = fx.rex("config", "check", str(broken), "--json", rc=1)
    check("expects a table or nil for opts" in result.stdout,
          f"a bad opts value must be a config error: {result.stdout}")


def test_actions_and_do(fx):
    names = [a["name"] for a in fx.rex_json("actions", "--json")["actions"]]
    check("com.superlogical.terminal.pwd" in names, f"built-in actions missing: {names}")
    equal([n for n in names if not n.startswith("com.superlogical.")], [],
          "loading rex-fleet adds no server actions")

    script = fx.root / "bin.lua"
    script.write_text(plugin_config(fx.plugins, "return fleet.bin()"), encoding="utf-8")
    equal(fx.rex_json("do", str(script), "--json"), str(fx.plugin_bin),
          "rex do resolves the binary Amber built")


def test_run_uses_the_real_registry(fx):
    result = fx.fleet("--yes", "--", "sh", "-c", "echo out-$((40 + 2))", rc=2)
    events, finish = fx.last_run()
    equal({h: e["state"] for h, e in events.items()},
          {"alpha": "ok", "bravo": "ok", "ghost": "unreachable"}, "states")
    for label in ("alpha", "bravo"):
        equal((fx.output(events[label]), events[label]["exit_code"], events[label]["killed"]),
              ("out-42", 0, True), label)
    check("no socket at this path" in events["ghost"]["error"], f"Rex's reason: {events['ghost']}")
    equal((finish["exit"], finish["counts"]["ok"], finish["counts"]["unreachable"]), (2, 2, 1),
          "run_finish")
    check("ghost" in result.stdout and "unreachable" in result.stdout, result.stdout)
    # Both hosts that ran would be counted out of 2; the unreachable one never starts.
    check("/2] " not in result.stderr, f"progress is for terminals only: {result.stderr}")


def test_each_label_reaches_its_own_server(fx):
    # Rex exports the socket a terminal belongs to, so a misrouted label is visible.
    fx.fleet("--yes", "--hosts", "alpha,bravo", "--keep-panes", "--", "echo", "routed")
    events, _ = fx.last_run()
    for label in ("alpha", "bravo"):
        event = events[label]
        equal(fx.sessions(label), [event["session"]], f"{label} holds exactly its own session")
        text = fx.rex("capture", f"--session={event['session']}", f"--block={event['block']}",
                      "--trim", on=label).stdout
        equal(text.strip(), "routed", f"{label} kept pane")
        fx.rex("kill", "--", event["session"], on=label)


def test_arguments_arrive_unchanged(fx):
    args = ["two words", "$HOME", "`id`", "a'b", 'c"d', "*", "", "semi;colon", "back\\slash", "--flag",
            "--", "-n", "\u00e9"]
    fx.fleet("--yes", "--hosts", "bravo", "--", "printf", "<%s>\\n", *args)
    events, _ = fx.last_run()
    equal(fx.output(events["bravo"]).splitlines(), [f"<{a}>" for a in args], "argv")


def on_terminal(fx, args, prompt, keys, timeout=40):
    """Run fleet on a terminal of its own and type `keys` once `prompt()` or its text is there."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(fx.root)
            os.execve(fx.fleet_bin, [fx.fleet_bin, "run", *args], fx.env)
        finally:
            os._exit(127)
    screen, typed, status = "", False, None
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if select.select([fd], [], [], 0.1)[0]:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:  # EIO: the other end is closed
                    chunk = b""
                if not chunk:
                    break
                screen += chunk.decode(errors="replace")
            if not typed and (prompt() if callable(prompt) else prompt in screen):
                os.write(fd, keys)
                typed = True
        while status is None and time.monotonic() < deadline:
            done, raw = os.waitpid(pid, os.WNOHANG)
            if done:
                status = raw
            else:
                time.sleep(0.05)
        check(status is not None, f"fleet did not exit on its terminal:\n{screen}")
    finally:
        if status is None:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(fd)
    check(typed, f"never got to type {keys!r}:\n{screen}")
    return os.waitstatus_to_exitcode(status), screen


def run_ids(fx):
    runs = fx.root / "fleet/runs"
    return {json.loads(line)["run_id"] for path in runs.glob("*.jsonl")
            for line in path.read_text(encoding="utf-8").splitlines()}


def test_confirmation_on_a_terminal(fx):
    args = ["--hosts", "alpha", "--", "touch", str(fx.root / "confirmed")]
    before = run_ids(fx)
    # Enter alone, a refusal, anything that is not yes, and Ctrl-D.
    for keys in (b"\n", b"n\n", b"yep\n", b"\x04"):
        code, screen = on_terminal(fx, args, "[y/N]", keys)
        equal(code, 64, f"answer {keys!r}:\n{screen}")
        check("not confirmed; nothing ran" in screen, screen)
    code, screen = on_terminal(fx, args, "[y/N]", b"\x03")
    equal(code, 130, f"Ctrl-C at the prompt:\n{screen}")
    check(not (fx.root / "confirmed").exists(), "an unconfirmed command ran")
    equal(run_ids(fx), before, "an unconfirmed run left records")

    code, screen = on_terminal(fx, args, "[y/N]", b"y\n")
    equal(code, 0, f"answer y:\n{screen}")
    check((fx.root / "confirmed").exists(), "the confirmed command did not run")
    check("fleet: [1/1] alpha ok" in screen, f"no progress line on a terminal:\n{screen}")
    check(screen.index("fleet: [1/1] alpha ok") < screen.index("ok 1  failed 0"),
          f"progress must come before the summary:\n{screen}")


def test_ctrl_c_on_a_terminal_cleans_up(fx):
    # The terminal signals fleet's whole process group, unlike kill(2) on fleet alone.
    code, screen = on_terminal(
        fx, ["--yes", "--hosts", "alpha,bravo", "--", "sleep", "300"],
        lambda: fx.sessions("alpha") and fx.sessions("bravo"), b"\x03")
    equal(code, 130, f"Ctrl-C during a run:\n{screen}")
    events, finish = fx.last_run()
    equal((finish["interrupted"], finish["exit"]), (True, 130), "run_finish")
    equal({h: (e["error_kind"], e["killed"]) for h, e in events.items()},
          {"alpha": ("interrupted", True), "bravo": ("interrupted", True)}, "events")


def test_exit_code_of_mixed_results(fx):
    # mkdir works for one of the two hosts only, whichever comes first.
    for n, (first, second, want) in enumerate((
        ("exit 0", "exit 3", 1),
        ("exit 3", "sleep 60", 2),
        ("exit 0", "sleep 60", 2),
    )):
        fx.fleet("--yes", "--hosts", "alpha,bravo", "--timeout", "2s", "--", "sh", "-c",
                 f"if mkdir {fx.root}/mixed-{n} 2>/dev/null; then {first}; else {second}; fi", rc=want)
        equal(fx.last_run()[1]["exit"], want, f"{first} with {second}")


def test_failure_and_timeout(fx):
    fx.fleet("--yes", "--hosts", "alpha", "--", "sh", "-c", "echo bad; exit 7", rc=1)
    event = fx.last_run()[0]["alpha"]
    equal((event["state"], event["exit_code"], fx.output(event)), ("failed", 7, "bad"), "exit 7")

    fx.fleet("--yes", "--hosts", "alpha", "--", "sh", "-c", "kill -9 $$", rc=1)
    event = fx.last_run()[0]["alpha"]
    equal((event["state"], event["error_kind"], event["error"]),
          ("failed", "signal", "signal: killed"), "killed by a signal")

    fx.fleet("--yes", "--hosts", "alpha", "--", "true")
    event = fx.last_run()[0]["alpha"]
    equal((event["state"], event["output_ref"], event["output_bytes"]), ("ok", None, 0), "no output")

    # --keep-panes must not keep a command that is still running.
    fx.fleet("--yes", "--hosts", "alpha", "--timeout", "1s", "--keep-panes", "--",
             "sh", "-c", "echo partial; sleep 60", rc=2)
    event = fx.last_run()[0]["alpha"]
    equal((event["state"], event["exit_code"], event["killed"], fx.output(event)),
          ("timeout", None, True, "partial"), "timeout")


def test_run_from_inside_a_rex_pane(fx):
    """How people use it: typed into a split of a session that must be left alone."""
    created = fx.rex_json("new", "work", "--cwd", str(fx.root), "--json", "--", "/bin/sh")
    session = created["session_id"]
    first = created["initial_windows"][0]["block_ids"][0]
    fx.rex("split", "-s", session, "-b", first, "--split=below", "--label", "pane",
           "--cwd", str(fx.root / "work dir"), "--keep-open", "--json", "--", "/bin/sh")
    blocks = fx.rex_json("block", "ls", "-s", session, "--json")["blocks"]
    pane = next(b["block_id"] for b in blocks if b["block_id"] != first)
    before = sorted(b["block_id"] for b in blocks)

    fx.rex("send", "-s", session, "-b", pane,
           f"pwd; '{fx.fleet_bin}' run --yes --hosts alpha,bravo -- echo from-pane; exit $?")
    fx.rex("send-key", "-s", session, "-b", pane, "enter")
    waited = fx.rex("wait", "-s", session, "--for", "40s", "--json", pane, rc=None, timeout=60)
    screen = fx.rex("capture", "-s", session, "-b", pane, "--trim", "--unwrap").stdout
    equal(waited.returncode, 0, f"fleet in a pane:\n{screen}{waited.stderr}")
    check(str(fx.root / "work dir") in screen, f"the split's cwd:\n{screen}")

    events, _ = fx.last_run()
    equal({h: fx.output(e) for h, e in events.items()},
          {"alpha": "from-pane", "bravo": "from-pane"}, "pane run")
    check(all(e["session"] != session for e in events.values()), "fleet used the caller's session")
    equal(fx.sessions("alpha"), [session], "only the caller's session is left")
    after = fx.rex_json("block", "ls", "-s", session, "--json")["blocks"]
    equal(sorted(b["block_id"] for b in after), before, "the caller's panes")

    # `rex run --wait` returns fleet's exit code, as a script in a new window would see it.
    ran = fx.rex("run", "-s", session, "--focus=false", "--wait", "--", str(fx.fleet_bin),
                 "run", "--yes", "--hosts", "bravo", "--", "sh", "-c", "exit 3", rc=None)
    equal(ran.returncode, 1, f"rex run --wait: {ran.stdout}{ran.stderr}")
    fx.rex("kill", "--", session)


TESTS = [
    test_config_check,
    test_actions_and_do,
    test_run_uses_the_real_registry,
    test_each_label_reaches_its_own_server,
    test_arguments_arrive_unchanged,
    test_failure_and_timeout,
    test_exit_code_of_mixed_results,
    test_confirmation_on_a_terminal,
    test_ctrl_c_on_a_terminal_cleans_up,
    test_run_from_inside_a_rex_pane,
]


def scratch_base():
    # Unix socket paths are short, so this does not follow TMPDIR.
    override = os.environ.get("REX_FLEET_SCRATCH_BASE")
    base = (Path(override).expanduser() if override else Path.home() / ".cache/rfe").resolve()
    if base == Path("/tmp") or Path("/tmp") in base.parents:
        raise SystemExit(f"The Rex fixture must be outside /tmp: {base}")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    return base


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} FLEET_BINARY")
    rex = os.environ.get("REX_BIN") or shutil.which("rex")
    if rex is None:
        raise SystemExit("Rex is required for the isolated E2E suite")
    with tempfile.TemporaryDirectory(prefix="r-", dir=scratch_base()) as tmp:
        fx = Fixture(Path(tmp), os.path.abspath(rex), os.path.abspath(sys.argv[1]))
        try:
            identity = fx.start("alpha")
            fx.start("bravo")
            print(f"Isolated Rex {identity['rex_version']} (API {identity['api_revision']})", flush=True)
            fx.require_private_home()
            for label in ("alpha", "bravo"):
                fx.rex("hosts", "add", label, fx.endpoint(label))
            fx.rex("hosts", "add", "ghost", f"unix://{fx.root}/none.sock")
            equal(sorted(h["host"]["label"] for h in fx.rex_json("hosts", "list", "--json")["hosts"]),
                  FLEET_LABELS, "registered hosts")
            for test in TESTS:
                test(fx)
                for label in ("alpha", "bravo"):
                    equal(fx.sessions(label), [], f"{test.__name__} left sessions on {label}")
                print(f"ok {test.__name__}", flush=True)
        except BaseException:
            for log in sorted(fx.root.glob("*.log")):
                sys.stderr.write(f"--- {log.name}\n{log.read_text(errors='replace')}")
            raise
        finally:
            for server in fx.servers.values():
                stop(server)
        for label in fx.servers:
            fx.rex("whoami", on=label, rc=4)
    print(f"PASS {len(TESTS)} real-Rex tests; fixture servers stopped", flush=True)


if __name__ == "__main__":
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, interrupted)
    main()
