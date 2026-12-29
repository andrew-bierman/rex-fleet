#!/usr/bin/env python3
"""The README's Amber snippet, verbatim, with real Rex and Amber, installing this checkout (#24).

The snippet names the GitHub repo, so a plain run would clone and test the published release.
Git's `insteadOf` in the fixture's HOME points that URL at a snapshot of the working tree,
tagged with the version Cargo.toml declares. When the README's range rejects that version, the
snapshot is stamped, as a release is, with the lowest one it accepts: branches declare 0.0.0, and
a new minor release comes before the README edit that raises the range.
"""

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()


def scratch_directory():
    override = os.environ.get("REX_FLEET_SCRATCH_BASE")
    base = Path(override).expanduser() if override else Path.home() / ".cache" / "rfe"
    base = base.resolve()
    if base.is_relative_to(Path("/tmp").resolve()):
        raise SystemExit(f"Rex fixture cache must be outside /tmp: {base}")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="f-", dir=base)


def extract_amber_lua_snippet(readme_text: str) -> str:
    idx = readme_text.find("### With Amber")
    if idx == -1:
        raise RuntimeError("Could not find '### With Amber' section in README.md")
    m = re.search(r"```lua\n(.*?)\n```", readme_text[idx:], flags=re.DOTALL)
    if not m:
        raise RuntimeError("Could not find ```lua snippet after '### With Amber' in README.md")
    return m.group(1) + "\n"


def run_cmd(cmd, *, env, cwd=None, timeout=120, check=True):
    res = subprocess.run(
        cmd,
        env=env,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command {cmd!r} failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def in_caret_range(version, lowest):
    """Whether ^lowest accepts version. Below 1.0 the minor number must match too."""
    have, low = ([int(part) for part in text.split(".")] for text in (version, lowest))
    fixed = 1 if low[0] else 2
    return have[:fixed] == low[:fixed] and have >= low


def snapshot(repo_root, root, env):
    """Commit the working tree to a throwaway repo and make Git serve it as the GitHub repo."""
    upstream = root / "upstream"
    listed = run_cmd(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                     env=env, cwd=repo_root).stdout
    for name in filter(None, listed.split("\0")):
        if (repo_root / name).is_file():
            (upstream / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(repo_root / name, upstream / name)
    version = re.search(r'^version = "([^"]+)"', (upstream / "Cargo.toml").read_text(), re.MULTILINE).group(1)
    readme = extract_amber_lua_snippet((repo_root / "README.md").read_text(encoding="utf-8"))
    lowest = re.search(r'version = "\^(\d+\.\d+\.\d+)"', readme).group(1)
    if not in_caret_range(version, lowest):
        for name in ("Cargo.toml", "Cargo.lock"):
            before = f'name = "rex-fleet"\nversion = "{version}"'
            text = (upstream / name).read_text(encoding="utf-8")
            if text.count(before) != 1:
                raise AssertionError(f"Expected one {before!r} in {name}")
            (upstream / name).write_text(text.replace(before, f'name = "rex-fleet"\nversion = "{lowest}"'), encoding="utf-8")
        version = lowest
    (root / ".gitconfig").write_text(
        "[user]\n\tname = fixture\n\temail = fixture@example.invalid\n"
        f'[url "file://{upstream}"]\n'
        "\tinsteadOf = https://github.com/andrew-bierman/rex-fleet.git\n", encoding="utf-8")
    for cmd in (["init", "-q", "-b", "main"], ["add", "-A", "-f"], ["commit", "-q", "-m", "snapshot"],
                ["tag", f"v{version}"]):
        run_cmd(["git", *cmd], env=env, cwd=upstream)
    commit = run_cmd(["git", "rev-parse", "HEAD"], env=env, cwd=upstream).stdout.strip()
    return version, commit


def main():
    repo_root = Path(__file__).resolve().parent.parent
    rex_bin = shutil.which("rex")
    if not rex_bin:
        raise SystemExit("rex binary not found on PATH")
    rex_bin = os.path.abspath(rex_bin)

    with scratch_directory() as tmp:
        root = Path(tmp)
        socket_path = root / "rex.sock"
        socket_limit = 107 if sys.platform.startswith("linux") else 103
        if len(os.fsencode(socket_path)) > socket_limit:
            raise SystemExit(f"Socket path too long ({len(os.fsencode(socket_path))}): {socket_path}")

        endpoint = f"unix://{socket_path}"
        init_lua = root / "init.lua"
        init_lua.write_text(
            extract_amber_lua_snippet((repo_root / "README.md").read_text(encoding="utf-8")),
            encoding="utf-8",
        )

        (root / "bin").mkdir()
        env = {
            "HOME": str(root),
            "PATH": f"{root}/bin:{os.environ.get('PATH', os.defpath)}",
            "SHELL": "/bin/sh",
            "TMPDIR": str(root),
            "LC_ALL": "C",
            "REX_SERVER": endpoint,
            "REX_RUNTIME_DIR": str(root / "runtime"),
            "GIT_TERMINAL_PROMPT": "0",
            "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "3"),
            "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
            "CARGO_HOME": os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")),
        }
        if "RUSTUP_TOOLCHAIN" in os.environ:
            env["RUSTUP_TOOLCHAIN"] = os.environ["RUSTUP_TOOLCHAIN"]

        for name in ("CONFIG", "CACHE", "DATA", "STATE", "RUNTIME"):
            d = root / name.lower()
            d.mkdir(mode=0o700)
            env[f"XDG_{name}_HOME" if name != "RUNTIME" else "XDG_RUNTIME_DIR"] = str(d)

        version, commit = snapshot(repo_root, root, env)

        for cfg_link in (root / "config/rex/init.lua", root / ".config/rex/init.lua"):
            cfg_link.parent.mkdir(parents=True, exist_ok=True)
            cfg_link.symlink_to(init_lua)

        cli = [rex_bin, "--server", endpoint, "--autostart=false", "--timeout=5s"]
        shim = root / "bin/rex"
        shim.write_text(f'#!/bin/sh\n[ -S {shlex.quote(str(socket_path))} ] || exit 4\nexec {shlex.join(cli)} "$@"\n')
        shim.chmod(0o700)

        amber_installer = root / "install-amber.sh"
        run_cmd(
            [
                "curl",
                "-fsSL",
                "--retry",
                "4",
                "--retry-delay",
                "2",
                "--retry-all-errors",
                "https://raw.githubusercontent.com/rawnly/amber/main/install.sh",
                "-o",
                str(amber_installer),
            ],
            env=env,
            timeout=60,
        )
        run_cmd(["sh", str(amber_installer)], env=env, timeout=120)

        amber_bin = root / ".local/share/rex/amber/bin/amber"
        amber_lua = root / ".local/share/rex/amber/amber.lua"
        if not amber_lua.is_file() or not amber_bin.is_file():
            raise AssertionError("Amber installer did not create amber.lua and bin/amber")
        env["PATH"] = f"{amber_bin.parent}:{env['PATH']}"

        with (root / "rex.log").open("w+") as log:
            server = subprocess.Popen(
                [
                    rex_bin,
                    "--autostart=false",
                    "server",
                    "run",
                    "--listen",
                    endpoint,
                    "--config",
                    str(init_lua),
                    "--state-dir",
                    str(root / "server"),
                    "--block-dir",
                    str(root / "blocks"),
                    "--restore=false",
                    "--tailscale=false",
                    "--no-fs",
                    "--log-level=warn",
                ],
                env=env,
                cwd=root,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 5
                while not (socket_path.exists() and stat.S_ISSOCK(socket_path.stat().st_mode)):
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("Disposable Rex server did not start")
                    time.sleep(0.05)

                check_res = run_cmd(["rex", "config", "check"], env=env, check=False)
                combined = check_res.stdout + check_res.stderr
                if check_res.returncode != 0:
                    raise AssertionError(f"rex config check failed (rc={check_res.returncode}):\n{combined}")
                for forbidden in ("module amber not found", "attempt to index a non-table object(nil)"):
                    if forbidden in combined:
                        raise AssertionError(f"rex config check reported {forbidden!r}:\n{combined}")

                check_json = json.loads(run_cmd(["rex", "config", "check", "--json"], env=env).stdout)
                if check_json.get("exists") is not True or check_json.get("diagnostics"):
                    raise AssertionError(f"Unexpected config check JSON: {check_json}")

                run_cmd(["rex", "config", "reload"], env=env)
                run_cmd(["amber", "install", "andrew-bierman/rex-fleet", "--plain"], env=env, timeout=600)

                plugins = json.loads(run_cmd(["amber", "list", "--json"], env=env).stdout)
                matches = [p for p in plugins if p.get("name") == "andrew-bierman/rex-fleet"]
                if len(matches) != 1:
                    raise AssertionError(f"Unexpected amber list JSON:\n{plugins}")
                plugin = matches[0]
                if (
                    plugin.get("installed") is not True
                    or plugin.get("load_status") != "loaded"
                    or plugin.get("needs_build") is not False
                    or plugin.get("dirty") is not False
                ):
                    raise AssertionError(f"Plugin did not install/load cleanly: {plugin}")

                head = run_cmd(["git", "-C", plugin["dir"], "rev-parse", "HEAD"], env=env).stdout.strip()
                if head != commit:
                    raise AssertionError(f"Amber installed {head}, not this checkout ({commit})")

                fleet_bin = root / "data/rex/plugins/.amber/bin/fleet"
                if not (fleet_bin.is_file() and os.access(fleet_bin, os.X_OK)):
                    raise AssertionError(f"Missing built fleet binary at {fleet_bin}")
                path_check = run_cmd(
                    ["sh", "-c", 'eval "$(amber init sh)" && command -v fleet && fleet --version'],
                    env=env,
                ).stdout.splitlines()
                if len(path_check) < 2 or Path(path_check[0]).resolve() != fleet_bin.resolve():
                    raise AssertionError(f"amber init sh did not resolve fleet to {fleet_bin}: {path_check}")
                if path_check[1] != f"fleet {version}":
                    raise AssertionError(f"Unexpected fleet --version output: {path_check[1]!r}")
                # Amber calls setup with its own context: the module must find the built binary.
                probe = root / "probe.lua"
                probe.write_text(init_lua.read_text(encoding="utf-8")
                                 + 'return require("rex_fleet").bin()\n', encoding="utf-8")
                located = json.loads(run_cmd(["rex", "do", str(probe), "--json"], env=env).stdout)
                if Path(located).resolve() != fleet_bin.resolve():
                    raise AssertionError(f"rex_fleet.bin() is {located!r}, not {fleet_bin}")
            except Exception:
                log.seek(0)
                sys.stderr.write(log.read())
                raise
            finally:
                stop(server)

    print("PASS rex-fleet README Amber snippet E2E (verbatim snippet, real Rex + Amber install)", flush=True)


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    # Without these a SIGTERM skips `finally`: the Rex server and the scratch tree would stay.
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, interrupted)
    main()
