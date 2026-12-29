#!/usr/bin/env bash
set +x
set -euo pipefail

command -v python3 >/dev/null || { echo 'install-grok-rex: Python 3.9 or newer is required' >&2; exit 1; }
# -I: with the program on stdin, sys.path would otherwise start with the current directory (and PYTHONPATH).
exec python3 -I - "$@" <<'PYTHON'
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit
import uuid


VERSION = "1.0.1"
API = 31
MARKER = "-- Managed by Rex Fleet install-grok-rex.sh"
LABEL = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,62}")
DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


class InstallError(Exception):
    pass


class Interrupted(Exception):
    """A signal. Not an InstallError, so no handler for a failed step can swallow it."""


def require(condition, message):
    if not condition:
        raise InstallError(message)


def https_url(value):
    require(value.isascii() and all(32 < ord(c) < 127 for c in value)
            and not any(c in value for c in "\\?#%") and value.startswith("https://"),
            "expected a plain HTTPS URL without credentials, query or fragment")
    try:
        parsed = urlsplit(value)
        port = parsed.port
        hostname = parsed.hostname or ""
        if ":" in hostname:
            ipaddress.IPv6Address(hostname)
            authority = "[" + hostname + "]"
        else:
            authority = hostname
            if re.fullmatch(r"[0-9.]+", hostname):
                ipaddress.IPv4Address(hostname)
            else:
                require(len(hostname) <= 253
                        and all(DNS_LABEL.fullmatch(part) for part in hostname.split(".")),
                        "invalid HTTPS hostname")
        authority_re = re.escape(authority) + (r":[1-9][0-9]{0,4}" if port else "")
        require(re.fullmatch(authority_re, parsed.netloc, re.IGNORECASE),
                "invalid HTTPS authority or port")
    except ValueError:
        raise InstallError("invalid HTTPS address or port") from None
    return parsed


def host_rows(declarations):
    hosts = {}
    endpoints = set()
    for label, endpoint in declarations:
        require(LABEL.fullmatch(label), "host label must start with a letter and use up to 63 letters, digits or hyphens")
        parsed = https_url(endpoint)
        require(not parsed.path, "host endpoint must be an HTTPS origin without a path")
        key = label.lower()
        address = parsed.hostname
        try:
            address = ipaddress.ip_address(address).compressed
        except ValueError:
            pass
        origin = (address, parsed.port or 443)
        require(key not in hosts, "host labels must be unique ignoring case")
        require(origin not in endpoints, "host HTTPS origins must be unique")
        endpoints.add(origin)
        hosts[key] = {
            "id": "host:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "rex-fleet/grok-bot/" + key)),
            "label": label,
            "endpoints": [endpoint],
        }
    rows = [hosts[key] for key in sorted(hosts)]
    for line, row in enumerate(rows, start=2):
        row["source"] = f"init.lua:{line}"
    return rows


def lua_string(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def config_text(rows):
    lines = [MARKER]
    for row in rows:
        fields = (("id", row["id"]), ("label", row["label"]), ("endpoint", row["endpoints"][0]))
        lines.append("rex.host{ " + ", ".join(f"{name}={lua_string(value)}" for name, value in fields) + " }")
    return "\n".join(lines) + "\n"


def private_directory(path, parents=False):
    path.mkdir(mode=0o700, parents=parents, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "install directories must be account-owned, private and free of symlinks")


def regular_owned(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022,
            "installer files must be account-owned regular files without group or other write access")
    return True


def socket_present(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "local Rex socket must be private and account-owned")
    return True


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def run(command, step, json_output=False, timeout=30):
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, check=True, timeout=timeout)
        require(not result.stderr.strip(), f"{step} emitted a diagnostic")
        if json_output:
            report = json.loads(result.stdout)
            require(isinstance(report, dict), f"{step} returned an unexpected response")
            return report
    except (OSError, subprocess.SubprocessError, ValueError):
        raise InstallError(f"{step} failed") from None


def cli(binary, step, *options, limit="5s"):
    return run([binary, "--color", "never", "--autostart=false", "--timeout", limit, *options],
               step, json_output=True)


def clean_diagnostics(report, step):
    require(report.get("diagnostics") == [], f"{step} reported diagnostics")


def server_status(binary, endpoint, *, recover_socket=None):
    try:
        info = cli(binary, "local Rex server status", "-S", endpoint, "server", "status", "--json")
    except InstallError:
        if recover_socket is None:
            raise
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            try:
                probe.connect(str(recover_socket))
            except ConnectionRefusedError:
                return False
            except OSError:
                raise InstallError("private Rex socket state could not be determined") from None
        raise
    listeners = info.get("listeners") or []
    require(info.get("endpoint") == endpoint and info.get("rex_version") == VERSION
            and info.get("api_revision") == API and info.get("tailscale", {}).get("state") == "disabled"
            and info.get("you", {}).get("uid") == os.getuid()
            and any(row.get("endpoint") == endpoint and row.get("primary") is True
                    and row.get("admission") == "peer_credentials" for row in listeners)
            and all(row.get("transport") == "unix" for row in listeners),
            "expected the pinned Rex on the account's socket-only server")
    return True


def verify_registry(binary, endpoint, expected):
    # The pinned CLI resolves its host registry from the runtime directory, even with -S.
    report = cli(binary, "local Rex registry readback", "hosts", "list", "--json")
    home = report.get("home", {})
    rows = report.get("hosts") or []
    require(home.get("this_machine") is True and home.get("reached") is True
            and home.get("endpoint") == endpoint and report.get("warnings") == [],
            "local Rex registry was unreachable or returned warnings")
    require(all(row.get("from") == "home" and row.get("held") is False for row in rows),
            "local Rex registry contains external or held declarations")
    actual = [{key: row.get("host", {}).get(key) for key in ("id", "label", "endpoints", "source")}
              for row in rows]
    require(sorted(actual, key=lambda row: str(row["id"])) == sorted(expected, key=lambda row: row["id"]),
            "local Rex registry differs from the managed declarations")


def reload_config(binary, endpoint):
    report = cli(binary, "local Rex config reload", "-S", endpoint, "config", "reload", "--json")
    clean_diagnostics(report, "local Rex config reload")


def recover_interrupted(prefix, journal, files):
    """Undo an install that was killed (SIGKILL, power loss) while it was replacing files.

    The journal names the stage directory holding the original inodes, and the hash of each
    file being published. Only files that match those hashes are touched. Returns True when
    there was something to undo, so a running server must be brought back in line too.
    """
    undone = False
    if regular_owned(journal):
        entry = json.loads(journal.read_text())
        stage, published = prefix / entry["stage"], entry["published"]
        require(re.fullmatch(r"\.install-[A-Za-z0-9_]+", entry["stage"]), "invalid install journal")
        manifest = files["installed.json"]
        # The manifest is published last: once it is in place the install was complete.
        if not (manifest.exists() and digest(manifest) == published["installed.json"]):
            undone = True
            for name, destination in files.items():
                original = stage / ("old-" + name)
                if original.exists():
                    original.replace(destination)
                elif destination.exists() and digest(destination) == published.get(name) \
                        and name not in entry["existing"]:
                    destination.unlink()
    # The install lock is held, so any stage directory belongs to a dead installer.
    for stale in prefix.glob(".install-*"):
        if stale.is_dir() and not stale.is_symlink() and stale.stat().st_uid == os.getuid():
            shutil.rmtree(stale)
    # The journal goes last, and only its absence says that recovery finished.
    return undone


def install(args, prefix, rows, target_platform):
    bin_dir = prefix / "bin"
    conf_dir = prefix / "config"
    runtime = prefix / "run"
    state_dir = prefix / "state"
    for directory in (bin_dir, conf_dir, runtime, state_dir):
        private_directory(directory)

    config = conf_dir / "init.lua"
    binary = bin_dir / "rex"
    manifest = prefix / "installed.json"
    backup = prefix / "previous.tar"
    sock = runtime / "server.sock"
    endpoint = "unix://" + str(sock)
    os.environ.update(REX_CONFIG=str(config), REX_RUNTIME_DIR=str(runtime),
                      XDG_CONFIG_HOME=str(conf_dir), XDG_STATE_HOME=str(state_dir))
    for name in ("REX_SERVER", "REX_SESSION", "REX_CLIENT", "REX_BLOCK"):
        os.environ.pop(name, None)

    files = {"rex": binary, "init.lua": config, "installed.json": manifest}
    journal = prefix / "install-journal.json"
    recovered = recover_interrupted(prefix, journal, files)

    old = None
    existing = [regular_owned(path) for path in (binary, config, manifest)]
    regular_owned(backup)
    if any(existing):
        require(all(existing), "unmanaged or incomplete install already exists")
        old = json.loads(manifest.read_text())
        require(old.get("version") == VERSION and old.get("binary_sha256") == digest(binary)
                and old.get("config_sha256") == digest(config)
                and config.read_text() == config_text(old["hosts"]),
                "refusing to replace unmanaged or modified Rex files")
    else:
        require(not backup.exists(), "unmanaged backup already exists")

    with tempfile.TemporaryDirectory(prefix=".install-", dir=prefix) as temp:
        stage = Path(temp)
        candidate = stage / "rex"
        if args.binary:
            source = Path(args.binary)
            require(source.is_absolute() and source.is_file(), "--binary must point to an absolute local file")
            shutil.copyfile(source, candidate)
        else:
            run(["curl", "--disable", "--silent", "--fail", "--location", "--max-redirs", "5",
                 "--proto", "=https", "--proto-redir", "=https", "--max-time", "120",
                 "--output", candidate, "--", args.artifact_url], "approved Rex artifact download", timeout=125)
        binary_hash = digest(candidate)
        require(not args.sha256 or binary_hash == args.sha256.lower(), "Rex artifact SHA-256 mismatch")
        candidate.chmod(0o700)
        version = cli(candidate, "Rex version check", "version", "--json")
        require(version.get("rex_version") == args.version and version.get("platform") == target_platform
                and version.get("api_revision") == API,
                "Rex binary version, API revision or platform differs from the requested pin")
        staged_config = stage / "init.lua"
        staged_config.write_text(config_text(rows))
        report = cli(candidate, "staged Rex config check", "config", "check", "--json", staged_config)
        clean_diagnostics(report, "staged Rex config check")
        require(report.get("exists") is True, "Rex did not load the staged config")

        running = socket_present(sock) and server_status(candidate, endpoint, recover_socket=sock)
        if running and recovered:
            # The dead install may have loaded its own config into this server.
            if old:
                reload_config(candidate, endpoint)
            else:
                run([candidate, "--autostart=false", "--timeout", "5s", "-S", endpoint,
                     "server", "stop"], "stop Rex left by an interrupted install")
                running = False
        journal.unlink(missing_ok=True)
        if running:
            verify_registry(candidate, endpoint, old["hosts"] if old else [])
        new = dict(version=args.version, binary_sha256=binary_hash,
                   config_sha256=digest(staged_config), hosts=rows)
        if old == new and running:
            return

        # Keep original inodes until activation succeeds, including the previous backup.
        changed = []
        started = False
        reload_attempted = False

        def publish(replacement, destination):
            original = None
            if destination.exists():
                original = stage / ("old-" + destination.name)
                os.link(destination, original)
            changed.append((destination, original))
            replacement.replace(destination)

        staged_manifest = stage / "installed.json"
        staged_manifest.write_text(json.dumps(new, indent=2) + "\n")
        staged_journal = stage / "journal.json"
        staged_journal.write_text(json.dumps(dict(
            stage=stage.name, existing=[name for name, path in files.items() if path.exists()],
            published={"rex": binary_hash, "init.lua": new["config_sha256"],
                       "installed.json": digest(staged_manifest)})))
        staged_journal.replace(journal)

        try:
            if not old or old["binary_sha256"] != binary_hash:
                staged_binary = stage / "publish-rex"
                os.link(candidate, staged_binary)
                publish(staged_binary, binary)
            if not old or old["config_sha256"] != new["config_sha256"]:
                publish(staged_config, config)
            if not running:
                # The pinned start command handles cleanup of any stale socket.
                started = True
                # A start took up to 4.9s on a busy machine, so the usual 5s is too tight.
                info = cli(binary, "socket-only Rex start", "-S", endpoint, "server", "start",
                           "--config", config, "--state-dir", state_dir, "--tailscale=false",
                           "--json", limit="25s")
                started = info.get("started") is True
                require(socket_present(sock), "Rex did not create the private Unix socket")
                server_status(binary, endpoint)
            else:
                reload_attempted = True
                reload_config(binary, endpoint)
            verify_registry(binary, endpoint, rows)

            if old != new:
                if old:
                    previous = stage / "previous.tar"
                    with tarfile.open(previous, "w") as archive:
                        for path in (binary, config, manifest):
                            original = next((saved for dest, saved in changed if dest == path), path)
                            archive.add(original, arcname=str(path.relative_to(prefix)))
                    publish(previous, backup)
                publish(staged_manifest, manifest)
            journal.unlink()
        except BaseException:
            ignore_signals()
            restored = True
            if started:
                try:
                    if socket_present(sock):
                        run([binary, "--autostart=false", "--timeout", "5s", "-S", endpoint,
                             "server", "stop"], "stop newly started local Rex")
                except InstallError:
                    # A start that timed out can leave a socket with no server behind it. Then
                    # there is nothing to stop, and the error to report is the start's own.
                    try:
                        restored = not server_status(binary, endpoint, recover_socket=sock)
                    except (InstallError, OSError):
                        restored = False
            for destination, original in reversed(changed):
                try:
                    if original is None:
                        destination.unlink(missing_ok=True)
                    else:
                        original.replace(destination)
                except OSError:
                    restored = False
            if reload_attempted:
                try:
                    restored_binary = binary if old else candidate
                    reload_config(restored_binary, endpoint)
                    verify_registry(restored_binary, endpoint, old["hosts"] if old else [])
                except InstallError:
                    restored = False
            require(restored, "install failed and rollback could not be verified")
            journal.unlink(missing_ok=True)
            raise


def main():
    parser = argparse.ArgumentParser(
        prog="install-grok-rex.sh",
        description="Install the pinned Rex client and verify the Grok Bot account's local registry.",
        epilog="Run under the dedicated non-root account. The prefix must be inside HOME, owner-only "
               "and short enough for PREFIX/run/server.sock. To use the install, unset REX_HOME and "
               "export REX_RUNTIME_DIR=PREFIX/run, REX_CONFIG=PREFIX/config/init.lua, "
               "XDG_CONFIG_HOME=PREFIX/config and XDG_STATE_HOME=PREFIX/state. Use PREFIX/bin/rex "
               "with --autostart=false. A stopped instance can be started again by rerunning setup. "
               "On a changed successful install, PREFIX/previous.tar holds the previous bin/rex, "
               "config/init.lua and installed.json. Local verification does not contact approved hosts.",
    )
    parser.add_argument("--version", required=True, help="approved Rex version (1.0.1)")
    parser.add_argument("--prefix", required=True, help="absolute dedicated account-local install directory")
    parser.add_argument("--host", nargs=2, action="append", required=True, metavar=("LABEL", "HTTPS_ORIGIN"),
                        help="approved HTTPS host origin, without a path or credentials (repeatable)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--binary", help="absolute path to an operator-provisioned executable")
    source.add_argument("--artifact-url", help="approved HTTPS URL for the pinned raw Linux Rex executable")
    parser.add_argument("--sha256", help="independently approved 64-digit hex SHA-256 (required with --artifact-url)")
    args = parser.parse_args()

    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    require(sys.version_info >= (3, 9) and platform.system() == "Linux" and arch and os.getuid() != 0,
            "requires Python 3.9+ and a non-root Linux account on x86_64 or aarch64")
    require(args.version == VERSION, f"this installer supports Rex {VERSION}")
    require(not os.environ.get("REX_HOME"), "unset REX_HOME to use the local Rex registry")
    if args.artifact_url:
        require(https_url(args.artifact_url).path not in ("", "/")
                and args.sha256 and re.fullmatch(r"[0-9a-fA-F]{64}", args.sha256),
                "provide a versioned executable URL and its independently approved SHA-256")
    else:
        require(args.sha256 is None, "--sha256 requires --artifact-url")

    rows = host_rows(args.host)
    home = Path(os.environ["HOME"]).resolve(strict=True)
    prefix = Path(args.prefix)
    require(prefix.is_absolute() and prefix == prefix.resolve() and home in prefix.parents,
            "--prefix must be an absolute, symlink-free directory below HOME")
    require(len(os.fsencode(prefix / "run" / "login-server.sock")) < 108,
            "--prefix is too long for the Rex Unix sockets")
    os.umask(0o077)
    private_directory(prefix, parents=True)
    fd = os.open(prefix / ".install.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        require(stat.S_ISREG(os.fstat(fd).st_mode) and os.fstat(fd).st_uid == os.getuid(),
                "invalid installer lock")
        fcntl.flock(lock, fcntl.LOCK_EX)
        install(args, prefix, rows, "linux_" + arch)
    print("Local Rex installation and registry verification passed. Live reachability is pending.")


SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)


def ignore_signals():
    """A second signal must not cut the rollback short. Its Rex calls inherit this too."""
    for signum in SIGNALS:
        signal.signal(signum, signal.SIG_IGN)


def interrupted(signum, _frame):
    ignore_signals()
    raise Interrupted(f"interrupted by signal {signum}")


for signum in SIGNALS:
    signal.signal(signum, interrupted)
try:
    main()
except (InstallError, Interrupted) as error:
    sys.exit(f"install-grok-rex: {error}")
except (OSError, ValueError, KeyError, TypeError):
    sys.exit("install-grok-rex: could not read, write or validate the account-local installation")
PYTHON
