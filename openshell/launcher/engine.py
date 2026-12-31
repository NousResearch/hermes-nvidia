"""The container engine the sandbox runs on, and what the launcher asks it.

Linux: Docker, as OpenShell's Docker driver needs it. macOS: Podman (a rootless Podman machine) or Docker, each in
its own Linux virtual machine; ``podman`` when its command is there, else ``docker``, and ``ENGINE_ENV`` names one of
the two when both are. The choice follows what is installed, never what happens to run: a gateway keeps the engine
it was set up with, and an engine that is not started yet is said to be off instead of another one being taken.

A login service gets launchd's short PATH, so on a Mac the folders the engines install their commands into are
searched as well.
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

from .driver import DriverUnavailable

ENGINE_ENV = "HERMES_OPENSHELL_ENGINE"
ENGINES = ("podman", "docker")
ASK_TIMEOUT = 15.0
LOGIN_WAIT = 120.0  # how long a start waits for an engine that is still starting (a Mac's login)
LANDLOCK_MIN_ABI = 3
_MAC_FOLDERS = ("/opt/homebrew/bin", "/usr/local/bin", "/opt/podman/bin", "~/.orbstack/bin",
                "/Applications/Docker.app/Contents/Resources/bin")


def on_mac() -> bool:
    return sys.platform == "darwin"


def find(name: str) -> Optional[str]:
    """The command *name*: on PATH, and on a Mac in the engines' own folders."""
    found = shutil.which(name)
    if found or not on_mac():
        return found
    return shutil.which(name, path=os.pathsep.join(os.path.expanduser(p) for p in _MAC_FOLDERS))


def mac_engine() -> Optional[str]:
    """``podman`` or ``docker`` on this Mac; None when neither (or not the one ``ENGINE_ENV`` names) is there."""
    want = (os.environ.get(ENGINE_ENV) or "").strip().lower()
    names = (want,) if want in ENGINES else ENGINES
    return next((name for name in names if find(name)), None)


def container_cli() -> Optional[str]:
    """The engine's command, with which the launcher pulls and builds images and follows a supervisor's records."""
    if on_mac():
        name = mac_engine()
        return find(name) if name else None
    return shutil.which("docker") or shutil.which("podman")


def _ask(cli: str, *args: str, run=subprocess.run, timeout: float = ASK_TIMEOUT) -> tuple[Optional[str], str]:
    """(output, "") of a command, or (None, why it gave none)."""
    try:
        done = run([cli, *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                   timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, f"{Path(cli).name} {args[0]} did not answer within {timeout:.0f} s"
    except OSError as exc:
        return None, f"{Path(cli).name} could not run: {exc}"
    if done.returncode != 0:
        return None, f"{Path(cli).name} {args[0]} exit {done.returncode}: {(done.stderr or '').strip()[-300:]}"
    return done.stdout or "", ""


def _json(text: Optional[str]):
    try:
        return json.loads(text or "")
    except ValueError:
        return None


def facts(name: str, cli: str, *, run=subprocess.run) -> dict:
    """What the engine says of itself: ``version``, ``kernel`` and ``arch`` of the Linux it runs, ``rootless``
    (Podman). ``{"error": why}`` when it does not answer."""
    if name == "podman":
        text, why = _ask(cli, "info", "--format", "json", run=run)
        info = _json(text)
        host = info.get("host") if isinstance(info, dict) else None
        if not isinstance(host, dict):
            return {"error": why or "podman info gave no JSON"}
        return {"version": str((info.get("version") or {}).get("Version") or ""), "kernel": str(host.get("kernel") or ""),
                "arch": str(host.get("arch") or ""), "rootless": bool((host.get("security") or {}).get("rootless"))}
    text, why = _ask(cli, "info", "--format", "{{json .}}", run=run)
    info = _json(text)
    if not isinstance(info, dict) or not info.get("ServerVersion"):
        return {"error": why or "; ".join(map(str, (info or {}).get("ServerErrors") or []))
                or "docker info named no server"}
    return {"version": str(info["ServerVersion"]), "kernel": str(info.get("KernelVersion") or ""),
            "arch": str(info.get("Architecture") or ""), "system": str(info.get("OperatingSystem") or "")}


def podman_socket(cli: str, *, run=subprocess.run) -> Path:
    """The socket on this Mac that leads to the API of the Podman machine the ``podman`` command uses."""
    text, why = _ask(cli, "system", "connection", "list", "--format", "json", run=run)
    listed = [c for c in _json(text) or [] if isinstance(c, dict) and c.get("IsMachine")]
    machine = next((str(c.get("Name")) for c in listed if c.get("Default")), "")
    if not machine:
        raise DriverUnavailable("Podman's default connection is not a Podman machine on this Mac"
                                + (f" ({why})" if why else "") + ". Create one with `podman machine init`.")
    text, why = _ask(cli, "machine", "inspect", machine, run=run)
    try:
        path = Path(_json(text)[0]["ConnectionInfo"]["PodmanSocket"]["Path"])
    except (KeyError, IndexError, TypeError) as exc:
        raise DriverUnavailable(f"Podman names no socket for its machine {machine} ({why or exc!r})") from exc
    if not path.exists():
        raise DriverUnavailable("The Podman machine isn't running. Start it with `podman machine start`.")
    return path


def docker_socket(cli: str, *, run=subprocess.run) -> Path:
    """The socket of the engine the ``docker`` command talks to (its current context)."""
    named = os.environ.get("DOCKER_HOST") or ""
    if not named:
        text, _ = _ask(cli, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}", run=run)
        named = (text or "").strip()
    path = Path(named.removeprefix("unix://")) if named.startswith("unix://") else Path("/var/run/docker.sock")
    if not path.exists():
        raise DriverUnavailable("Docker isn't running. Start it, then try again.")
    return path


_USERS = Path("/Users")  # every engine shares it as it comes
_DOCKER_SHARES = tuple(Path(p) for p in ("/Users", "/Volumes", "/private", "/tmp", "/var/folders"))
_shared: dict = {}  # folder -> whether the Podman machine sees it; asked once per process


def shares(folder: Path, *, run=subprocess.run) -> bool:
    """Whether the engine's virtual machine sees *folder* of this Mac. A folder in ``/Users``: yes. Another one is
    looked up in the Podman machine, where a folder of the Mac lies on a file system of its own kind; the same path
    of the machine's own Linux (``/opt``) does not. For Docker, the folders it shares as it comes. An engine that
    does not answer leaves the question to the start (True)."""
    folder = Path(folder)
    if _USERS in folder.parents:
        return True
    if mac_engine() != "podman":
        return any(folder == p or p in folder.parents for p in _DOCKER_SHARES)
    key = str(folder)
    if key not in _shared:
        cli = find("podman")
        text, _ = _ask(cli or "podman", "machine", "ssh", f"findmnt -n -o FSTYPE -T {shlex.quote(key)} || echo none",
                       run=run)
        if text is None:
            return True
        _shared[key] = (text.split() or ["none"])[-1] in ("virtiofs", "9p", "fuse.sshfs")
    return _shared[key]


def wait_for(cli: Optional[str], *, run=subprocess.run, timeout: float = LOGIN_WAIT, sleep=time.sleep) -> bool:
    """Wait for the engine to answer: at login the launcher can start before it. False when it did not."""
    if not cli:
        return False
    deadline = time.monotonic() + timeout
    while "error" in facts(Path(cli).name, cli, run=run):
        if time.monotonic() >= deadline:
            return False
        sleep(3.0)
    return True


# Run inside the sandbox's own image, the way a sandbox runs: no network, no capabilities, not root. Prints the
# Landlock ABI of the virtual machine's kernel, and whether a file of this Mac can be seen at its own path.
_PROBE = ("import ctypes,os,sys;c=ctypes.CDLL(None,use_errno=True);c.syscall.restype=ctypes.c_long;"
          "print(c.syscall(ctypes.c_long(444),None,ctypes.c_size_t(0),ctypes.c_uint32(1)),"
          "int(os.path.isfile(sys.argv[1])))")


def probe(cli: str, image: str, python: Path, folder: Path, *, run=subprocess.run) -> dict:
    """Whether a sandbox can run in the engine's virtual machine: Landlock in its kernel, and *folder* of this Mac
    shared with it. Raises ``DriverUnavailable`` with what to do; OpenShell itself only says that the sandbox
    ended before it was ready. A kernel's version does not tell: Docker Desktop has shipped kernels newer than 6.2
    without Landlock."""
    # A name of its own each time: the virtual machine remembers for a moment that a name was not there.
    marker = Path(folder) / f".engine-probe-{os.urandom(6).hex()}"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("", encoding="utf-8")
    try:
        text, why = _ask(cli, "run", "--rm", "--network", "none", "--cap-drop", "ALL",
                         # The folder is the user's alone: in the container the user has to be the same one.
                         *(["--userns", "keep-id"] if Path(cli).name == "podman" else []), "-v", f"{folder}:{folder}:ro",
                         "--entrypoint", str(python), image, "-c", _PROBE, str(marker), run=run, timeout=90.0)
    finally:
        marker.unlink(missing_ok=True)
    words = (text or "").split()
    name = Path(cli).name.capitalize()
    if len(words) != 2:
        raise DriverUnavailable(f"{name} could not run a container with {folder} of this Mac ({why or text!r}). "
                                f"Check that {name}'s file sharing includes it.")
    abi, shared = int(words[0]), words[1] == "1"
    if abi < LANDLOCK_MIN_ABI:
        raise DriverUnavailable(f"{name}'s Linux has {'no Landlock' if abi < 0 else f'Landlock ABI {abi}'}, and "
                                f"OpenShell needs ABI {LANDLOCK_MIN_ABI}. Update {name}, or use Podman "
                                f"(`{ENGINE_ENV}=podman`).")
    if not shared:
        raise DriverUnavailable(f"{name} does not share {folder} with its Linux virtual machine. Add it to {name}'s "
                                "file sharing.")
    return {"landlock_abi": abi}
