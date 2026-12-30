"""The Linux Hermes a Mac's sandbox runs, as an image built on the user's Mac.

On Linux the sandbox runs the host's own Hermes, mounted read-only (``openshell_driver.HostRuntime``). A Mac
cannot do that: its interpreter and compiled packages are Mach-O files, and an app install keeps them in
``/Applications``, a folder the engines' virtual machines do not share. So the launcher builds an image that holds
the same Hermes for Linux: the installed source tree, copied as it is, and the packages the tree's own ``uv.lock``
names, with the extras this Hermes has (``extras``).

The image is found again by its tag, a digest of everything it is made from (``Recipe.key``): the source files,
the lock file, the extras, the Python version, the Containerfile and the pinned images below it. An updated Hermes
gives another digest, so the sandbox never runs an older Hermes than the one installed. Nothing of the profile,
no key and no setting goes into the image.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .openshell_install import InstallError, load_pins, runtime_dir

CONTAINERFILE = Path(__file__).resolve().parent.parent / "runtime" / "Containerfile.macos"
RECORD_FILE = "linux-runtime.json"
REPOSITORY = "hermes-sandbox-runtime"
LABEL_KEY = "org.nousresearch.hermes.runtime-key"
BUILD_TIMEOUT = 3600

# Where the image keeps Hermes (Containerfile.macos). Paths of the sandbox, never of this computer.
IMAGE_ROOT = Path("/opt/hermes")
IMAGE_CODE = IMAGE_ROOT / "code"
IMAGE_VENV = IMAGE_ROOT / "venv"
IMAGE_PYTHON_HOME = IMAGE_ROOT / "python"

# Left out of the copy of the source tree: what the sandbox never runs (the desktop app, packages of other
# systems, version control, build leftovers) and anything named like a key file.
_SKIP_TOP = frozenset({"apps", "node_modules", "venv", ".venv", "tests", "website", "dist", "build"})
_SKIP_ANYWHERE = frozenset({".git", "__pycache__", "node_modules", ".pytest_cache", ".ruff_cache", ".DS_Store",
                            ".venv"})
_KEY_FILE = re.compile(r"\.env(\..*)?|auth\.json.*|\.op\.env", re.IGNORECASE)
_KEPT = frozenset({".env.example"})
# Extras that stand for hardware or a login session of the Mac: a container has neither, and their packages are
# the largest of all.
_HOST_ONLY_EXTRAS = frozenset({"audio-io", "computer-use", "keychain", "voice", "wake", "wake-openwakeword",
                               "wake-porcupine", "wake-sherpa", "termux", "termux-all"})


@dataclass(frozen=True)
class Recipe:
    """Everything the image is made from."""

    code_dir: Path
    files: tuple  # the source files, relative to code_dir
    extras: tuple
    python_version: str
    base: str  # the sandbox base image's tag
    uv: str  # the pinned uv image
    key: str

    @property
    def tag(self) -> str:
        return f"{REPOSITORY}:{self.key[:20]}"


def image_python() -> Path:
    return IMAGE_VENV / "bin" / "python"


def image_real_python(version: Optional[str] = None) -> Path:
    """The executable ``image_python`` resolves to: what OpenShell sees opening a connection."""
    return IMAGE_PYTHON_HOME / "bin" / f"python{'.'.join((version or python_version()).split('.')[:2])}"


def python_version() -> str:
    """The version of the interpreter the launcher runs, which the sandbox gets as well."""
    return ".".join(str(n) for n in sys.version_info[:3])


def source_files(code_dir: Path) -> list[Path]:
    """The files of the source tree that go into the image, relative to it and sorted. Links are left out: one
    could lead anywhere on this computer."""
    out = []
    for folder, names, files in os.walk(code_dir):
        here = Path(folder)
        top = here == code_dir
        names[:] = sorted(n for n in names if n not in _SKIP_ANYWHERE and not (top and n in _SKIP_TOP)
                          and not (here / n).is_symlink())
        for name in files:
            if name in _SKIP_ANYWHERE or name.endswith((".pyc", ".pyo")):
                continue
            if _KEY_FILE.fullmatch(name) and name not in _KEPT:
                continue
            path = here / name
            if path.is_file() and not path.is_symlink():
                out.append(path.relative_to(code_dir))
    return sorted(out)


def _installed_distribution(name: str) -> bool:
    try:
        importlib.metadata.version(name)
        return True
    except importlib.metadata.PackageNotFoundError:
        return False


def extras(project: dict, have: Callable[[str], bool] = _installed_distribution) -> tuple:
    """The extras of Hermes's ``pyproject.toml`` that this Hermes has: every package an extra names is installed
    here. An extra that names no package, one that refers to other extras and one that only makes sense on the Mac
    itself (``_HOST_ONLY_EXTRAS``) is left out; the packages of an extra behind a reference come with that extra."""
    from packaging.requirements import InvalidRequirement, Requirement

    own = str(project.get("name") or "").lower()
    out = []
    for name, wanted in sorted((project.get("optional-dependencies") or {}).items()):
        if name in _HOST_ONLY_EXTRAS or not wanted:
            continue
        try:
            reqs = [Requirement(text) for text in wanted]
        except InvalidRequirement:
            continue
        reqs = [r for r in reqs if r.marker is None or r.marker.evaluate({"extra": name})]
        if reqs and all(r.name.lower() != own and have(r.name) for r in reqs):
            out.append(name)
    return tuple(out)


def recipe(code_dir: Path, base: str) -> Recipe:
    """What the image for the Hermes at *code_dir* is made from, on top of the base image *base*."""
    code_dir = Path(code_dir)
    for name in ("pyproject.toml", "uv.lock"):
        if not (code_dir / name).is_file():
            raise InstallError(f"Hermes at {code_dir} has no {name}, which says what its Linux runtime is made of; "
                               "the sandbox on macOS needs a Hermes installed from the app or the source tree")
    project = tomllib.loads((code_dir / "pyproject.toml").read_text(encoding="utf-8")).get("project") or {}
    files, wanted, version = tuple(source_files(code_dir)), extras(project), python_version()
    uv = load_pins()["linux_runtime"]["uv"]
    digest = hashlib.sha256()
    for part in (base, uv, version, " ".join(wanted), CONTAINERFILE.read_text(encoding="utf-8")):
        digest.update(part.encode("utf-8") + b"\0")
    for rel in files:
        path = code_dir / rel
        digest.update(rel.as_posix().encode("utf-8") + (b"\0x\0" if os.access(path, os.X_OK) else b"\0-\0"))
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return Recipe(code_dir=code_dir, files=files, extras=wanted, python_version=version, base=base, uv=uv,
                  key=digest.hexdigest())


def _has(cli: str, tag: str, key: str, run) -> bool:
    done = run([cli, "image", "inspect", tag], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    if done.returncode != 0:
        return False
    try:
        found = json.loads(done.stdout or "[]")[0]
        return ((found.get("Config") or {}).get("Labels") or {}).get(LABEL_KEY) == key
    except (ValueError, IndexError, AttributeError, TypeError):
        return False


def write_context(made: Recipe, folder: Path) -> None:
    """The build context: the two files the packages come from, and the source tree."""
    (folder / "deps").mkdir(parents=True)
    for name in ("pyproject.toml", "uv.lock"):
        shutil.copyfile(made.code_dir / name, folder / "deps" / name)
    for rel in made.files:
        target = folder / "code" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(made.code_dir / rel, target)
    shutil.copyfile(CONTAINERFILE, folder / "Containerfile")


def ensure_runtime_image(root: Path, container_cli: Optional[str], code_dir: Path, base: str, *,
                         run=subprocess.run) -> dict:
    """The image for the installed Hermes, built when there is none (several minutes the first time, less than one
    after a Hermes update that changed no package). *base*: the sandbox base image it stands on."""
    if not container_cli:
        raise InstallError("Podman or Docker is needed to build the sandbox's Linux runtime and was not found")
    made = recipe(code_dir, base)
    built = not _has(container_cli, made.tag, made.key, run)
    if built:
        parent = runtime_dir(root)
        parent.mkdir(parents=True, exist_ok=True)
        # Below the Hermes root, which lies in the user's home: a folder the engine can read.
        context = Path(tempfile.mkdtemp(prefix=".image-build-", dir=parent))
        try:
            write_context(made, context)
            done = run([container_cli, "build", "-f", str(context / "Containerfile"), "-t", made.tag,
                        "--build-arg", f"BASE={base}", "--build-arg", f"UV={made.uv}",
                        "--build-arg", f"PYTHON_VERSION={made.python_version}",
                        "--build-arg", f"EXTRAS={' '.join(made.extras)}",
                        "--label", f"{LABEL_KEY}={made.key}", str(context)],
                       capture_output=True, text=True, timeout=BUILD_TIMEOUT, stdin=subprocess.DEVNULL)
        finally:
            shutil.rmtree(context, ignore_errors=True)
        if done.returncode != 0:
            raise InstallError("building the sandbox's Linux runtime failed: "
                               f"{((done.stdout or '') + (done.stderr or '')).strip()[-1200:]}")
        _remove_older(container_cli, made.tag, run)
    record = {"tag": made.tag, "key": made.key, "base": base, "uv": made.uv, "python": made.python_version,
              "extras": list(made.extras), "code_dir": str(made.code_dir), "checked_at": time.time()}
    path = runtime_dir(root) / RECORD_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(record, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
    return {**record, "built": built}


def _remove_older(cli: str, keep: str, run) -> None:
    """Best effort: the images of an earlier Hermes. The engine refuses to remove one a sandbox still uses."""
    done = run([cli, "images", "--format", "{{.Repository}}:{{.Tag}}"], capture_output=True, text=True, timeout=60,
               stdin=subprocess.DEVNULL)
    for ref in (done.stdout or "").split():
        name = ref.removeprefix("localhost/")  # Podman's name for an image built here
        if name.startswith(REPOSITORY + ":") and name != keep and not name.endswith(":<none>"):
            run([cli, "image", "rm", ref], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
