"""macOS: the profile's chats (``state.db``) while its sandbox is on.

A Mac's sandbox runs in the engine's Linux virtual machine, and the profile folder is shared with it. SQLite's WAL
mode needs one kernel for everybody who has the database open, and Hermes on the Mac goes on opening the database of a
profile that runs elsewhere (its chat list). So the two never open the same file:

* ``<profile>/state.db`` is a link to ``<state>/chats/state.db`` while the sandbox is on. Hermes takes such a link when
  the user owns it and what it leads to.
* On the Mac that is the database as it was at the switch-on: older chats stay listed.
* In the sandbox a named volume of the engine is mounted on ``<state>/chats``: the database in use, on a file system of
  the virtual machine's own. OpenShell never removes a volume it did not make, so it outlives the sandbox.

``take`` moves the database in before a sandbox starts, ``give_back`` brings it out once the sandbox is gone. The
record (``RECORD``) says that the volume holds the newest chats. It is written once they are whole in the volume and
removed after the volume's database stands in the profile again. So whatever is cut off, the newest chats are behind
the link without a record and in the volume with one. A database that cannot be brought out raises ``ChatsAway``: the profile then stays switched on.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from typing import Callable, Optional

from .driver import DriverUnavailable

DB = "state.db"
SIDECARS = ("-wal", "-shm", "-journal")
FOLDER = "chats"
RECORD = "chats.json"
TIMEOUT = 600


STILL_AWAY = ("The newest chats couldn't be copied back from Podman's or Docker's virtual machine. The sandbox stays "
              "switched on. Check that the virtual machine runs, then turn it off again.")


class ChatsAway(DriverUnavailable):
    """The chats are in the virtual machine and could not be brought back."""


# Both run in the sandbox's own image, with no network. The transfer folder is only copied to and from: no database is
# opened on the shared folder.
_IN = """
import os, shutil, sys
new = "/chats/.new"
for name in os.listdir("/chats"):
    os.unlink("/chats/" + name)
with open("/move/" + sys.argv[1], "rb") as a, open(new, "wb") as b:
    shutil.copyfileobj(a, b, 1 << 20); b.flush(); os.fsync(b.fileno())
os.chmod(new, 0o600); os.rename(new, "/chats/state.db")
fd = os.open("/chats", os.O_RDONLY); os.fsync(fd)
"""
_OUT = """
import hashlib, os, sqlite3, sys
out = "/chats/.out"
for end in ("", "-wal", "-shm", "-journal"):
    if os.path.exists(out + end): os.unlink(out + end)
a = sqlite3.connect("/chats/state.db", timeout=30); b = sqlite3.connect(out)
a.backup(b); b.execute("PRAGMA journal_mode=DELETE")
said = b.execute("PRAGMA quick_check(1)").fetchone()[0]
b.close(); a.close()
if said != "ok": sys.exit("the database is damaged: " + said)
digest = hashlib.sha256()
with open(out, "rb") as a, open("/move/" + sys.argv[1], "xb") as b:
    while chunk := a.read(1 << 20):
        digest.update(chunk); b.write(chunk)
    b.flush(); os.fsync(b.fileno())
os.unlink(out); print(digest.hexdigest())
"""


def folder(state_dir) -> Path:
    """Where the link leads: the Mac's copy here, the volume in the sandbox."""
    return Path(state_dir) / FOLDER


def volume_name(state_dir) -> str:
    return "hermes-chats-" + hashlib.sha256(os.path.realpath(state_dir).encode("utf-8")).hexdigest()[:16]


def _rows(db: Path) -> Optional[list]:
    """How many chats and messages *db* holds and its last message: whether anything was said since. None for a
    database without them."""
    try:
        with closing(sqlite3.connect(db, timeout=5)) as con:
            return [con.execute("SELECT count(*) FROM sessions").fetchone()[0],
                    *con.execute("SELECT count(*), max(id) FROM messages").fetchone()]
    except sqlite3.Error:
        return None


def linked(home, state_dir) -> bool:
    try:
        return os.readlink(Path(home) / DB) == str(folder(state_dir) / DB)
    except OSError:
        return False


def away(state_dir) -> bool:
    """Whether the newest chats are in the virtual machine."""
    return os.path.lexists(Path(state_dir) / RECORD)


def own_link(state_dir, name: str, target: Optional[str]) -> bool:
    """Whether the link *name* of the profile, leading to *target*, is the one ``ChatStore`` made."""
    return name == DB and target == str(folder(state_dir) / DB) and away(state_dir)


def mount(state_dir) -> dict:
    return {"type": "volume", "source": volume_name(state_dir), "target": str(folder(state_dir)), "read_only": False}


class ChatStore:
    def __init__(self, home, state_dir, cli: Optional[str], image: str, python: Path, *,
                 run=subprocess.run, take_out: Optional[Callable[[Path], object]] = None,
                 note: Callable[[str], None] = lambda text: None):
        self.home, self.state, self.cli, self.image, self.python = Path(home), Path(state_dir), cli, image, python
        self._run, self._take_out, self._note = run, take_out, note
        self.db, self.kept, self.volume = self.home / DB, folder(state_dir) / DB, volume_name(state_dir)

    # -- the engine ---------------------------------------------------------------------------------
    def _engine(self, *args: str) -> str:
        if not self.cli:
            raise ChatsAway("Podman or Docker was not found, and this profile's chats are kept in its virtual machine")
        name = Path(self.cli).name
        try:
            done = self._run([self.cli, *args], capture_output=True, text=True, timeout=TIMEOUT, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ChatsAway(f"{name} {args[0]}: {exc}") from exc
        if done.returncode != 0:
            raise ChatsAway(f"{name} {args[0]}: {(done.stderr or done.stdout or '').strip()[-300:]}")
        return done.stdout or ""

    def _has_volume(self) -> bool:
        """Raises when the engine does not answer: silence is not an absent volume."""
        return self.volume in self._engine("volume", "ls", "--format", "{{.Name}}").split()

    def _in_vm(self, script: str, move: Path, name: str) -> str:
        podman = Path(self.cli or "").name == "podman"
        return self._engine("run", "--rm", "--network", "none", "--cap-drop", "ALL",
                            *(["--userns", "keep-id"] if podman else []),
                            "-v", f"{self.volume}:/chats", "-v", f"{move}:/move", "--entrypoint", str(self.python),
                            self.image, "-c", script, name)

    def _make_volume(self) -> None:
        if self._has_volume():  # no record: left by a move that was cut off after it had been undone
            self._engine("volume", "rm", self.volume)
        self._engine("volume", "create", self.volume)
        if Path(self.cli or "").name != "podman":  # Docker hands a new volume to root
            self._engine("run", "--rm", "--network", "none", "--user", "0", "--cap-drop", "ALL", "--cap-add", "CHOWN",
                         "-v", f"{self.volume}:/chats", "--entrypoint", "chown", self.image,
                         f"{os.getuid()}:{os.getgid()}", "/chats")

    def _transfer(self) -> tuple[Path, str]:
        """A folder for one transfer and a name never used before: the virtual machine remembers names."""
        move = self.state / "chats-move"
        shutil.rmtree(move, ignore_errors=True)
        move.mkdir(parents=True, mode=0o700)
        return move, f"{os.urandom(8).hex()}.db"

    # -- in ------------------------------------------------------------------------------------------
    def take(self) -> None:
        """Before a sandbox starts, with none running: the chats are in the volume and the profile's name for them is
        the link."""
        if away(self.state):
            if self._has_volume():
                self._note("the chats of the last session are still in the virtual machine: going on with them")
                self._link()
                return
            self._lost()
        self._regular()
        # The link first, the copy second: Hermes on the Mac stops writing through a database it had open when its
        # files move, so what it wrote is in the copy. What opens the database anew before the profile is marked
        # writes to the Mac's file, which ``give_back`` then keeps (``_mac_rows``).
        self._link()
        move, name = self._transfer()
        done = False
        try:
            with closing(sqlite3.connect(move / name)) as target:
                if self.kept.exists():
                    with closing(sqlite3.connect(f"{self.kept.absolute().as_uri()}?mode=rw", uri=True, timeout=30)) as source:
                        source.backup(target)
                target.execute("PRAGMA journal_mode=DELETE")
            (move / name).touch()  # a profile without chats: an empty file is an empty database
            rows = _rows(move / name)
            self._make_volume()
            self._in_vm(_IN, move, name)
            self._write_record(rows)
            done = True
        except sqlite3.Error as exc:
            raise DriverUnavailable(f"this profile's chats ({self.db}) could not be read: {exc}") from exc
        finally:
            shutil.rmtree(move, ignore_errors=True)
            if not done:
                self._restore_kept()

    def _write_record(self, rows) -> None:
        tmp = self.state / (RECORD + ".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"volume": self.volume, "rows": rows}, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.state / RECORD)

    def _is_link(self) -> bool:
        return linked(self.home, self.state)

    def _link(self) -> None:
        """The Mac's file (with what SQLite keeps beside it) moves behind the link. A process that still has it open
        goes on with the same file."""
        self.kept.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self._is_link():
            return
        if os.path.lexists(self.db):
            if self.kept.exists() or self.db.is_symlink():
                self._stray(self.db)  # not the file this launcher moved: made while the sandbox was on
            else:
                for end in ("", *SIDECARS):
                    if os.path.lexists(f"{self.db}{end}"):
                        os.replace(f"{self.db}{end}", f"{self.kept}{end}")
                self._readable()
        for end in SIDECARS:
            self._stray(Path(f"{self.db}{end}"))
        os.symlink(self.kept, self.db)

    def _readable(self) -> None:
        """The Mac's file leaves WAL mode when nobody has it open: SQLite on a Mac cannot open a WAL database for
        reading alone while the files beside it are not there. In use, they are."""
        if self.kept.exists():
            try:
                with closing(sqlite3.connect(self.kept, timeout=1)) as con:
                    con.execute("PRAGMA journal_mode=DELETE")
            except sqlite3.Error:
                pass

    def _stray(self, path: Path) -> None:
        if not os.path.lexists(path):
            return
        if self._take_out is not None:
            self._take_out(path)
        else:
            os.replace(path, self.state / f"{path.name}.stray-{os.urandom(4).hex()}")

    def _regular(self) -> None:
        """No record: a link of ours that is left leads to the Mac's own file, which goes back under its name."""
        if self._is_link():
            self._restore_kept()
        elif self.db.is_symlink():
            raise DriverUnavailable(f"{self.db} is a link. On a Mac the sandbox needs the profile's own file there.")

    def _restore_kept(self) -> None:
        if self._is_link():
            self.db.unlink()
        if self.kept.exists():
            self._stray(self.db)
            for end in ("", *SIDECARS):
                if os.path.lexists(f"{self.kept}{end}"):
                    os.replace(f"{self.kept}{end}", f"{self.db}{end}")

    def _keep_mac_rows(self) -> None:
        """The Mac's file is dropped when it is as it was at the switch-on; one with chats of its own is kept."""
        try:
            was = json.loads((self.state / RECORD).read_text(encoding="utf-8")).get("rows")
        except (OSError, ValueError, AttributeError):
            was = None
        if not self.kept.exists() or (was is not None and _rows(self.kept) == was):
            return
        for end in ("", *SIDECARS):
            if os.path.lexists(f"{self.kept}{end}"):
                self._stray(Path(f"{self.kept}{end}"))
        self._note("Hermes on this Mac wrote to its copy of the chats while the sandbox was on: that copy is kept in "
                   "the launcher's quarantine folder")

    def _lost(self) -> None:
        """The volume is gone (the virtual machine was made anew, volumes were pruned)."""
        self._note(f"the volume {self.volume} with the newest chats is gone from the engine: the chats are the ones "
                   "from before the sandbox was switched on")
        self._restore_kept()
        (self.state / RECORD).unlink(missing_ok=True)

    # -- out -----------------------------------------------------------------------------------------
    def give_back(self) -> bool:
        """Once the sandbox is gone: the volume's database stands in the profile. False when nothing was away."""
        if not away(self.state):
            if self._is_link():  # a start that was cut off before the chats had moved
                self._restore_kept()
            return False
        if not self._has_volume():
            self._lost()
            return True
        move, name = self._transfer()
        try:
            said = self._in_vm(_OUT, move, name).split()
            got = move / name
            if not said or hashlib.sha256(got.read_bytes()).hexdigest() != said[-1]:
                raise ChatsAway("the copy of the chats is not whole")
            os.chmod(got, 0o600)
            if not self._is_link():
                self._stray(self.db)
            for end in SIDECARS:  # a log beside another database would be read into it
                self._stray(Path(f"{self.db}{end}"))
            os.replace(got, self.db)  # takes the link's place, not its target's
        except OSError as exc:
            raise ChatsAway(f"the chats could not be put back: {exc}") from exc
        finally:
            shutil.rmtree(move, ignore_errors=True)
        self._keep_mac_rows()
        (self.state / RECORD).unlink()
        shutil.rmtree(self.kept.parent, ignore_errors=True)
        try:
            self._engine("volume", "rm", self.volume)
        except ChatsAway as exc:  # the next switch-on removes it
            self._note(f"the emptied volume {self.volume} stays: {exc}")
        self._note("the chats are back in the profile")
        return True
