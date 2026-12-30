"""macOS: the profile's chats while the sandbox is on (launcher/chat_store.py). The engine is a fake whose volume is a
folder and whose container runs the copy scripts here."""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys

import pytest

from openshell.launcher import chat_store as C
from openshell.launcher.driver import DriverUnavailable

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the profile's name for the chats is a link")


class Engine:
    def __init__(self, tmp):
        self.root, self.off, self.break_run = tmp / "volumes", False, False
        self.root.mkdir()

    def __call__(self, cmd, **_):
        args = cmd[1:]
        out, code = "", 0
        if self.off:
            return subprocess.CompletedProcess(cmd, 125, "", "connection refused")
        if args[:2] == ["volume", "ls"]:
            out = "\n".join(p.name for p in self.root.iterdir())
        elif args[:2] == ["volume", "create"]:
            (self.root / args[2]).mkdir()
        elif args[:2] == ["volume", "rm"]:
            for p in (self.root / args[2]).iterdir():
                p.unlink()
            (self.root / args[2]).rmdir()
        elif args[0] == "run":
            if self.break_run:
                return subprocess.CompletedProcess(cmd, 1, "", "no space left")
            assert args[args.index("--network") + 1] == "none"
            binds = [args[i + 1].split(":") for i, a in enumerate(args) if a == "-v"]
            script = args[args.index("-c") + 1].replace("/chats", str(self.root / binds[0][0])).replace(
                "/move", binds[1][0])
            done = subprocess.run([sys.executable, "-c", script, args[-1]], capture_output=True, text=True)
            out, code = done.stdout, done.returncode
            assert code == 0, done.stderr
        return subprocess.CompletedProcess(cmd, code, out, "")


def say(db, text):
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE IF NOT EXISTS sessions (id)")
    con.execute("CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY, content)")
    con.execute("INSERT INTO messages (content) VALUES (?)", (text,))
    con.commit()
    con.close()


def said(db):
    con = sqlite3.connect(db)
    try:
        return [row[0] for row in con.execute("SELECT content FROM messages ORDER BY id")]
    finally:
        con.close()


@pytest.fixture
def env(tmp_path):
    home, state = tmp_path / "home", tmp_path / "state"
    home.mkdir()
    state.mkdir()
    say(home / "state.db", "before")
    engine, notes = Engine(tmp_path), []

    def store():
        return C.ChatStore(home, state, "/bin/podman", "img", "/py", run=engine, note=notes.append)

    return home, state, engine, store, engine.root / C.volume_name(state) / "state.db", notes


def test_the_sandbox_and_the_mac_never_have_one_file(env):
    home, state, engine, store, inside, _ = env
    store().take()
    assert C.linked(home, state) and C.away(state) and said(home / "state.db") == ["before"]
    say(inside, "in the sandbox")
    assert said(home / "state.db") == ["before"]
    assert store().give_back() is True
    assert not (home / "state.db").is_symlink() and said(home / "state.db") == ["before", "in the sandbox"]
    assert not C.away(state) and not list(engine.root.iterdir()) and store().give_back() is False


def test_a_start_after_a_crash_goes_on_with_the_newest_chats(env):
    home, _, _, store, inside, _ = env
    store().take()
    say(inside, "newest")
    store().take()  # the launcher was killed: no give_back
    assert said(inside) == ["before", "newest"]
    store().give_back()
    assert said(home / "state.db") == ["before", "newest"]


def test_an_engine_that_is_off_keeps_the_record_and_raises(env):
    home, state, engine, store, inside, _ = env
    store().take()
    say(inside, "newest")
    engine.off = True
    with pytest.raises(C.ChatsAway):
        store().give_back()
    assert C.away(state) and C.linked(home, state)
    engine.off = False
    store().give_back()
    assert said(home / "state.db") == ["before", "newest"]


def test_a_start_that_fails_leaves_the_profile_as_it_was(env):
    home, state, engine, store, _, _ = env
    engine.break_run = True
    with pytest.raises(DriverUnavailable):
        store().take()
    assert not (home / "state.db").is_symlink() and not C.away(state) and said(home / "state.db") == ["before"]


def test_a_start_cut_off_before_the_record_is_undone(env):
    home, state, _, store, _, _ = env
    store()._link()
    assert store().give_back() is False
    assert not (home / "state.db").is_symlink() and said(home / "state.db") == ["before"]


def test_a_lost_volume_gives_the_chats_from_before(env):
    home, state, engine, store, inside, notes = env
    store().take()
    inside.unlink()
    inside.parent.rmdir()
    assert store().give_back() is True
    assert said(home / "state.db") == ["before"] and not C.away(state) and "gone" in notes[-1]


def test_what_the_mac_wrote_meanwhile_is_kept(env):
    home, state, _, store, inside, notes = env
    store().take()
    say(home / "state.db", "on the Mac")
    say(inside, "in the sandbox")
    store().give_back()
    assert said(home / "state.db") == ["before", "in the sandbox"]
    kept = [p for p in state.glob("state.db.stray-*")]
    assert any(said(p) == ["before", "on the Mac"] for p in kept) and any("is kept" in n for n in notes)


def test_a_link_the_sandbox_put_there_is_taken_out_not_followed(env, tmp_path):
    home, state, _, store, _, _ = env
    store().take()
    other = tmp_path / "other.db"
    other.write_text("mine")
    (home / "state.db").unlink()
    (home / "state.db").symlink_to(other)
    assert not C.own_link(state, "state.db", str(other))
    store().give_back()
    assert other.read_text() == "mine" and said(home / "state.db") == ["before"]


def test_a_profile_without_chats_and_one_with_a_link_of_its_own(env, tmp_path):
    home, _, _, store, inside, _ = env
    (home / "state.db").unlink()
    store().take()
    say(inside, "first")
    store().give_back()
    assert said(home / "state.db") == ["first"]
    (home / "state.db").rename(tmp_path / "mine.db")
    (home / "state.db").symlink_to(tmp_path / "mine.db")
    with pytest.raises(DriverUnavailable, match="is a link"):
        store().take()


def test_the_review_leaves_out_the_launchers_own_link(env):
    from openshell.launcher import handback

    home, state, _, store, _, _ = env
    handback.take_baseline(home, state)
    store().take()
    assert not [r for r in handback.diff(home, state)["rows"] if r["id"].startswith("link:")]
    (home / "state.db").unlink()
    (home / "state.db").symlink_to("/etc/passwd")
    assert [r["id"] for r in handback.diff(home, state)["rows"]] == ["link:state.db"]
