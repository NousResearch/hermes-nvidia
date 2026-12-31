"""Hand-back: what the sandbox changed among the files this computer trusts, and how to take it back.

While a profile's sandbox is on, the sandbox writes most of the profile's home. Once it is off, Hermes on this
computer reads that home as its own: a cron job's script, an MCP server's command, a shell hook, a secret
source's command, a model's endpoint and key. This module keeps a host-only record of those inputs as they were
when the sandbox was switched on, and compares the home with it before the profile is handed back:

* ``take_baseline``  at switch-on (never at a restart): config.yaml parsed whole, a manifest (size, sha256, mode,
  link target) of every watched file and folder, each cron job's payload, and byte copies of the small files that
  run (``handback/base/``). Watched: ``scripts``, ``hooks``, the folders this computer runs programs from
  (``PROGRAM_TREES``) and every file a setting or a cron job names, also one that is not there until later.
  Text the agent reads (skills, memories, SOUL.md) is hashed only; env files and credential stores are hashed,
  never copied.
* ``diff``           one row per changed file that runs here and per changed setting (Tier 1); counts and a list
  for the text the agent reads (Tier 2); a count for the other settings (``OTHER_SETTINGS``, ``OTHER_TEXTS``).
  Where a file has permission bits (``_MODES``), a file that runs here or a folder that holds such files is a
  row too when only those differ, and a revert sets them in place.
* ``revert``         puts the baseline's value or file back for the rows named and moves the sandbox's version
  to ``handback/held/<time>/``. In config.yaml only the row's key changes (Hermes's round-trip YAML writer:
  comments, order and quoting stay; see ``_edit_config``). ``keep`` records an answer; ``close`` ends the baseline.
* ``revert_from_copies``  a revert without the look at the whole home, for when that look cannot be made: every
  saved copy that differs from the home's file comes back, and new files leave the folders that run.
  ``revert_within`` bounds either revert in time and tells a step that is late to change nothing more.
  A configured MCP server is also the folders it runs from (beside its program, its ``cwd``, a folder an argument
  names with a flag such as ``--directory`` or hands to an interpreter, the search paths in its ``env``): the
  record holds the sha256 of every file there, in the profile and in the folders granted with
  write access. A server whose folder differs is one row, and a revert turns that server off; no file is moved.
  The same holds for a shell hook (a revert takes its approval out) and for a cron job (a revert pauses it).
  Bytecode alone beside such files is a row of its own: a revert moves it to the held folder, the entry stays on.
* ``update_baseline_for_host_write``  after the launcher itself wrote a file or a config key for the user.
* ``remember_kept`` / ``kept``  what the user kept at a hand-back, for as long as it is still in the home.
* ``stamp``          a cheap token of the watched files, for a status that is polled: it changes when the list may.

Only what the sandbox can write is compared. The folders every launch grants it read-only (``layout.
sandbox_readonly_dirs``: the plugin folders) are left out: a change there while the sandbox is on was made on this
computer (a plugin update, the bytecode Python writes beside a plugin's sources when the launcher and ``hermes``
commands import it), never by the sandbox. Bytecode in a folder the sandbox can write (``scripts/__pycache__``) is
a file like any other there, and a row.

Everything lives in ``<state_dir>/handback/`` (the launcher's state folder: outside every profile home, never
granted to a sandbox), owner-only. Nothing here follows a link: a link is recorded by its target, a link that
leads out of the home is a row of its own, and nothing is read, hashed or restored through one. No network.

What the sandbox wrote decides no more than its own rows. A settings file or a jobs file that cannot be walked (a
value of the wrong type, a file that refers to itself or is nested too deep) is one row for the whole file, restored
from its copy on a revert; the other comparisons keep their rows.

Limits, on purpose: the listing is bounded (``MAX_ENTRIES`` for each watched folder; a folder cut short is named in
``incomplete`` and is a row of its own), files over ``COPY_MAX_FILE`` are hashed but not copied, files over
``HASH_MAX_FILE`` are compared by size and time, links outside the watched folders are looked for
``LINK_WALK_DEPTH`` folders deep, and a config.yaml that is itself a link is not read (named in ``incomplete``).
"""
from __future__ import annotations

import errno
import functools
import hashlib
import io
import json
import logging
import os
import shlex
import shutil
import stat
import sys
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, Iterable, Optional

from . import chat_store
from . import held as held_files

log = logging.getLogger("openshell.handback")

STATE_DIRNAME = "handback"
VERSION = 2  # of a record. 1: a cron job's recorded payload has the fields of _JOB_FIELDS_V1; 2: those of JOB_FIELDS

# -- what is watched --------------------------------------------------------------------------------
# config.yaml: every setting that differs from the baseline is a row, and a revert puts it back. A top-level key
# that is a mapping gives one row per child (an MCP server, a provider, ``browser.executable_path``), any other
# key one row. The exception is OTHER_SETTINGS below. PER_ENTRY and WHOLE name the rows that have a label of their
# own; the keys of WHOLE are one row even when their value is a mapping.
PER_ENTRY = {"secrets": "Secret source", "mcp_servers": "MCP server", "hooks": "Shell hook",
             "quick_commands": "Quick command", "approvals": "Approvals", "plugins": "Plugins",
             "security": "Security setting", "terminal": "Terminal setting", "network": "Network setting",
             "providers": "Provider", "auxiliary": "Auxiliary model"}
WHOLE = {"hooks_auto_accept": "Shell hooks", "command_allowlist": "Approved commands", "model": "Model",
         "fallback_model": "Fallback model", "fallback_providers": "Fallback providers",
         "custom_providers": "Custom providers", "telemetry.shared_metrics": "Usage data"}
TIER1_KEYS = (*PER_ENTRY, *WHOLE)
# The other settings, which differ after a session without a row: a top-level key with everything below it, or one
# dotted path. A key is here only when its numbers and switches cannot change what this computer runs or where a
# credential is sent: how Hermes looks, its limits and its housekeeping. The first line holds what Hermes writes
# by itself, without the user asking. Every other key, a key Hermes adds later included, is a row.
OTHER_SETTINGS = frozenset({
    "_config_version", "onboarding", "monitoring.install_id",
    "display", "sessions", "session", "streaming", "compression", "logging", "human_delay", "tool_output",
    "paste_collapse_threshold", "paste_collapse_threshold_fallback", "paste_collapse_char_threshold",
    "file_read_max_chars", "context_file_max_chars", "context_file_read_timeout", "goals", "loops", "checkpoints",
    "worktrees", "database", "runtime", "max_concurrent_sessions", "max_live_sessions", "doctor", "bot_mode",
    "prompt_caching", "vision"})
# Under the other settings a number, a switch or an empty value differs without a row. A text does so only at a
# path named here: a text that Hermes checks against its own choices, or that it only shows (a theme, a mode, a
# label). A text at any other path under those keys is a row, because nothing here knows what reads it: it can be
# a command, a module, a host or a file. So is a text that Hermes looks up as a name in a module or hands to a
# formatter, such as ``logging.level`` and ``display.timestamp_format``: no check stands between such a word and
# code that can raise. A text at a named path is a row too when it is no plain word (``_plain_text``). A list is
# judged by its items, a mapping by its values (``_counted_texts``).
OTHER_TEXTS = frozenset({
    "monitoring.install_id", "onboarding.profile_build", "database.journal_mode", "compression.tail_mode",
    "compression.codex_app_server_auto", "display.resume_display", "display.busy_input_mode", "display.interface",
    "display.cli_layout", "display.memory_notifications", "display.background_process_notifications",
    "display.final_response_markdown", "display.inline_images", "display.focus_saved_tool_progress", "display.skin",
    "display.language", "display.tui_status_indicator", "display.tool_progress_grouping", "display.reasoning_style",
    "display.runtime_footer.fields", "display.pet.render_mode", "human_delay.mode", "streaming.transport",
    "streaming.cursor", "sessions.fts_optimize_notice"})
_TEXT_MAX = 64                  # characters a text at a path of OTHER_TEXTS has at most to pass as a plain word
_TEXT_DEPTH = 16                # how deep the texts under one of the other settings are looked for one by one
# Model entries are compared whole, like every entry. These names only word the row (endpoint, key, provider).
MODEL_KEYS = frozenset({"model", "fallback_model", "fallback_providers", "custom_providers", "providers", "auxiliary"})
_ENDPOINT_FIELDS = ("base_url", "url", "api")
_KEY_FIELDS = ("key_env", "api_key_env", "api_key", "key_cmd")
# A saved answer or kept record names the state of a model entry in one of two forms: by the whole entry, or by
# these fields of it alone (``_route_state``). Either form holds for the entry it names.
_MODEL_ROUTE_FIELDS = ("provider", "base_url", "key_env", "api_key_env", "api_key")
# A cron job's payload: what it runs, with what, when, how often, and where its output goes. ``repeat`` is the run
# limit (``repeat.times``), ``next_run_at`` the next run. What the scheduler writes as it works is not payload:
# the runs that happened, their results, and a next run it moved along the schedule (``_Diff._own_progress``).
_JOB_FIELDS_V1 = ("prompt", "script", "skills", "no_agent", "schedule", "workdir", "enabled_toolsets", "model",
                       "provider", "base_url", "monitor_script", "monitor_url", "interpreter", "context_from",
                       "deliver", "failure_deliver", "enabled")
JOB_FIELDS = (*_JOB_FIELDS_V1[:-1], "schedule_display", "name", "timezone", "grace_minutes", "catch_up",
              "origin", "attach_to_session", "wrap_response", "reasoning_effort", "manual_run_prompt", "repeat",
              "next_run_at", "enabled")
_NEXT_RUN_SLACK = timedelta(minutes=5)  # how far past its interval a next run still reads as the scheduler's
# A calendar schedule is read on a clock with one offset from UTC, the recorded next run's. A zone moves its
# clock by this much for daylight saving, so a next run that far past the schedule's next time reads as the
# scheduler's too.
_ZONE_SHIFT = timedelta(hours=1)
_TIME_TEXT_MAX = 64             # characters of a job's time that are read as one
_CALENDAR_TEXT_MAX = 256        # characters of a calendar expression that are read
_CALENDAR_TIMES_KEPT = 256      # next times of calendar expressions that are kept, each for one minute of the clock
CONFIG, JOBS, ALLOWLIST = "config.yaml", "cron/jobs.json", "shell-hooks-allowlist.json"
TIER1_TREES = {"scripts": "Script", "hooks": "Hook file", "plugins": "Plugin file", "desktop-plugins": "Plugin file",
               "bin": "Program file", "lsp/bin": "Program file", "node/bin": "Program file",
               "mcp-installs": "MCP install"}
# The folders this computer runs programs from by name or by a setting. The sandbox writes them (its own installs
# go there), so they are watched like ``scripts``: a new file is a row and a revert moves it out.
PROGRAM_TREES = ("bin", "lsp/bin", "node/bin", "mcp-installs")
COPIED_TREES = ("scripts", "hooks", "bin", "lsp/bin", "node/bin")  # read, hashed, and copied while the limits allow
# Whole installs with their dependencies live here, one folder each. The record has one entry for an install: the
# number of its files and a digest of their names, sizes and times (``_install_summary``). Its files are never
# read and never copied, so an install that differs is one row, and a revert moves it out whole.
LISTED_TREES = ("mcp-installs",)
# A record names the folders it covers (``trees``). A record without that list covers these.
_DEFAULT_TREES = ("scripts", "hooks", "plugins", "desktop-plugins")
TIER2_TREES = {"memories": "Memory", "skills": "Skill"}
TIER2_FILES = {"SOUL.md": "Context file"}
ENV_FILES = (".env", ".op.env")
_FALLBACK_STORES = (*ENV_FILES, "auth.json", ".anthropic_oauth.json")

MAX_ENTRIES = 50_000            # folder entries one take or diff walks in each watched folder
STOP_GRACE = 10.0               # seconds a revert that was told to stop is waited for (its one write in flight)
COPY_MAX_FILE = 8 * 1024 * 1024
# Beta decision: what a revert does with a file the profile had at switch-on, that the sandbox changed, and of which
# no copy was kept (it is over COPY_MAX_FILE, or the copies had reached COPY_MAX_TOTAL: scripts, hook files, a
# program an entry names, or config.yaml / cron/jobs.json when one of them is that large).
#   "leave"  the file stays in the profile as the sandbox changed it, and the revert's answer names it
#            (``unreverted``): the user never ends up with less than they had. The changed file still runs here.
#   "hold"   the sandbox's version is moved to the held folder and nothing takes its place (how it was before):
#            nothing the sandbox changed stays, and the profile no longer has that file.
# Credential stores are not part of this: one that changed is always taken out (the ``fixed`` rows).
NO_COPY_REVERT = "leave"
COPY_MAX_TOTAL = 128 * 1024 * 1024
HASH_MAX_FILE = 64 * 1024 * 1024
LINK_WALK_DEPTH = 3
_READERS = 8 if os.name == "nt" else 1  # files read at a time after a listing (see _Scan._read_later)
# Whether the permission bits of a file or a folder are compared and set. Windows keeps one such bit, the
# read-only attribute, which decides nothing that runs: there a mode is no row and a revert sets none.
_MODES = os.name != "nt"
# Watched folders whose permissions Hermes sets by its own rule whenever it starts on this computer (owner-only,
# or what its settings name). Such a start between switch-on and the review changes them, so they are not compared.
_MODE_SET_BY_HERMES = ("hooks",)
_MAX_REFERENCED = 200
_SWAP_RETRIES = 3               # looks at a file that was replaced (by rename) between the look and the read
_REREADS, _REREAD_PAUSE = 2, 0.05  # a settings file that does not parse is read again: a writer may be mid-way
# The lock file Hermes holds, exclusively, while it loads, changes and saves the jobs file. A revert holds it too.
JOBS_LOCK = "cron/.jobs.lock"
JOBS_LOCK_WAIT = 5.0            # seconds a revert waits for that lock before it goes on without it
_JOBS_LOCK_POLL = 0.05          # seconds between two tries for it
_SAVE_TRIES = 3                 # times a revert edits a shared file: once, and again after another command's save
SAVED_MEANWHILE = "another command is saving {}: try again"  # why a revert skipped a row after those tries
_STAMP_ENTRIES = 512            # folder entries one ``stamp`` looks at
KEPT_FILE = "kept.json"
_SYMLINK_TAG, _JUNCTION_TAG = 0xA000000C, 0xA0000003
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_FOLDER = getattr(stat, "FILE_ATTRIBUTE_DIRECTORY", 0x10)
_ABSENT = {"type": "absent"}
# The two files the sandbox and this computer share, as a row for the whole file: id prefix, kind, label.
_WHOLE_FILE = {CONFIG: ("cfgfile:", "config_file", "Settings file"), JOBS: ("cronfile:", "cron_file", "Cron jobs file")}
UNCOMPARED = "could not be compared"
NOT_REACHED = "not reached in time"  # why a revert that was told to stop skipped a row
# Why a revert left a file in the home whose held folder is on another volume: the file could not be opened or
# read, or its copy did not come out as the file is.
NOT_READ = "could not be read: make the file readable, then revert again"
NOT_COPIED = "could not be copied whole: revert again"
HELD_COPY_PIECE = 1 << 20       # bytes read at a time of a file that is copied to a held folder on another volume
LINK_NOT_MADE = "the link could not be put back"  # why a revert skipped a link of the profile's own that is gone
_LINK_TEXT_MAX = 4096           # characters of a link target that are looked at part by part (``_plain_folder``)
INDEX = "held.json"             # the index of a held folder: the rows one revert took out of the home
# Why a revert changed nothing: the index of its held folder could not be written before the first change, and
# the sandbox's version of a reminder or of a link is kept nowhere else.
NOT_INDEXED = "the sandbox's version could not be saved: free up disk space, then revert again"
INDEX_NESTING = 64              # levels of lists and mappings in a job record that an index holds
# An MCP server runs more than the file its setting names: the modules beside that file, in its ``cwd`` and in the
# folders its ``env`` puts on a search path. The record holds what each such folder contains where the sandbox can
# write it (``_program_record``), and an entry whose folder differs at the review is one row (``_Diff._programs``).
# The same holds for a shell hook (the files its command text names) and for a cron job (its ``workdir``, and its
# interpreter and its script where the job names them by a full path): ``_program_entries``.
PROGRAM_SECTIONS = {"mcp_servers": "MCP server", "hooks": "Shell hook", "cron": "Cron job"}  # their labels
PAUSED_REASON = "files it runs changed in the sandbox"  # what a job says that a revert paused
HOOKS_ACCEPTED = "hooks_auto_accept is on: Hermes runs every shell hook without its approval"
PROGRAM_PATH_VARS = ("PATH", "PYTHONPATH", "NODE_PATH")  # the names in an entry's ``env`` that list folders
# An argument names the folder a program runs from in two ways, and both are followed (``_Programs.folders_of``):
# as the value of one of these flags (``--flag <folder>`` or ``--flag=<folder>``), and as the first argument that
# is no option of one of these commands, which run the folder they are given (``python3.<n>`` is one of them
# too). A folder that any other argument names is the program's work and is not followed.
PROGRAM_FOLDER_FLAGS = ("--directory", "--project", "--cwd", "--prefix", "--dir", "-C")
PROGRAM_INTERPRETERS = ("python", "python3", "pythonw", "py", "node", "bun", "deno")
PROGRAM_ENTRIES_MAX = 200       # entries of those settings whose folders one record holds
PROGRAM_FOLDERS_MAX = 8         # folders of one entry that are compared
PROGRAM_TEXTS_MAX = 64          # texts of one entry that are followed to a folder (command, arguments, path parts)
PROGRAM_TEXT_MAX = 2048         # characters such a text has at most
PROGRAM_PATHS_MAX = 32_768      # characters of a list of folders in ``env`` that is split into its parts
# A project made with uv or npm keeps its packages beside the program (``.venv``, ``node_modules``): the limits of
# one folder and of one look hold such a project.
PROGRAM_FOLDER_ENTRIES = 20_000  # files, folders and links in one program folder that are compared
PROGRAM_RECORD_ENTRIES = 40_000  # the same for all program folders of one look, each path part looked at included
PROGRAM_BYTES = 256 * 1024 * 1024  # bytes of files that one look reads in program folders
PROGRAM_NAMES_SHOWN = 2         # changed files a row names before it counts the rest
TOO_MANY = "too many files to compare"
BYTECODE = "__pycache__"        # the folder Python writes compiled modules into, beside their sources
PROGRAM_MOVE_LOOKS = 400_000    # path parts one revert looks at on the way to the bytecode it moves out
TOO_MANY_TO_MOVE = "too many files to move"


def host_written_trees() -> tuple:
    """The watched folders the sandbox cannot write (it is granted them read-only): not compared, see the module
    docstring. To list plugin files again, return ``()`` here; every host-side write there (a plugin update,
    bytecode) is then a row at the next switch-off."""
    try:
        from .layout import sandbox_readonly_dirs

        return tuple(sandbox_readonly_dirs())
    except Exception:  # no grant list to read: everything is compared
        return ()


class _Swapped(Exception):
    """Another file is at the path than the one that was looked at (a writer replaced it by rename)."""


class _Stopped(Exception):
    """The caller of a revert stopped waiting for it: nothing more is changed in the home."""


class _NotHeld(Exception):
    """A file or a folder could not be copied whole to a held folder on another volume: it stays in the home as
    it is, and no part of a copy stays in the held folder. ``reason`` is what its row says."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _pause(seconds: float) -> None:
    time.sleep(seconds)


# -- paths ------------------------------------------------------------------------------------------

def _clean(raw) -> str:
    text = os.fspath(raw)
    if os.name == "nt":  # an extended-length prefix names the same folder; paths are compared without it
        if text.startswith("\\\\?\\UNC\\"):
            text = "\\\\" + text[8:]
        elif text.startswith("\\\\?\\"):
            text = text[4:]
    return os.path.abspath(text)


def _store(state_dir) -> Path:
    return Path(_clean(state_dir)) / STATE_DIRNAME


def _inside(home: str, path: str) -> bool:
    a, b = os.path.normcase(home), os.path.normcase(path)
    return b == a or b.startswith(a.rstrip("\\/") + os.sep)


def _resolve(path: str) -> str:
    """Where *path* leads with every link followed; for a target that does not exist, its nearest existing folder
    resolved and the rest appended (Windows leaves such a path as it was written, short names included)."""
    real = os.path.realpath(path)
    head, tail = real, []
    while not os.path.lexists(head):
        parent = os.path.dirname(head)
        if parent == head:
            break
        tail.append(os.path.basename(head))
        head = parent
    return os.path.join(os.path.realpath(head), *reversed(tail)) if tail else real


def _kind(st: os.stat_result) -> str:
    if stat.S_ISLNK(st.st_mode):
        return "link"
    if getattr(st, "st_file_attributes", 0) & _REPARSE:  # Windows: a junction is a folder that leads elsewhere
        return "link" if getattr(st, "st_reparse_tag", 0) in (_SYMLINK_TAG, _JUNCTION_TAG) else "other"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    return "file" if stat.S_ISREG(st.st_mode) else "other"


def _lstat(path) -> Optional[os.stat_result]:
    try:
        return os.lstat(path)
    except (OSError, ValueError):
        return None


def _kind_at(path) -> str:
    st = _lstat(path)
    return "absent" if st is None else _kind(st)


def _names(folder) -> list[str]:
    return [name for name, _ in _listing(folder)]


def _listing(folder) -> list[tuple[str, Optional[os.stat_result]]]:
    """``(name, lstat)`` of every entry of a folder, sorted by name; the stat is the one the listing itself gives
    (on Windows it costs no further call, and carries no file id)."""
    out = []
    try:
        with os.scandir(folder) as it:
            for entry in it:
                try:
                    out.append((entry.name, entry.stat(follow_symlinks=False)))
                except OSError:  # gone since it was listed
                    continue
    except OSError:  # gone, not a folder, or not readable
        return []
    return sorted(out, key=lambda item: item[0])


def _install_summary(path: str) -> dict:
    """What is known of one install folder without reading a file: the number of its files, and a digest of the
    name, size and time of each (of a link: where it points; a link is never followed). ``MAX_ENTRIES`` entries
    are looked at; ``cut`` says that the folder holds more than that."""
    digest, files, left, cut, stack = hashlib.sha256(), 0, MAX_ENTRIES, False, [(path, "")]
    while stack and not cut:
        folder, rel = stack.pop()
        below = []
        for name, st in _listing(folder):
            if left <= 0:
                cut = True
                break
            left -= 1
            child, kind = f"{rel}/{name}" if rel else name, _kind(st)
            if kind == "dir":
                below.append((os.path.join(folder, name), child))
                line = f"{child}\0dir"
            elif kind == "link":
                try:
                    line = f"{child}\0link\0{os.readlink(os.path.join(folder, name))}"
                except OSError:
                    line = f"{child}\0link"
            else:
                files += 1
                line = f"{child}\0{kind}\0{st.st_size}\0{st.st_mtime_ns}"
            digest.update(line.encode("utf-8", "surrogatepass") + b"\n")
        stack.extend(reversed(below))
    return {"files": files, "digest": digest.hexdigest(), **({"cut": True} if cut else {})}


def _install_state(entry: dict) -> list:
    """What of an entry at the top of a folder of installs is compared: a folder by its summary, a file by size and
    time, a link by where it points."""
    if entry["type"] == "dir":
        return ["dir", entry.get("install")]
    return [entry["type"], entry.get("link"), entry.get("size"), entry.get("mtime_ns")]


def _other_volume(exc: OSError) -> bool:
    """Whether a rename failed because the two places are on different volumes."""
    return exc.errno == errno.EXDEV or getattr(exc, "winerror", None) == 17


def _make_link(path: str, target: str, *, junction: bool = False, folder: bool = False) -> None:
    """Make a link at *path* with the target text *target*, as it is written: a junction, or a symbolic link
    (Windows asks whether it is a link to a folder: *folder*)."""
    if junction:
        import _winapi

        _winapi.CreateJunction(target, path)
    else:
        os.symlink(target, path, target_is_directory=folder)


def _plain_folder(path: str) -> bool:
    """Whether *path* is a folder on a drive of this computer that no link leads to. Each part is looked at by
    itself and nothing is followed; a share or a device is never looked at, and neither is a text longer than
    ``_LINK_TEXT_MAX``."""
    path = os.path.normpath(path)
    drive, rest = os.path.splitdrive(path)
    if len(path) > _LINK_TEXT_MAX or not os.path.isabs(path) or (os.name == "nt" and drive[1:] != ":"):
        return False
    here = drive + os.sep
    for part in filter(None, rest.split(os.sep)):
        here = os.path.join(here, part)
        if _kind_at(here) != "dir":
            return False
    return True


def _link_as_recorded(path: str, was: dict) -> None:
    """Make the link the record *was* describes at *path*, with the recorded target text (a relative target
    stays relative). On Windows the record says which of the two the link is (``junction``) and whether it
    leads to a folder (``folder``). A record without the two fields is a symbolic link, to a folder when its
    target is one at this moment (``_plain_folder``). A symbolic link needs a right most Windows users lack:
    where it is refused and the target is a folder named in full, a junction is made, which leads to the same
    place and needs no right."""
    target = was.get("link") or ""
    if not target:
        raise OSError(errno.EINVAL, "no target was recorded")
    if os.name != "nt":
        return _make_link(path, target)
    if was.get("junction"):
        return _make_link(path, target, junction=True)
    folder = was["folder"] if "folder" in was else _plain_folder(os.path.join(os.path.dirname(path), target))
    try:
        _make_link(path, target, folder=bool(folder))
    except OSError:
        if not (folder and os.path.isabs(target)):
            raise
        _make_link(path, target, junction=True)


def _recorded(found: "_Diff", rel: str) -> list:
    """``(path, entry)`` for what the record of switch-on has at *rel* and below it, in the order of the paths.
    The record's paths are sorted once for each look at a home, so this costs in step with what it finds."""
    from bisect import bisect_left

    try:
        paths = found.sorted_paths
    except AttributeError:
        paths = found.sorted_paths = sorted(found.before)
    key = found.home.fold(rel)
    below = paths[bisect_left(paths, key + "/"):bisect_left(paths, key + "0")]  # "0" is the character after "/"
    return [found.before[path] for path in ([key] if key in found.before else []) + below]


class _Home:
    """A profile home: names as Hermes writes them -> what is on disk (without case where the file system
    ignores it), and the look at one entry."""

    def __init__(self, home, case_insensitive: Optional[bool]):
        self.path = os.path.realpath(_clean(home))
        self.ci = (os.name == "nt" or sys.platform == "darwin") if case_insensitive is None else bool(case_insensitive)

    def fold(self, rel: str) -> str:
        return rel.casefold() if self.ci else rel

    def actual(self, rel: str) -> str:
        """The path on disk for *rel*; parts that do not exist keep the spelling given. A name at the top of the
        home that is the launcher's own link to a file it keeps from a running sandbox (``held.py``) gives that
        file: the list compares what the profile holds, not where the launcher put it meanwhile."""
        path = self.path
        for part in rel.split("/"):
            name = part
            if self.ci and _lstat(os.path.join(path, part)) is None:
                name = next((n for n in _names(path) if n.casefold() == part.casefold()), part)
            path = os.path.join(path, name)
        return str(held_files.source(path)) if "/" not in rel else path

    def plain_parents(self, rel: str) -> bool:
        """Whether every folder between the home and *rel* is a real folder or absent (never a link)."""
        parts = rel.split("/")[:-1]
        return all(_kind_at(self.actual("/".join(parts[:n]))) in ("dir", "absent") for n in range(1, len(parts) + 1))

    def entry(self, path: str, *, want_bytes: int = 0, known: Optional[dict] = None,
              st: Optional[os.stat_result] = None, read: bool = True) -> tuple[Optional[dict], Optional[bytes]]:
        """``(entry, bytes)`` for what is at *path*, never through a link; ``(None, None)`` when nothing is there.
        The bytes come back for a file up to *want_bytes*. *st*: the lstat, when a listing gave it. With *read*
        False a file is only looked at; ``fill`` reads it later."""
        st = st or _lstat(path)
        if st is None:
            return None, None
        kind = _kind(st)
        entry = {"type": kind, "size": st.st_size if kind == "file" else 0, "sha256": None,
                 "mode": stat.S_IMODE(st.st_mode), "mtime_ns": st.st_mtime_ns, "link": None}
        if kind == "link":
            try:
                target = os.readlink(path)
            except OSError:
                target = ""
            entry["link"] = target[4:] if target.startswith("\\\\?\\") else target
            # Which of the two a Windows link is, and whether it leads to a folder: a revert that makes the link
            # again needs both. A record without the two fields is read as well (``_link_as_recorded``).
            entry["junction"] = getattr(st, "st_reparse_tag", 0) == _JUNCTION_TAG
            entry["folder"] = bool(getattr(st, "st_file_attributes", 0) & _FOLDER)
            try:
                entry["outside"] = not _inside(self.path, _resolve(path))
            except (OSError, ValueError):
                entry["outside"] = True
        if kind != "file" or not read:
            return entry, None
        gone, data = self.fill(entry, path, st, want_bytes, known)
        return (None, None) if gone else (entry, data)

    @staticmethod
    def fill(entry: dict, path: str, st: os.stat_result, want_bytes: int = 0, known: Optional[dict] = None) -> tuple:
        """Read the file *entry* describes: its sha256 into the entry, and ``(gone, bytes)`` back (the bytes for a
        file up to *want_bytes*). *known* (an earlier entry of the same file) is trusted when size and time still
        match, so the file is not read again. A file over ``HASH_MAX_FILE`` is not read: size and time stand in."""
        if (known and not want_bytes and known.get("type") == "file" and known.get("size") == entry["size"]
                and known.get("mtime_ns") == entry["mtime_ns"]):
            entry["sha256"] = known.get("sha256")
            return False, None
        if entry["size"] > max(HASH_MAX_FILE, want_bytes):
            return False, None
        data = None
        for _ in range(_SWAP_RETRIES):
            try:
                entry["sha256"], data = _read(path, st, want_bytes)
                break
            except _Swapped:
                # A writer that replaces by rename (Hermes's own config writer does) put another file there
                # between the look and the read: look again and read that one.
                st = _lstat(path)
                if st is None:
                    return True, None
                if _kind(st) != "file":
                    break  # something else now: left unread, the entry says so
                entry.update(size=st.st_size, mode=stat.S_IMODE(st.st_mode), mtime_ns=st.st_mtime_ns)
            except FileNotFoundError:  # gone between the look and the read
                return True, None
            except OSError:
                break
        if entry["sha256"] is None:
            entry["unreadable"] = True
        return False, data


def _read(path: str, st: os.stat_result, want_bytes: int) -> tuple[Optional[str], Optional[bytes]]:
    """sha256 of a regular file (and its bytes when no larger than *want_bytes*), opened without following a
    link and checked to be the file that was looked at."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        now = os.fstat(fd)
        if not stat.S_ISREG(now.st_mode):
            return None, None  # swapped for something else in between
        if st.st_ino and now.st_ino and st.st_ino != now.st_ino:
            raise _Swapped(path)
        digest, chunks, keep, left = hashlib.sha256(), [], now.st_size <= want_bytes, now.st_size
        while left > 0:  # the size the open file has: no further read to find its end
            chunk = os.read(fd, min(left, 1 << 20))
            if not chunk:
                break
            left -= len(chunk)
            digest.update(chunk)
            if keep:
                chunks.append(chunk)
        return digest.hexdigest(), b"".join(chunks) if keep else None
    finally:
        os.close(fd)


# -- owner-only state, atomic writes ----------------------------------------------------------------

def _private_dir(root, rel: str = "") -> Path:
    """*root*/*rel*, each folder from *root* down created owner-only."""
    path = Path(root)
    path.mkdir(parents=True, exist_ok=True)
    for part in ("", *[p for p in rel.replace("\\", "/").split("/") if p]):
        if part:
            path = path / part
            path.mkdir(exist_ok=True)
        if os.name != "nt":
            with suppress(OSError):
                os.chmod(path, 0o700)
    return path


def _tighten(path) -> None:
    """Owner-only for a file or a folder moved into the state folder, and everything below it; links are left.
    So is a file with a second name: its permissions are those of that name too, which is still where it was,
    and the owner-only folders above the moved one keep everyone else from it."""
    todo = [os.fspath(path)] if os.name != "nt" else []
    while todo:
        item = todo.pop()
        st = _lstat(item)
        kind = "absent" if st is None else _kind(st)
        if kind == "dir" or (kind == "file" and st.st_nlink < 2):
            with suppress(OSError):
                os.chmod(item, 0o700 if kind == "dir" else 0o600)
        if kind == "dir":
            todo += [os.path.join(item, name) for name in _names(item)]


def _replace(src, dst) -> None:
    for attempt in range(6):
        try:
            os.replace(src, dst)
            return
        except PermissionError:  # Windows: a scanner or an indexer holds the target for a moment
            if os.name != "nt" or attempt == 5:
                raise
            time.sleep(0.05 * (attempt + 1))


def _write(path, data: bytes, mode: int = 0o600, *, sync: bool = True) -> None:
    """Write through a temp file beside *path* and a rename: the target is whole or untouched, and a link at
    *path* is replaced, never written through. *sync* False skips the flush to disk (a baseline copy: it is
    checked against its hash before it is ever used)."""
    path = os.fspath(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".handback-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            if sync:
                os.fsync(handle.fileno())
        if os.name != "nt":
            os.chmod(tmp, mode)
        _replace(tmp, path)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp)
        raise


def _write_json(path: Path, data) -> None:
    _write(path, json.dumps(data, indent=1, sort_keys=True).encode("utf-8"))


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""


def _stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _remove(path: Path) -> None:
    """Delete a file or a folder of this module's own state (never a home's)."""
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, ignore_errors=True)
    else:
        with suppress(OSError):
            os.unlink(path)


# -- config.yaml ------------------------------------------------------------------------------------

def _plain(value: Any) -> Any:
    """A parsed YAML value as JSON holds it (keys as text, dates as text), the same on both sides of a compare."""
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [_plain(v) for v in value]
        return sorted(items, key=repr) if isinstance(value, (set, frozenset)) else items
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        return "sha256:" + hashlib.sha256(value).hexdigest()
    return value.isoformat() if hasattr(value, "isoformat") else repr(value)


def _parse_config(data: Optional[bytes]) -> Optional[dict]:
    """The settings in *data*, or None when it is not a YAML mapping (an empty file is no settings)."""
    import hermes_yaml

    if data is None:
        return None
    try:
        doc = hermes_yaml.safe_load(data.decode("utf-8-sig"))
        if doc is None:
            return {}
        return _plain(doc) if isinstance(doc, dict) else None
    except Exception:  # a YAML error, bytes that are not text, or a value that holds itself or is nested too deep
        return None


def _dig(doc: Any, path: Iterable[str]) -> Any:
    for part in path:
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def _route_state(path: tuple, value: Any) -> str:
    """The state of the setting at *path* in the form that names a model entry by ``_MODEL_ROUTE_FIELDS`` alone.
    An answer in ``answers.json`` or an item of ``kept.json`` in that form holds for the entry it names."""
    def project(item: Any) -> Any:
        if isinstance(item, dict):
            return {f: item[f] for f in _MODEL_ROUTE_FIELDS if item.get(f) not in (None, "")}
        return [p for p in (project(v) for v in item) if p] if isinstance(item, list) else {}

    return _digest((project(value) or None) if path and path[0] in MODEL_KEYS else value)


def _plain_text(text: str) -> bool:
    """Whether *text* is a plain word: short, and without a slash, a backslash or a colon (no path, no address)."""
    return len(text) <= _TEXT_MAX and not any(mark in text for mark in "/\\:")


def _other_key(path: tuple) -> bool:
    """Whether *path* lies under one of the other settings (``OTHER_SETTINGS``)."""
    return path[0] in OTHER_SETTINGS or ".".join(path[:2]) in OTHER_SETTINGS


def _counted_texts(path: tuple, value: Any) -> Optional[list]:
    """What of a value under one of the other settings is compared: ``[dotted path, text]`` for every text in it
    that is at no path of ``OTHER_TEXTS`` or is no plain word there, sorted by path; None when it holds none.
    Numbers, switches and empty values are left out, so they differ without a row. A key of a mapping that is no
    plain word counts as a text of that mapping. ``_TEXT_DEPTH`` levels down a list or a mapping counts whole.
    The value is walked with a list of what is left to look at, so the cost is its size, whatever it holds."""
    found, stack = [], [(path, value, 0)]
    while stack:
        parts, item, depth = stack.pop()
        name = ".".join(parts)
        if isinstance(item, str):
            if name not in OTHER_TEXTS or not _plain_text(item):
                found.append([name, item])
        elif isinstance(item, (dict, list)) and depth >= _TEXT_DEPTH:
            found.append([name, item])
        elif isinstance(item, dict):
            for key, below in item.items():
                if not _plain_text(str(key)):
                    found.append([name, str(key)])
                stack.append(((*parts, str(key)), below, depth + 1))
        elif isinstance(item, list):
            stack.extend((parts, below, depth + 1) for below in item)
    found.sort(key=lambda pair: pair[0])
    return found or None


def _tier1(doc: dict) -> dict:
    """``path -> value`` for every setting of a parsed config that is a row when it differs. Entries are compared
    whole, so every field of a provider or a server counts. Of a value under the other settings only the texts
    that count are compared (``_counted_texts``)."""
    out = {}
    for key, value in doc.items():
        if isinstance(value, dict) and key not in WHOLE:
            for name, entry in value.items():
                path = (key, str(name))
                entry = _counted_texts(path, entry) if _other_key(path) else entry
                if entry is not None:
                    out[path] = entry
        else:
            value = _counted_texts((key,), value) if _other_key((key,)) else value
            if value is not None:
                out[(key,)] = value
    return out


def _other_settings(base: dict, now: dict, rows: set) -> list[str]:
    """Paths of the settings that differ and are no row: numbers, switches and named texts under
    ``OTHER_SETTINGS``."""
    paths = []
    for key in sorted(set(base) | set(now)):
        b, n = base.get(key), now.get(key)
        if b == n or (key,) in rows:
            continue
        if key not in WHOLE and all(v is None or isinstance(v, dict) for v in (b, n)):
            b, n = b or {}, n or {}
            paths += [f"{key}.{child}" for child in sorted(set(b) | set(n))
                      if b.get(child) != n.get(child) and (key, child) not in rows]
        else:
            paths.append(key)
    return paths


def _short(text: Any, limit: int = 96) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _host(url: Any) -> str:
    if not isinstance(url, str) or "://" not in url:
        return ""
    try:
        return urllib.parse.urlsplit(url).netloc.rpartition("@")[2]
    except ValueError:
        return ""


def _runs(value: Any) -> str:
    """What an entry starts or talks to, for the row: its command and arguments, or its server. Never a value of
    its environment or headers."""
    for item in value if isinstance(value, list) else [value]:
        if not isinstance(item, dict):
            continue
        command = item.get("command") or item.get("binary_path")
        if isinstance(command, str) and command.strip():
            args = item.get("args")
            tail = " ".join(str(a) for a in args) if isinstance(args, list) else ""
            return "runs " + _short(f"{command} {tail}")
        for key in ("url", "server_url"):
            if _host(item.get(key)):
                return "connects to " + _host(item[key])
    return ""


def _fields(projected: Any, names: tuple) -> list:
    entries = projected if isinstance(projected, list) else [projected] if isinstance(projected, dict) else []
    return sorted((f, json.dumps(v, sort_keys=True)) for entry in entries for f, v in entry.items() if f in names)


def _config_detail(path: tuple, kind: str, base: Any, now: Any) -> str:
    if kind == "config_removed":
        return "removed"
    word = "new" if kind == "config_added" else "changed"
    if path[0] in MODEL_KEYS:
        if kind == "config_added":
            return word
        if _fields(base, _ENDPOINT_FIELDS) != _fields(now, _ENDPOINT_FIELDS):
            return "endpoint changed"
        if _fields(base, _KEY_FIELDS) != _fields(now, _KEY_FIELDS):
            return "key changed"
        return "provider changed" if _fields(base, ("provider",)) != _fields(now, ("provider",)) else word
    if isinstance(now, bool):
        return "turned on" if now else "turned off"
    before = base if isinstance(base, list) else []
    if isinstance(now, list) and all(isinstance(v, (str, int, float)) for v in (*now, *before)):
        had, has = set(before), set(now)  # sets: the cost stays in step with the length of a long list
        added = ", ".join(str(v) for v in now if v not in had)
        gone = ", ".join(str(v) for v in before if v not in has)
        parts = [p for p in (f"added {_short(added)}" if added else "", f"removed {_short(gone)}" if gone else "") if p]
        return "; ".join(parts) or word
    runs = _runs(now)
    return f"{word}, {runs}" if runs else word


def _config_name(path: tuple, value: Any) -> str:
    if len(path) == 1 and path[0] in MODEL_KEYS:  # a model entry is named by where it sends requests
        entries = [e for e in (value if isinstance(value, list) else [value]) if isinstance(e, dict)]
        names = [_host(e.get("base_url")) for e in entries] + [e.get("provider") for e in entries]
        return str(next((name for name in names if name), path[0]))
    return str(path[-1]) if path[0] in PER_ENTRY and len(path) > 1 else ".".join(map(str, path))


def _edit_config(current: bytes, base: bytes, paths: list[tuple], base_doc: Optional[dict] = None) -> bytes:
    """*current* (a config.yaml) with each of *paths* set to what *base* (another config.yaml) has there, or
    removed when *base* has nothing there. Everything else in *current* stays.

    Written with the round-trip YAML editor Hermes's own config writer uses (``hermes_yaml.roundtrip_yaml``):
    comments, key order, quoting and flow style of the untouched keys survive, and a restored value arrives
    with the comments and quoting it had in *base*. What else changes (measured, and pinned by a test):
    indentation is written two-space (list items four), as every Hermes config write does, and an end-of-line
    comment keeps its column; the comment lines and blank lines that directly follow a mapping or a list that is
    replaced come from *base* with it, and those that follow a removed key go with it (the editor keeps them
    with the entry before them); a comment after a replaced plain value stays. CRLF line endings are kept."""
    import hermes_yaml
    from ruamel.yaml.comments import CommentedMap

    def load(data: bytes):
        return hermes_yaml.roundtrip_yaml().load(data.decode("utf-8-sig").replace("\r\n", "\n")) if data.strip() else None

    names: dict = {}  # id of a mapping -> (the mapping, its keys by their text): a lookup costs the same in a long file

    def find(node, name):
        if not isinstance(node, dict):
            return None
        if id(node) not in names:
            known: dict = {}
            for key in node:
                known.setdefault(str(key), key)
            names[id(node)] = (node, known)
        return names[id(node)][1].get(str(name))

    def put(node, key, value) -> None:
        node[key] = value
        if id(node) in names:
            names[id(node)][1].setdefault(str(key), key)

    def drop(node, key) -> None:
        del node[key]
        if id(node) in names:
            names[id(node)][1].pop(str(key), None)

    doc, source = load(current), load(base)
    if not isinstance(doc, CommentedMap):
        doc = CommentedMap(doc or {})
    for path in paths:
        theirs = source
        for part in path:
            key = find(theirs, part)
            theirs = theirs[key] if key is not None else None
            if theirs is None:
                break
        node, parents = doc, []
        for part in path[:-1]:
            key = find(node, part)
            if key is None or not isinstance(node[key], dict):
                if theirs is None:
                    node = None  # nothing to remove below a section that is not there
                    break
                key = part if key is None else key
                put(node, key, CommentedMap())
            parents.append((node, key))
            node = node[key]
        if node is None:
            continue
        key = find(node, path[-1])
        if theirs is not None:
            put(node, path[-1] if key is None else key, theirs)
            continue
        if key is not None:
            drop(node, key)
        for parent, name in reversed(parents):  # a section this emptied that the other file does not have
            if len(parent[name]) or _dig(base_doc or {}, [str(path[0])]) is not None:
                break
            drop(parent, name)
    out = io.StringIO()
    hermes_yaml.roundtrip_yaml().dump(doc, out)
    text = out.getvalue()
    return (text.replace("\n", "\r\n") if b"\r\n" in current else text).encode("utf-8")


# -- cron/jobs.json ---------------------------------------------------------------------------------

def _parse_jobs(data: Optional[bytes]) -> Optional[tuple[Any, list]]:
    """``(document, jobs)`` of a jobs file as Hermes reads it, or None when it is not one."""
    if data is None:
        return None
    try:
        text = data.decode("utf-8-sig")
        try:
            doc = json.loads(text)
        except ValueError:
            doc = json.loads(text, strict=False)
    except (ValueError, UnicodeDecodeError, RecursionError):  # not JSON, not text, or nested too deep to read
        return None
    jobs = doc.get("jobs") if isinstance(doc, dict) else doc
    if not isinstance(jobs, list) or not all(isinstance(job, dict) for job in jobs):
        return None
    return doc, jobs


def _job_id(job: dict, index: int) -> str:
    return str(job.get("id") or f"#{index}")


def _runnable(job: dict, v1: bool = False) -> bool:
    """Whether the scheduler runs the job: enabled, not paused, and not marked as having done all its runs (a
    record of version 1 does not look at that mark: *v1*)."""
    state = str(job.get("state") or "")
    return (bool(job.get("enabled", True)) and not (state == "paused" or bool(job.get("paused_at")))
            and (v1 or state != "completed"))


def _times(job: dict) -> Any:
    repeat = job.get("repeat")
    return repeat.get("times") if isinstance(repeat, dict) else None


def _completed(job: dict) -> Any:
    repeat = job.get("repeat")
    return (repeat.get("completed") if isinstance(repeat, dict) else None) or 0


def _ran(old: dict, job: dict) -> bool:
    """Whether the job ran since the record *old* was taken."""
    return (old.get("last_run_at"), _completed(old)) != (job.get("last_run_at"), _completed(job))


def _finished(old: dict, job: dict) -> bool:
    """Whether the job ended by itself: it did the number of runs it was limited to at switch-on."""
    times, done = _times(old), _completed(job)
    return (job.get("state") == "completed" and type(times) is int and type(done) is int and 0 < times <= done)


def _when(text: Any) -> Optional[datetime]:
    """The instant an ISO time names (one without a zone is local time), or None when it is none."""
    if not isinstance(text, str) or len(text) > _TIME_TEXT_MAX:
        return None
    try:
        return datetime.fromisoformat(text).astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _interval(job: dict) -> Optional[timedelta]:
    schedule = job.get("schedule")
    minutes = schedule.get("minutes") if isinstance(schedule, dict) and schedule.get("kind") == "interval" else None
    try:
        return timedelta(minutes=minutes) if type(minutes) in (int, float) and minutes > 0 else None
    except OverflowError:
        return None


@functools.lru_cache(maxsize=_CALENDAR_TIMES_KEPT)
def _calendar_time_after(expr: str, wall: datetime) -> Optional[datetime]:
    """The first time after *wall* (a time without a zone) that the calendar expression *expr* names, read with
    the library Hermes reads these expressions with. None when it cannot be told: that library is not
    installed, or the text is no expression."""
    try:
        from croniter import croniter

        return croniter(expr, wall).get_next(datetime)
    except Exception:
        return None


def _calendar_reach(expr: Any, recorded: Any, now: datetime) -> Optional[datetime]:
    """The latest next run the scheduler gives a calendar schedule by itself at *now*: the first time the
    expression names from now on, on the clock the recorded next run is written on (this computer's clock when
    none is recorded), with ``_NEXT_RUN_SLACK`` and ``_ZONE_SHIFT`` on either side of it. None when it cannot
    be told; an expression longer than ``_CALENDAR_TEXT_MAX`` is not read."""
    if not isinstance(expr, str) or len(expr) > _CALENDAR_TEXT_MAX:
        return None
    try:
        at = datetime.fromisoformat(recorded) if _when(recorded) is not None else datetime.now()
        zone = at.tzinfo or at.astimezone().tzinfo
        wall = (now + _NEXT_RUN_SLACK + _ZONE_SHIFT).astimezone(zone).replace(tzinfo=None, second=0, microsecond=0)
        first = _calendar_time_after(expr, wall)
        return None if first is None else first.replace(tzinfo=zone) + _ZONE_SHIFT
    except (ValueError, OverflowError, OSError):
        return None


def _next_run_moved(old: dict, job: dict) -> bool:
    """Whether the next run of a job is somewhere the scheduler does not put it. The scheduler itself moves a
    next run: after a run, and past a run that was missed, to the next time the schedule gives from that
    moment, and it takes the next run of a job that ended away. Such a move is its own. A next run that cannot
    be read is not; nor is one that is gone or earlier than recorded while the job did not run. A later one is
    read by the kind of the recorded schedule:

    * an interval: one further away than an interval from now is not the scheduler's;
    * a calendar schedule: neither is one past the first time the schedule names from now on
      (``_calendar_reach``), nor any later one when that time cannot be told;
    * a single time, and a schedule of no kind known here: the scheduler moves no next run ahead. Its own are
      the recorded instant, the time the schedule itself names (it puts a missing next run back there) and a
      moment that has come (it stamps one when a run is asked for)."""
    before, after = old.get("next_run_at"), job.get("next_run_at")
    if before == after:
        return False
    ran, was, is_now, step = _ran(old, job), _when(before), _when(after), _interval(old)
    if after is None:
        return not ran
    if is_now is None or (not ran and was is not None and is_now < was):
        return True
    now = datetime.now(timezone.utc)
    if step is not None:
        return is_now > now + step + _NEXT_RUN_SLACK
    if is_now == was or is_now <= now + _NEXT_RUN_SLACK:
        return False
    schedule = old.get("schedule") if isinstance(old.get("schedule"), dict) else {}
    if schedule.get("kind") == "cron":
        reach = _calendar_reach(schedule.get("expr"), before, now)
        return reach is None or is_now > reach
    return is_now != _when(schedule.get("run_at"))


def _payload(job: dict, v1: bool = False) -> dict:
    """What a job runs and when, as it is compared. *v1*: by the fields a record of version 1 holds."""
    fields = _JOB_FIELDS_V1 if v1 else JOB_FIELDS
    # A field of version 1 counts when it holds something; the others whenever they are set (0 and "no" say something).
    out = {f: _plain(job[f]) for f in fields if f not in ("skills", "enabled", "repeat")
           and (job.get(f) if f in _JOB_FIELDS_V1 else job.get(f) is not None)}
    if not v1 and _times(job) is not None:
        out["repeat"] = _plain(_times(job))
    skills = job.get("skills")
    # Hermes writes a list of names. Any other value is compared as it is, so the record differs and is a row.
    names = [job.get("skill")] if skills is None else list(skills) if isinstance(skills, (list, dict)) else [skills]
    names = list(dict.fromkeys(str(name) for name in names if name))
    if names:
        out["skills"] = names
    out["enabled"] = _runnable(job, v1)
    return out


def _job_runs(payload: dict) -> str:
    parts = []
    script = str(payload.get("script") or "").replace("\\", "/")
    if script:
        parts.append(script if script.startswith(("/", "~")) or ":" in script[:3] else f"scripts/{script}")
    if payload.get("prompt") and not payload.get("no_agent"):
        parts.append("a prompt")
    if payload.get("skills") and not payload.get("no_agent"):
        parts.append("skill " + ", ".join(payload["skills"]))
    return "runs " + _short(" and ".join(parts)) if parts else "runs nothing"


# -- the scan ---------------------------------------------------------------------------------------

def _credential_rels(home: _Home) -> list[str]:
    """Env files and credential stores of a home, present or not, as the launcher hides them from a sandbox."""
    try:
        from .layout import credential_paths

        found = [os.path.relpath(str(p), home.path).replace("\\", "/") for p in credential_paths(Path(home.path))]
        rels = [rel for rel in found if not rel.startswith("..")]
    except Exception:  # a core without the list: the env files and the token store at least
        rels = list(_FALLBACK_STORES)
    return sorted(set(rels) | set(ENV_FILES))


def _tree_of(rel: str) -> Optional[str]:
    """The watched folder *rel* lies in (``lsp/bin`` for ``lsp/bin/server``), or None."""
    parts = rel.split("/")
    return next((root for root in ("/".join(parts[:2]), parts[0]) if root in TIER1_TREES or root in TIER2_TREES), None)


def _referenced(home: _Home, doc: Optional[dict], jobs: Optional[list], absent: bool = False) -> list[str]:
    """Files in the home that a setting which is a row or a cron job names (a hook's script, an MCP server's
    program, a secret helper, the browser): they run when the entry does, wherever in the home they sit. With
    *absent*, also the paths such an entry names where nothing is: a program that appears there during the
    session is the sandbox's. ``_MAX_REFERENCED`` names at most."""
    texts: list[str] = []

    def collect(value):
        if isinstance(value, str):
            texts.append(value)
        elif isinstance(value, (dict, list)):
            for item in value.values() if isinstance(value, dict) else value:
                collect(item)

    doc = doc or {}
    collect([value for key, value in doc.items() if key not in OTHER_SETTINGS])
    collect([job.get(f) for job in jobs or [] for f in ("script", "monitor_script", "interpreter")])
    found: list[str] = []
    seen: set = set()
    for text in texts:
        if len(found) >= _MAX_REFERENCED:
            break
        if len(text) > 2048 or "\n" in text:
            continue
        try:
            tokens = shlex.split(text, posix=os.name != "nt")
        except ValueError:
            tokens = text.split()
        for token in dict.fromkeys([text, *tokens]):
            token = token.strip("'\"")
            for name in ("${HERMES_HOME}", "$HERMES_HOME", "%HERMES_HOME%"):
                token = token.replace(name, home.path)
            if not token or "://" in token:  # nothing, or an address: never a file of the home
                continue
            path = os.path.normpath(os.path.join(home.path, os.path.expanduser(token)))
            if not _inside(home.path, path) or os.path.normcase(path) == os.path.normcase(home.path):
                continue
            rel = os.path.relpath(path, home.path).replace("\\", "/")
            if rel in seen:
                continue
            seen.add(rel)
            kind = _kind_at(path)
            # A bare word is a name only while a file of that name is in the home; a path is one either way.
            if kind == "file" or (absent and kind == "absent" and ("/" in token or "\\" in token)):
                found.append(rel)
    return found[:_MAX_REFERENCED]


class _Scan:
    """One look at a home: the manifest of everything watched, where each entry is on disk, the bytes of the
    files that are parsed or copied, and which folders the listing did not finish. With *copies*, the bytes of the
    small files that run are kept (up to ``COPY_MAX_TOTAL``), the two shared files first."""

    def __init__(self, home: _Home, *, copies: bool = False, known: Optional[dict] = None, quick: bool = False,
                 referenced: Optional[list] = None, stores: Iterable[str] = (), leave: Iterable[str] = ()):
        """*leave*: watched folders that are not walked (the record this look is compared with has none of them)."""
        self.home, self.manifest, self.paths, self.data, self.incomplete = home, {}, {}, {}, []
        self._folded: dict[str, str] = {}
        self._known = {home.fold(rel): entry for rel, entry in (known or {}).items()} if quick else {}
        self._copy_left = COPY_MAX_TOTAL
        self._later: list[tuple] = []
        self.host_written = frozenset(home.fold(root) for root in host_written_trees())
        want = COPY_MAX_FILE if copies else 0
        self._add(CONFIG, want=COPY_MAX_FILE)
        self._add(JOBS, want=COPY_MAX_FILE)
        self._add(ALLOWLIST, want=want)
        # The sandbox cannot write the host-written folders: not compared. The program folders come last, after
        # the files that entries name, so a large install never takes the copies of what the settings run.
        self.trees = [root for root in TIER1_TREES if home.fold(root) not in self.host_written and root not in leave]
        for root in self.trees:
            if root not in PROGRAM_TREES:
                self._tree(root, tier=1, want=want if root in COPIED_TREES else 0)
        store_rels = sorted(set(_credential_rels(home)) | set(stores))
        for rel in store_rels:
            self._add(rel, store=True)
        self.config = self._parsed(CONFIG, _parse_config)
        parsed = self._parsed(JOBS, _parse_jobs)
        self.jobs = parsed[1] if parsed else None
        hidden = (*(home.fold(rel) for rel in store_rels), *self.host_written)
        for rel in _referenced(home, self.config, self.jobs) if referenced is None else referenced:
            key = home.fold(rel)
            if not any(key == store or key.startswith(store + "/") for store in hidden):
                self._add(rel, want=want, ref=True)
        for root in self.trees:
            if root in LISTED_TREES:
                self._installs(root)
            elif root in PROGRAM_TREES:
                self._tree(root, tier=1, want=want if root in COPIED_TREES else 0)
        for rel in TIER2_FILES:
            self._add(rel, tier=2)
        for root in TIER2_TREES:
            self._tree(root, tier=2, want=0)
        self._links()
        self._read_later()
        if self.manifest.get(CONFIG, _ABSENT)["type"] not in ("file", "absent"):
            self.incomplete.append(CONFIG)  # a link: not read, so its settings are not compared

    def _add(self, rel: str, path: Optional[str] = None, *, tier: int = 1, want: int = 0, store: bool = False,
             ref: bool = False, st: Optional[os.stat_result] = None, read: bool = True) -> Optional[dict]:
        """Record what is at *rel*. *path* and *st* are given by a listing, whose folders are real ones, and its
        files are read after the listing, several at a time (not at all with *read* False: an entry at the top
        of a folder of installs); a name looked up by itself is read at once, and only when no link stands between
        it and the home."""
        key = self.home.fold(rel)
        if key in self._folded:
            return self.manifest[self._folded[key]]
        walked = path is not None
        if not walked:
            if not self.home.plain_parents(rel):
                return None  # below a link: the link is the entry, nothing behind it is the profile's
            path = self.home.actual(rel)
        st = st or _lstat(path)
        if st is None:
            return None
        data = None
        if store and _kind(st) == "dir":  # a credential folder: never opened; known by being the same folder
            entry = {"type": "dir", "size": 0, "sha256": None, "mode": stat.S_IMODE(st.st_mode), "mtime_ns": 0,
                     "link": None, "ino": st.st_ino}
        else:
            want = want if st.st_size <= min(want, self._copy_left) else 0
            known = self._known.get(key) if tier == 2 else None
            entry, data = self.home.entry(path, want_bytes=want, known=known, st=st, read=not walked)
            if entry is None:
                return None
            if walked and entry["type"] == "file" and read:
                self._later.append((rel, path, st, want, known))
                self._copy_left -= st.st_size if want else 0
        entry["tier"] = tier
        entry.update({flag: True for flag, on in (("store", store), ("ref", ref)) if on})
        self._folded[key], self.manifest[rel], self.paths[rel] = rel, entry, path
        if data is not None:
            self.data[rel] = data
            self._copy_left -= len(data)
        return entry

    def _parsed(self, rel: str, parse):
        """What *parse* makes of the file at *rel* (one of the two files the sandbox and this computer share).
        A file that does not parse, or is empty, is read again a moment later, ``_REREADS`` times at most: a
        writer that truncates and rewrites in place leaves it empty or half-written for an instant, and that
        instant must not be listed as a broken settings file."""
        value, tries = parse(self.data.get(rel)), _REREADS
        while (value is None or not self.data.get(rel)) and tries:
            entry = self.manifest.get(rel)
            if entry is None or entry["type"] != "file" or entry["size"] > COPY_MAX_FILE:
                break  # absent, a link, or too large to be read at all: nothing a second look changes
            tries -= 1
            _pause(_REREAD_PAUSE)
            del self._folded[self.home.fold(rel)], self.manifest[rel], self.paths[rel]
            self._copy_left += len(self.data.pop(rel, b""))
            self._add(rel, want=COPY_MAX_FILE)
            value = parse(self.data.get(rel))
        return value

    def _read_later(self) -> None:
        """Hash (and, for a copy, read) the files the listings found. On Windows several at a time: the first open
        of a file waits on the virus scanner there, and those waits do not add up across threads (measured:
        5,000 new files in 3 to 6 s instead of 13 to 20 s, three runs). Elsewhere one at a time is the faster way."""
        def read(items):
            return [self.home.fill(self.manifest[rel], path, st, want, known) for rel, path, st, want, known in items]

        chunks = [self._later[n:n + 32] for n in range(0, len(self._later), 32)]
        if _READERS < 2 or len(chunks) < 2:
            results = [read(chunk) for chunk in chunks]
        else:
            with ThreadPoolExecutor(max_workers=_READERS) as pool:
                results = list(pool.map(read, chunks))
        for (rel, *_), (gone, data) in zip(self._later, (result for chunk in results for result in chunk)):
            if gone:  # removed while the listing went on: as if it had never been listed
                del self._folded[self.home.fold(rel)], self.manifest[rel], self.paths[rel]
            elif data is not None:
                self.data[rel] = data

    def _installs(self, root: str) -> None:
        """A folder of installs (``LISTED_TREES``): one entry for each thing at its top, ``MAX_ENTRIES`` at most. A
        folder there is an install and is recorded by its summary; nothing below it is an entry of its own, so
        the record stays small however many files an install has, and each install has a limit of its own."""
        top = self._add(root, tier=1)
        if top is None or top["type"] != "dir":
            return
        left = MAX_ENTRIES
        for name, st in _listing(self.paths[root]):
            if left <= 0:
                self.incomplete.append(root)
                return
            left -= 1
            child, path = f"{root}/{name}", os.path.join(self.paths[root], name)
            entry = self._add(child, path, tier=1, st=st, read=False)
            if entry is not None and entry["type"] == "dir" and "install" not in entry:
                entry["install"] = _install_summary(path)
                if entry["install"].get("cut"):
                    self.incomplete.append(child)

    def _tree(self, root: str, *, tier: int, want: int) -> None:
        top = self._add(root, tier=tier)
        if top is None or top["type"] != "dir":
            return
        stack, left = [(self.paths[root], root)], MAX_ENTRIES  # each watched folder has a limit of its own
        while stack:
            folder, rel = stack.pop()
            below = []
            for name, st in _listing(folder):
                if left <= 0:
                    self.incomplete.append(root)
                    return
                left -= 1
                child, path = f"{rel}/{name}", os.path.join(folder, name)
                entry = self._add(child, path, tier=tier, want=want, st=st)
                if entry is not None and entry["type"] == "dir":
                    below.append((path, child))
            stack.extend(reversed(below))

    def _links(self) -> None:
        """Links outside the watched folders, where a host process would write through them (a log file, a cache
        folder): the top of the home and a few folders down, never into a link or a credential store."""
        skip = {self.home.fold(rel) for rel in (*TIER1_TREES, *TIER2_TREES)}  # walked above, or not the sandbox's
        skip |= {self.home.fold(rel) for rel, entry in self.manifest.items() if entry.get("store")}
        level, left = [(self.home.path, "")], MAX_ENTRIES
        for depth in range(1, LINK_WALK_DEPTH + 1):
            below = []
            for folder, rel in level:
                for name, st in _listing(folder):
                    left -= 1
                    if left < 0:
                        self.incomplete.append("links")
                        return
                    child, path = f"{rel}/{name}" if rel else name, os.path.join(folder, name)
                    if self.home.fold(child) in skip or self.home.fold(child) in self._folded:
                        continue
                    kind = _kind(st)
                    if kind == "link":
                        self._add(child, path, tier=0, st=st)
                    elif kind == "dir" and depth < LINK_WALK_DEPTH:
                        below.append((path, child))
            level = below


def _same(base: dict, now: dict) -> bool:
    if base["type"] != now["type"]:
        return False
    if now["type"] == "link":
        return base.get("link") == now.get("link")
    if now["type"] != "file":
        return base.get("ino") == now.get("ino") if base.get("store") else True
    if base.get("sha256") and now.get("sha256"):
        return base["sha256"] == now["sha256"]
    return (base["size"], base["mtime_ns"], base.get("unreadable")) == (now["size"], now["mtime_ns"], now.get("unreadable"))


def _mode_of(entry: dict) -> Optional[int]:
    """The permission bits an entry holds, or None. A record holds them for every file and folder as a number
    (``"mode": 493`` is 0755); an entry without that number is read as one whose permissions are not known."""
    mode = entry.get("mode")
    return mode if type(mode) is int else None


def _mode_differs(base: dict, now: dict) -> bool:
    """Whether a file or a folder that is still one has other permissions than the record holds for it. Never on
    Windows (``_MODES``), never for a link, and never when either side holds no mode."""
    return (_MODES and base["type"] == now["type"] and now["type"] in ("file", "dir")
            and None not in (_mode_of(base), _mode_of(now)) and _mode_of(base) != _mode_of(now))


def _mode_detail(base: dict, now: dict) -> str:
    return f"permissions changed ({_mode_of(base):03o} to {_mode_of(now):03o})"


def _file_state(scan: _Scan, rel: str, parsed: Any) -> str:
    kind = scan.manifest.get(rel, _ABSENT)["type"]
    if kind != "file":
        return "absent" if kind == "absent" else "link"
    return "ok" if parsed is not None else "invalid"


# -- the folders a configured program runs from ------------------------------------------------------

def writable_folders(folders) -> list[str]:
    """The paths of the folders of a launch (``[{"path", "access"}]``, as the launcher's settings hold them) that
    the sandbox is granted with write access. A folder without ``access`` is granted that way."""
    return [os.fspath(folder["path"]) for folder in folders or []
            if isinstance(folder, dict) and folder.get("path") and str(folder.get("access", "rw")).lower() == "rw"]


def _some_entries(folder: str, limit: int) -> tuple[list, bool]:
    """``(name, lstat)`` of the entries of a folder, sorted by name, and whether the folder holds more than
    *limit*: the listing ends there, and what it gave until then is no whole answer."""
    out, seen = [], 0
    try:
        with os.scandir(folder) as it:
            for entry in it:
                seen += 1
                if seen > limit:
                    return out, True
                try:
                    out.append((entry.name, entry.stat(follow_symlinks=False)))
                except OSError:  # gone since it was listed
                    continue
    except OSError:  # gone, not a folder, or not readable: it reads as a folder that holds nothing
        return [], False
    return sorted(out, key=lambda item: item[0]), False


def _content(path: str, st: os.stat_result) -> str:
    """What names the content of a file in a program folder: its sha256, and for a file over ``HASH_MAX_FILE`` its
    size and time. The file is opened without following a link, and one byte more than the listing gave as its
    size is read at most. A file that cannot be read, that is no file once it is open, or that holds more than
    the listing said has a state of its own, which no content has."""
    if st.st_size > HASH_MAX_FILE:
        return f"size {st.st_size} time {st.st_mtime_ns}"
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return "unreadable"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return "other"
        digest, left = hashlib.sha256(), st.st_size + 1
        while left > 0:
            chunk = os.read(fd, min(left, 1 << 20))
            if not chunk:
                break
            left -= len(chunk)
            digest.update(chunk)
        return "longer than listed" if left <= 0 else digest.hexdigest()
    except OSError:
        return "unreadable"
    finally:
        os.close(fd)


def _contents(items: list) -> list:
    """``_content`` of each ``(path, lstat)``, several at a time where that is the faster way (``_READERS``)."""
    def read(chunk):
        return [_content(path, st) for path, st in chunk]

    chunks = [items[n:n + 32] for n in range(0, len(items), 32)]
    if _READERS < 2 or len(chunks) < 2:
        return [state for chunk in chunks for state in read(chunk)]
    with ThreadPoolExecutor(max_workers=_READERS) as pool:
        return [state for chunk in pool.map(read, chunks) for state in chunk]


def _interpreter(command: Any) -> bool:
    """Whether *command* is one of ``PROGRAM_INTERPRETERS``: by its base name, without ``.exe`` and without
    case. ``python3.<n>`` is one as well."""
    if not isinstance(command, str) or len(command) > PROGRAM_TEXT_MAX:
        return False
    name = command.strip("'\"").replace("\\", "/").rsplit("/", 1)[-1].lower()
    name = name[:-4] if name.endswith(".exe") else name
    return name in PROGRAM_INTERPRETERS or (name.startswith("python3.") and name[8:].isdigit())


class _Programs:
    """One look at the folders the entries of ``PROGRAM_SECTIONS`` run from, for a record or for a review. It
    holds what is left of its limits (``PROGRAM_RECORD_ENTRIES``, ``PROGRAM_BYTES``) and what it found in each
    folder, so a folder that two entries share is read once. Nothing is followed: a path is looked at part by
    part with ``lstat``, and a link on the way, a share or a device makes it one that cannot be told."""

    def __init__(self, home: _Home, writable: Iterable, covered):
        """*writable*: the folders outside the profile that the sandbox is granted with write access. *covered*:
        whether a path in the profile (as ``_Home.fold`` gives it) has a row of its own in the review."""
        self.home, self.covered = home, covered
        self.roots = [home.path]  # where the sandbox can write: the profile first
        for root in writable:
            if not isinstance(root, (str, os.PathLike)):
                continue
            root = os.path.normpath(_clean(root))
            if not any(os.path.normcase(root) == os.path.normcase(known) for known in self.roots):
                self.roots.append(root)
        self.entries, self.bytes = PROGRAM_RECORD_ENTRIES, PROGRAM_BYTES
        self._states: dict[str, dict] = {}
        self._plain: dict[str, bool] = {}

    def root_of(self, path: str) -> Optional[str]:
        """The folder the sandbox can write that holds *path*, told by the text of the two alone."""
        return next((root for root in self.roots if _inside(root, path)), None)

    def rel(self, path: str) -> Optional[str]:
        """*path* as the profile names it ("/" between its parts, "" for the profile itself); None outside it."""
        if not _inside(self.home.path, path):
            return None
        rel = os.path.relpath(path, self.home.path).replace("\\", "/")
        return "" if rel == os.curdir else rel

    def kind(self, path: str) -> str:
        """What is at *path*: ``file``, ``dir`` or ``absent``, and ``unknown`` where it cannot be told. The path
        is looked at part by part from the folder the sandbox can write that holds it, and a part that is no
        real folder ends the look: nothing behind a link is looked at. A granted folder that a link leads to
        (``_plain_folder``) is not looked at either. ``cut``: the limit of this look is reached
        (``PROGRAM_RECORD_ENTRIES``)."""
        root = self.root_of(path)
        if root is None:
            return "unknown"
        if root != self.home.path:
            if root not in self._plain:
                self._plain[root] = _plain_folder(root)
            if not self._plain[root]:
                return "unknown"
        here, kind, rest = root, "dir", os.path.relpath(path, root)
        for part in ([] if rest == os.curdir else rest.split(os.sep)):
            if kind != "dir":
                return "absent" if kind == "absent" else "unknown"
            if self.entries <= 0:
                return "cut"
            self.entries -= 1
            here = os.path.join(here, part)
            kind = _kind_at(here)
        return kind if kind in ("file", "dir", "absent") else "unknown"

    def _path(self, text: Any, base: str) -> Optional[str]:
        """The path a text of an entry names, taken from the text alone, or None when the text is not followed:
        no text, longer than ``PROGRAM_TEXT_MAX``, of more than one line, or an address. A relative path is
        taken from *base*."""
        if (not isinstance(text, str) or not text or len(text) > PROGRAM_TEXT_MAX or "\n" in text or "\0" in text
                or "://" in text):
            return None
        token = text.strip("'\"")
        for name in ("${HERMES_HOME}", "$HERMES_HOME", "%HERMES_HOME%"):
            token = token.replace(name, self.home.path)
        if not token:
            return None
        return os.path.normpath(os.path.join(base, os.path.expanduser(token)))

    def _named(self, text: Any, base: str) -> Optional[str]:
        """``_path`` of a text where that lies in a folder the sandbox can write, and None anywhere else."""
        path = self._path(text, base)
        return path if path is not None and self.root_of(path) is not None else None

    def folders_of(self, entry: Any) -> tuple[list, bool]:
        """``(folders, cut)`` for the settings of one MCP server, or of a shell hook or a cron job put as one
        (``_hook_settings``, ``_job_settings``): the folders it runs from that the sandbox can
        write, in the order the settings name them. These are its ``cwd``, the folder of each file its
        ``command`` and its ``args`` name, a folder an argument names in one of two ways (``_roles``), and the
        folders its ``env`` lists under ``PROGRAM_PATH_VARS``. A relative argument is taken from the last folder
        that a folder flag named, else from the ``cwd``, else from the profile; where that folder is outside
        what the sandbox can write, so is the argument. A folder in one of the folders the review compares file
        by file (``TIER1_TREES``) is left to those rows.
        *cut*: the entry names more texts than ``PROGRAM_TEXTS_MAX`` or more folders than
        ``PROGRAM_FOLDERS_MAX``, so what it runs from cannot be told whole."""
        if not isinstance(entry, dict):
            return [], False
        cwd = self._path(entry.get("cwd"), self.home.path)
        start = base = cwd or self.home.path
        args = entry.get("args") if isinstance(entry.get("args"), list) else []
        named = self._roles(entry.get("command"), args)
        env = entry.get("env") if isinstance(entry.get("env"), dict) else {}
        for name, value in env.items():
            if str(name).upper() in PROGRAM_PATH_VARS and isinstance(value, str) and len(value) <= PROGRAM_PATHS_MAX:
                named += [("dir", part) for part in value.split(os.pathsep)]
        cut = len(named) > PROGRAM_TEXTS_MAX
        paths = [cwd] if cwd and self.root_of(cwd) is not None else []
        for role, text in named[:PROGRAM_TEXTS_MAX]:
            if role == "flag":
                continue
            if role == "folder":
                # The value of a folder flag, compared as a ``cwd`` is. What comes after it is taken from it
                # when a folder is there; where the sandbox cannot write it, nothing is looked at.
                path = self._path(text, base)
                if path is None or len(path) > PROGRAM_TEXT_MAX:
                    continue
                kind = self.kind(path) if self.root_of(path) is not None else "outside"
                if kind == "cut":
                    cut = True
                elif kind != "file":
                    base = path if kind != "absent" else base
                    paths += [path] if kind != "outside" else []
                continue
            path = self._named(text, start if role == "dir" else base)
            if path is None:
                continue
            if role != "dir":
                kind = self.kind(path)
                if kind == "cut":
                    cut = True
                    continue
                # A program that is there, one that is named by a path and appears later, and one behind a link:
                # its folder. A bare word that names nothing is no path, and a folder is no program, unless it
                # is the folder an interpreter is given to run.
                if kind == "dir" and role == "run":
                    paths.append(path)
                    continue
                if kind == "dir" or (kind == "absent" and not ("/" in text or "\\" in text)):
                    continue
                path = os.path.dirname(path)
                if self.root_of(path) is None:
                    continue
            paths.append(path)
        found: dict[str, str] = {}
        for path in paths:
            rel = self.rel(path)
            if rel is not None and _tree_of(rel) in TIER1_TREES:
                continue
            if os.path.normcase(path) in found:
                continue
            if len(found) >= PROGRAM_FOLDERS_MAX:
                cut = True
                break
            found[os.path.normcase(path)] = path
        return list(found.values()), cut

    @staticmethod
    def _roles(command: Any, args: list) -> list:
        """``(role, text)`` for a command and each of its arguments, in their order. ``flag``: one of
        ``PROGRAM_FOLDER_FLAGS``, which names nothing itself. ``folder``: the value of such a flag, the argument
        after it or the text after its ``=``. ``run``: the first argument that is no option and no value of a
        folder flag, when the command is an interpreter (``_interpreter``): a folder there is what it runs.
        ``file``: every other text, which is followed when it names a file."""
        named, runs, value = [("file", command)], _interpreter(command), False
        for arg in args:
            name, joined, rest = arg.partition("=") if isinstance(arg, str) else ("", "", "")
            if value:
                named.append(("folder", arg))
            elif name in PROGRAM_FOLDER_FLAGS:
                named.append(("folder", rest) if joined else ("flag", arg))
            elif runs and name and not name.startswith("-"):
                named.append(("run", arg))
                runs = False
            else:
                named.append(("file", arg))
            value = named[-1][0] == "flag"
        return named

    def state(self, path: str) -> dict:
        """What the program folder *path* holds, read once for this look. ``{"files": {name: state}}``: every
        file below it by its name from the folder ("/" between the parts) with its content (``_content``), every
        link with where it points, and anything else as ``other``; a link is never followed, and a file that has
        a row of its own in the review is left out. The profile folder itself is read at its top level only.
        ``{"absent": True}``: nothing is there. ``{"unknown": True}``: it cannot be told (``kind``), or reading
        it failed. ``{"cut": True}``: it holds more entries than ``PROGRAM_FOLDER_ENTRIES``, or this look has
        reached ``PROGRAM_RECORD_ENTRIES`` or ``PROGRAM_BYTES``; no file of such a folder is read."""
        key = os.path.normcase(path)
        if key not in self._states:
            try:
                self._states[key] = self._read(path)
            except Exception:  # whatever the folder holds, it costs no more than its own rows
                self._states[key] = {"unknown": True}
        return self._states[key]

    def _read(self, path: str) -> dict:
        kind = self.kind(path)
        if kind != "dir":
            return {"absent": True} if kind == "absent" else {"cut": True} if kind == "cut" else {"unknown": True}
        prefix = self.rel(path)  # None outside the profile
        left = min(PROGRAM_FOLDER_ENTRIES, self.entries)
        states, files, stack = {}, [], [(path, "")]
        while stack:
            folder, below = stack.pop()
            listed, more = _some_entries(folder, left)
            left -= len(listed)
            self.entries -= len(listed)
            if more:
                return {"cut": True}
            for name, st in listed:
                child = f"{below}/{name}" if below else name
                if prefix is not None and self.covered(self.home.fold(f"{prefix}/{child}" if prefix else child)):
                    continue
                kind = _kind(st)
                if kind == "dir":
                    if prefix != "":
                        stack.append((os.path.join(folder, name), child))
                elif kind == "file":
                    files.append((child, os.path.join(folder, name), st))
                elif kind == "link":
                    try:
                        states[child] = f"link {os.readlink(os.path.join(folder, name))}"
                    except OSError:
                        states[child] = "link"
                else:
                    states[child] = "other"
        read = sum(st.st_size for _, _, st in files if st.st_size <= HASH_MAX_FILE)
        if read > self.bytes:
            return {"cut": True}
        self.bytes -= read
        for (child, _, _), state in zip(files, _contents([(full, st) for _, full, st in files])):
            states[child] = state
        return {"files": states}


def _hook_settings(command: str) -> Optional[dict]:
    """A shell hook's command text as the settings of a program: its first word is the command and the others
    are its arguments, split as a shell splits them. None for a text that is not followed: longer than
    ``PROGRAM_TEXT_MAX``, or of more than one line."""
    if len(command) > PROGRAM_TEXT_MAX or "\n" in command:
        return None
    try:
        words = shlex.split(command, posix=os.name != "nt")
    except ValueError:
        words = command.split()
    return {"command": words[0], "args": words[1:]} if words else None


def _job_settings(job: dict) -> dict:
    """A cron job as the settings of a program: its ``workdir`` is the folder it starts in, its interpreter is
    the command, and its scripts are arguments where the job names them by a full path. A script that is named
    in any other way is a file of ``scripts``, which the review compares file by file."""
    full = [text for text in (job.get("script"), job.get("monitor_script"))
            if isinstance(text, str) and (text.startswith(("/", "~", "\\")) or ":" in text[:3])]
    return {"cwd": job.get("workdir"), "command": job.get("interpreter"), "args": full}


def _program_entries(doc: Optional[dict], jobs: Optional[list]):
    """``(key, entry, settings)`` for every MCP server and shell hook of the settings *doc* and every cron job of
    *jobs*: the key it has in a record, what the record keeps to name it and to turn it off, and the settings
    its folders are read from (``_Programs.folders_of``). A hook is named as its approval names it: by its
    event and its command text."""
    servers = (doc or {}).get("mcp_servers")
    for name, entry in (servers.items() if isinstance(servers, dict) else ()):
        yield f"mcp_servers.{name}", {"section": "mcp_servers", "name": str(name)}, entry
    hooks = (doc or {}).get("hooks")
    for event, specs in (hooks.items() if isinstance(hooks, dict) else ()):
        for index, spec in enumerate(specs if isinstance(specs, list) else ()):
            command = spec.get("command") if isinstance(spec, dict) else None
            if isinstance(command, str) and command.strip():
                command = command.strip()
                yield (f"hooks.{event}.{index}",
                       {"section": "hooks", "name": f"{event}: {command}"[:200], "event": str(event),
                        "command": command[:PROGRAM_TEXT_MAX], "path": ["hooks", str(event)]},
                       _hook_settings(command))
    for index, job in enumerate(jobs or []):
        job_id = _job_id(job, index)
        yield (f"cron.{job_id}", {"section": "cron", "name": str(job.get("name") or job_id)[:200], "job": job_id,
                                  "path": ["cron", job_id]}, _job_settings(job))


def _without_approvals(data: Optional[bytes], pairs: set) -> tuple[Optional[bytes], bool]:
    """``(bytes, readable)``: the hook approvals file *data* without the approvals of the hooks *pairs* (event
    and command text). The bytes are None when it holds none of them. *readable* is False when *data* is no
    approvals file as Hermes writes it: nothing is made from it then."""
    try:
        doc = json.loads(data.decode("utf-8-sig"))
        approvals = doc["approvals"]
        if not isinstance(approvals, list):
            return None, False
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return None, False
    kept = [item for item in approvals
            if not (isinstance(item, dict) and isinstance(item.get("event"), str)
                    and isinstance(item.get("command"), str) and (item["event"], item["command"]) in pairs)]
    if len(kept) == len(approvals):
        return None, True
    doc["approvals"] = kept
    try:
        return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8"), True
    except (TypeError, UnicodeEncodeError):  # keys that do not sort, or half of a surrogate pair in some value
        return json.dumps(doc, indent=2).encode("ascii"), True


def _jobs_paused(parsed: Optional[tuple], ids: set) -> tuple[Optional[bytes], set]:
    """``(bytes, there)`` for a jobs file (``_parse_jobs``) with the jobs *ids* paused the way ``hermes cron
    pause`` leaves a job: not enabled, in the state ``paused``, with the time and ``PAUSED_REASON``. *there*:
    those of *ids* that the file holds. The bytes are None when none of them is there to run."""
    if parsed is None:
        return None, set()
    doc, jobs = parsed
    there, paused = set(), False
    for index, job in enumerate(jobs):
        job_id = _job_id(job, index)
        if job_id not in ids:
            continue
        there.add(job_id)
        if _runnable(job):
            job.update(enabled=False, state="paused", paused_at=datetime.now().astimezone().isoformat(),
                       paused_reason=PAUSED_REASON)
            paused = True
    if not paused:
        return None, there
    whole = doc if isinstance(doc, dict) else jobs
    try:
        return json.dumps(whole, indent=2, ensure_ascii=False).encode("utf-8"), there
    except UnicodeEncodeError:  # half of a surrogate pair in some value: written escaped, as it was read
        return json.dumps(whole, indent=2).encode("ascii"), there


def _program_record(home: _Home, doc: Optional[dict], jobs: Optional[list], writable: Iterable, covered) -> dict:
    """What a record holds of the folders the configured programs run from. ``roots``: where the sandbox can
    write (the profile, then the folders granted with write access). ``entries``: for each entry of
    ``_program_entries`` that runs from such a folder (``PROGRAM_ENTRIES_MAX`` at most) its section, its name
    and its folders, with ``cut`` when it names more than is followed. ``folders``: what each of those folders
    held (``_Programs.state``). Nothing is copied."""
    look = _Programs(home, writable, covered)
    entries: dict = {}
    for key, entry, settings in _program_entries(doc, jobs):
        if len(entries) >= PROGRAM_ENTRIES_MAX:
            break
        try:
            folders, cut = look.folders_of(settings)
        except Exception:  # its settings cannot be walked: what it runs from cannot be told
            folders, cut = [], True
        if folders or cut:
            entries[key] = {**entry, "folders": folders, **({"cut": True} if cut else {})}
    folders = {path: look.state(path) for entry in entries.values() for path in entry["folders"]}
    return {"roots": look.roots, "entries": entries, "folders": folders}


# -- baseline ---------------------------------------------------------------------------------------

def is_open(state_dir) -> bool:
    """Whether a baseline is open for the profile whose launcher state folder is *state_dir*."""
    return (_store(state_dir) / "baseline.json").is_file()


def take_baseline(home, state_dir, *, replace: bool = False, case_insensitive: Optional[bool] = None,
                  writable: Iterable = ()) -> dict:
    """Record *home* as it is now. Call at switch-on, before the launcher starts, never at a restart: an open
    baseline is kept as it is (``taken`` False) unless *replace*, so a home the sandbox has already had is
    never taken for the user's. ``baseline.json`` is written last: a take that fails leaves no baseline.
    *writable*: the folders outside the profile that the launch grants the sandbox with write access
    (``writable_folders``). The folders a configured MCP server runs from are recorded in the profile and in
    those folders (``_program_record``)."""
    started = time.monotonic()
    store = _store(state_dir)
    if is_open(state_dir) and not replace:
        base = _read_json(store / "baseline.json") or {}
        return {"taken": False, "open": True, "taken_at": base.get("taken_at"), "incomplete": base.get("incomplete", [])}
    _private_dir(store)
    for leftover in ("baseline.json", "base", "answers.json"):
        _remove(store / leftover)
    where = _Home(home, case_insensitive)
    scan = _Scan(where, copies=True)
    made = set()
    for rel, data in scan.data.items():
        if os.path.dirname(rel) not in made:
            _private_dir(store / "base", os.path.dirname(rel))
            made.add(os.path.dirname(rel))
        _write(store / "base" / rel, data, sync=False)
        scan.manifest[rel]["copy"] = True
    jobs: dict = {}
    for index, job in enumerate(scan.jobs or []):
        jobs.setdefault(_job_id(job, index), _payload(job))
    rowed = {where.fold(rel) for rel, entry in scan.manifest.items() if entry.get("tier") == 1}
    try:
        programs = _program_record(where, scan.config, scan.jobs, writable, rowed.__contains__)
    except Exception as exc:  # never in the way of a switch-on: the record then holds no program folder
        log.warning("hand-back: the folders the configured programs run from could not be recorded (%s)",
                    _cause(exc))
        programs = {"roots": [where.path], "entries": {}, "folders": {}}
    base = {"version": VERSION, "taken_at": _stamp(), "home": where.path, "case_insensitive": where.ci,
            "config": {"state": _file_state(scan, CONFIG, scan.config), "doc": scan.config},
            "cron": {"state": _file_state(scan, JOBS, scan.jobs), "jobs": jobs},
            "manifest": scan.manifest, "incomplete": scan.incomplete, "trees": scan.trees, "programs": programs,
            "limits": {"entries": MAX_ENTRIES, "copy_file": COPY_MAX_FILE, "copy_total": COPY_MAX_TOTAL,
                       "hash_file": HASH_MAX_FILE, "link_depth": LINK_WALK_DEPTH}}
    _write_json(store / "baseline.json", base)
    files = [entry["tier"] for entry in scan.manifest.values() if entry["type"] == "file"]
    return {"taken": True, "open": True, "taken_at": base["taken_at"], "tier1": files.count(1), "tier2": files.count(2),
            "copied": len(scan.data), "incomplete": scan.incomplete, "seconds": round(time.monotonic() - started, 3)}


def close(state_dir) -> dict:
    """End the baseline: the next switch-on takes a new one. What was held stays."""
    store = _store(state_dir)
    if not is_open(state_dir):
        return {"closed": False}
    os.unlink(store / "baseline.json")  # first: from here on nothing is open
    for leftover in ("base", "answers.json"):
        _remove(store / leftover)
    return {"closed": True}


def held(state_dir) -> list[dict]:
    """What earlier reverts moved out of the home, oldest first: ``[{"dir", "at", "rows"}]``, read from the index
    of each held folder (``INDEX``). Every row is given with ``revert``, which says how far its revert came. An
    index holds its rows in one of two forms. With ``revert``: ``pending`` for a row that was about to be
    reverted when the index was written (the entry holds the sandbox's version as it was listed, and the revert
    did not record how the row ended), and ``done`` for a row that was reverted. Without it: that index is
    written once, after its rows were reverted, and each of its rows reads as ``done``. (``state`` is the row's
    own, in both forms: the digest the list gave it.)"""
    root, found = _store(state_dir) / "held", []
    for name in _names(root):
        index = _read_json(root / name / INDEX)
        if isinstance(index, dict):
            rows = index.get("rows") if isinstance(index.get("rows"), list) else []
            found.append({"dir": name, **index, "rows": [{**row, "revert": row.get("revert") or "done"}
                                                         for row in rows if isinstance(row, dict)]})
    return found


# -- diff -------------------------------------------------------------------------------------------

def _digest(state: Any) -> str:
    """Names a row's subject as it is now: an answer, and a kept record, hold for that state only."""
    return hashlib.sha256(json.dumps(state, sort_keys=True, default=repr).encode("utf-8")).hexdigest()[:20]


def _file_row_state(now: dict, mode: bool = False) -> list:
    """What names a file row as it is. With *mode* (the row is one of permissions that differ) the permission
    bits are part of it; a row without such a difference is named as an answer saved for it names it."""
    state = [now["type"], now.get("sha256"), now.get("link"), now.get("size"), now.get("ino")]
    return [*state, _mode_of(now)] if mode else state


def _row(row_id: str, kind: str, label: str, name: str, detail: str, *, tier: int = 1, can_restore: bool = True,
         fixed: bool = False, state: Any = None, **private) -> dict:
    return {"id": row_id, "kind": kind, "tier": tier, "label": label, "name": name, "detail": detail, "answer": None,
            "can_restore": can_restore, "fixed": fixed, "state": _digest(state),
            **{f"_{k}": v for k, v in private.items()}}


def _public(row: dict) -> dict:
    return {k: v for k, v in row.items() if not k.startswith("_")}


class _Diff:
    """The baseline and the home side by side: Tier 1 rows, Tier 2 items, the other settings that differ."""

    def __init__(self, home, state_dir, quick: bool = False, listed: bool = True):
        """*listed* False: no look at the whole home is made. The rows are the saved copies the home's files
        differ from and the new files of the folders that run (``_from_copies``), for a revert without a list."""
        self.store = _store(state_dir)
        self.base = _read_json(self.store / "baseline.json")
        self.open = isinstance(self.base, dict) and isinstance(self.base.get("manifest"), dict)
        if not self.open:
            return
        self.home = _Home(home, self.base.get("case_insensitive"))
        before = self.base["manifest"]
        self.before = {self.home.fold(rel): (rel, entry) for rel, entry in before.items()}
        self.rows, self.items, self.other, self.base_doc = [], [], [], {}
        self.installs: set = set()  # the installs that are a row: a file inside one is no second row
        # A record has no entry of a folder it does not cover, so every file there would read as new. Such a
        # folder is not compared against that record, and ``incomplete`` names it.
        walked = self.base.get("trees")
        self.unrecorded = sorted(set(TIER1_TREES) - set(walked if isinstance(walked, list) else _DEFAULT_TREES))
        if not listed:
            self.now, self.incomplete = {}, sorted(set(self.base.get("incomplete") or []))
            self._from_copies()
            self._programs()
            self.rows.sort(key=lambda row: row["id"])
            return
        self.scan = _Scan(self.home, known=before, quick=quick, referenced=self._named(),
                          stores=[rel for rel, e in before.items() if e.get("store")], leave=self.unrecorded)
        self.now = {self.home.fold(rel): (rel, entry) for rel, entry in self.scan.manifest.items()}
        self.incomplete = sorted(set(self.base.get("incomplete") or []) | set(self.scan.incomplete))
        self._part(self._config, CONFIG)
        self._part(self._cron, JOBS)
        self._files()
        self._programs()
        unrecorded = [root for root in self.unrecorded if self.home.fold(root) not in self.scan.host_written]
        self.incomplete = sorted(set(self.incomplete) | set(unrecorded))
        answers = _read_json(self.store / "answers.json") or {}
        for row in self.rows:
            saved = answers.get(row["id"])
            if (isinstance(saved, dict) and saved.get("state") in (row["state"], row.get("_route"))
                    and not row["fixed"]):
                row["answer"] = saved.get("answer")
        self.rows.sort(key=lambda row: row["id"])
        self.items.sort(key=lambda row: row["id"])

    def pair(self, rel: str) -> tuple[dict, dict]:
        key = self.home.fold(rel)
        return self.before.get(key, (rel, _ABSENT))[1], self.now.get(key, (rel, _ABSENT))[1]

    def _named(self) -> list[str]:
        """The files the settings and cron jobs of the record name: the ones it holds an entry of, and the paths
        they name where nothing was at switch-on (a program that appears there is a row)."""
        named = [rel for rel, entry in self.base["manifest"].items() if entry.get("ref")]
        doc, jobs = self.base["config"].get("doc"), self.base["cron"].get("jobs")
        try:
            named += _referenced(self.home, doc if isinstance(doc, dict) else {},
                                 list(jobs.values()) if isinstance(jobs, dict) else [], absent=True)
        except Exception:  # the record's own settings cannot be walked: the entries it holds are compared
            pass
        return list(dict.fromkeys(named))

    def _whole(self, rel: str, detail: str) -> None:
        """One row for the whole of a shared file: a revert puts its copy back."""
        was, now = self.pair(rel)
        prefix, kind, label = _WHOLE_FILE[rel]
        self.rows.append(_row(prefix + rel, kind, label, rel, detail, rel=rel,
                              state=[now["type"], now.get("sha256"), now.get("link")],
                              can_restore=bool(was.get("copy")) or was["type"] == "absent"))

    def _part(self, compare, rel: str) -> None:
        """Run the comparison of one shared file. The sandbox writes that file, so a value in it that the comparison
        cannot walk must cost no more than the file's own rows: they give way to one row for the whole file, and
        the other comparisons keep theirs. A file that is byte for byte as it was at switch-on is no row."""
        mark = len(self.rows)
        try:
            compare()
        except Exception:
            del self.rows[mark:]
            if rel == CONFIG:
                self.other = []
            was, now = self.pair(rel)
            if "absent" in (was["type"], now["type"]) or not _same(was, now):
                self._whole(rel, UNCOMPARED)

    def _from_copies(self) -> None:
        """The rows of a revert without a list: each file a copy was kept of that is gone or differs from that copy,
        each file in the folders that run (``COPIED_TREES``) that the record does not have, each install that is
        new or differs (``LISTED_TREES``), and each program a setting names that was not there at switch-on. A
        folder whose listing was cut short at switch-on, or that the record does not cover, is left out: its new
        files cannot be told from the profile's own. A
        folder with more entries than ``MAX_ENTRIES`` is one row for the folder (``folder_cut``) in place of a row
        for each new file, so the sandbox cannot make the list longer than that."""
        for key, (rel, was) in sorted(self.before.items()):
            if not was.get("copy"):
                continue
            now = (self.home.entry(self.home.actual(rel))[0] if self.home.plain_parents(rel) else None) or _ABSENT
            same = now is not _ABSENT and _same(was, now)
            mode = rel not in _WHOLE_FILE and _mode_differs(was, now)
            if same and not mode:
                continue
            if rel in _WHOLE_FILE:
                self.now[key] = (rel, now)
                self._whole(rel, "removed" if now is _ABSENT else "changed")
                continue
            what = "removed" if now is _ABSENT else "changed"
            label = "Program file" if was.get("ref") else TIER1_TREES.get(rel.split("/")[0], "File")
            detail = _mode_detail(was, now) if same else f"{what}, {_mode_detail(was, now)}" if mode else what
            self.rows.append(_row(f"file:{rel}", f"file_{what}", label, rel, detail,
                                  state=_file_row_state(now, mode), rel=rel, **({"chmod": True} if same else {})))
        for rel in self._named():
            if self.home.fold(rel) not in self.before and self.home.plain_parents(rel):
                now = self.home.entry(self.home.actual(rel), read=False)[0]
                if now is not None and now["type"] == "file" and _tree_of(rel) is None:
                    self.rows.append(_row(f"file:{rel}", "file_new", "Program file", rel, "new",
                                          state=_file_row_state(now), rel=rel))
        for root in LISTED_TREES:
            if root in self.incomplete or root in self.unrecorded or _kind_at(self.home.actual(root)) != "dir":
                continue
            for name, st in _listing(self.home.actual(root))[:MAX_ENTRIES]:
                child, path = f"{root}/{name}", os.path.join(self.home.actual(root), name)
                now = self.home.entry(path, st=st, read=False)[0] or _ABSENT
                if now["type"] == "dir":
                    now = {**now, "install": _install_summary(path)}
                self._install(child, self.before.get(self.home.fold(child), (child, _ABSENT))[1], now, set())
        for root in COPIED_TREES:
            if root in self.incomplete or root in self.unrecorded or _kind_at(self.home.actual(root)) != "dir":
                continue
            stack, mark, left = [(self.home.actual(root), root)], len(self.rows), MAX_ENTRIES
            while stack:
                folder, rel = stack.pop()
                for name, st in _listing(folder):
                    left -= 1
                    child, path = f"{rel}/{name}", os.path.join(folder, name)
                    if _kind(st) == "dir":
                        stack.append((path, child))
                    elif self.home.fold(child) not in self.before:
                        now = self.home.entry(path, st=st, read=False)[0] or _ABSENT
                        self.rows.append(_row(f"file:{child}", "file_new", TIER1_TREES[root], child, "new",
                                              state=_file_row_state(now), rel=child))
                if left < 0:
                    del self.rows[mark:]
                    self.rows.append(_row(f"folder:{root}", "folder_cut", "Folder", root, "too many files to compare",
                                          state=[root, "cut"], rel=root))
                    break

    def _config(self) -> None:
        was, now = self.pair(CONFIG)
        state, doc = self.base["config"]["state"], self.base["config"].get("doc")
        if now["type"] == "file" and self.scan.config is not None and state in ("ok", "absent"):
            self.base_doc = doc if state == "ok" and isinstance(doc, dict) else {}
            old, new = _tier1(self.base_doc), _tier1(self.scan.config)
            changed = {path for path in set(old) | set(new) if old.get(path) != new.get(path)}
            for path in changed:
                b, n = old.get(path), new.get(path)
                # By the setting itself: under the other settings *b* and *n* hold only the texts that count.
                was_set, is_set = _dig(self.base_doc, path) is not None, _dig(self.scan.config, path) is not None
                kind = "config_added" if not was_set else "config_removed" if not is_set else "config_changed"
                label = PER_ENTRY.get(path[0]) or WHOLE.get(".".join(path)) or "Setting"
                shown = _dig(self.scan.config if n is not None else self.base_doc, path)
                self.rows.append(_row("cfg:" + ".".join(map(str, path)), kind, label, _config_name(path, shown),
                                      _config_detail(path, kind, b, n), state=n, path=path,
                                      route=_route_state(path, n),
                                      can_restore=bool(was.get("copy")) or state == "absent"))
            self.other = _other_settings(self.base_doc, self.scan.config, changed)
            return
        if was["type"] == now["type"] == "absent" or ("absent" not in (was["type"], now["type"]) and _same(was, now)):
            return  # as it was at switch-on, readable or not
        self._whole(CONFIG, "removed" if now["type"] == "absent" else "replaced by a link" if now["type"] != "file"
                    else "not valid YAML" if self.scan.config is None else "changed")

    def _saved_jobs(self) -> Optional[dict]:
        """``id -> record`` of the jobs file as it was copied at switch-on, or None when no copy is at hand."""
        entry = self.pair(JOBS)[0]
        data = _read_bytes(self.store / "base" / JOBS) if entry.get("copy") else b""
        if not entry.get("copy") or hashlib.sha256(data).hexdigest() != entry.get("sha256"):
            return None
        parsed = _parse_jobs(data)
        if parsed is None:
            return None
        saved: dict = {}
        for index, job in enumerate(parsed[1]):
            saved.setdefault(_job_id(job, index), job)
        return saved

    @staticmethod
    def _own_progress(old: dict, job: dict) -> set:
        """The payload fields whose difference is the scheduler's own doing since switch-on: a next run it moved
        (the job ran, or a missed run was passed over), and a job that ended at the limit it had."""
        quiet = set()
        if not _next_run_moved(old, job):
            quiet.add("next_run_at")
        if _finished(old, job):
            quiet.add("enabled")
        return quiet

    def _cron(self) -> None:
        was, now = self.pair(JOBS)
        recorded = self.base["cron"].get("jobs") or {}
        if now["type"] == "absent":
            if was["type"] == "file" and recorded:
                self._whole(JOBS, "removed")  # the jobs that ran from it are gone with it
            return
        readable = now["type"] == "file" and self.scan.jobs is not None
        if not readable or self.base["cron"]["state"] not in ("ok", "absent"):
            if was["type"] == "absent" or not _same(was, now):
                self._whole(JOBS, "changed" if readable else "not valid JSON" if now["type"] == "file"
                            else "replaced by a link")
            return
        # The copy of the jobs file holds every field of a job. Without one (the file was too large to copy) the
        # payloads of the record are compared, by the fields they hold.
        saved = self._saved_jobs()
        v1 = saved is None and int(self.base.get("version") or 1) < 2
        fields = _JOB_FIELDS_V1 if v1 else JOB_FIELDS
        present = set()
        for index, job in enumerate(self.scan.jobs):
            job_id = _job_id(job, index)
            present.add(job_id)
            record = saved.get(job_id) if saved is not None else None
            known = record is not None or job_id in recorded
            try:
                payload = _payload(job, v1)
                old = _payload(record) if record is not None else recorded.get(job_id)
                quiet = self._own_progress(record, job) if record is not None else {"next_run_at"}
                differ = [f for f in fields if old is None or (old.get(f) != payload.get(f) and f not in quiet)]
                if not differ:
                    continue
                if not known or "next_run_at" not in differ:
                    payload.pop("next_run_at", None)  # the scheduler moves it: no part of what was answered for
                detail = (f"changed ({', '.join(differ)}), {_job_runs(payload)}" if known
                          else f"new, {_job_runs(payload)}")
                name, state = _short(job.get("name") or job_id, 60), payload
            except Exception:  # a value of this record cannot be walked: the record is a row all the same
                name, state, detail = _short(job_id, 60), [job_id, now.get("sha256")], UNCOMPARED
            self.rows.append(_row(f"cron:{job_id}", "cron_changed" if known else "cron_new", "Cron job", name,
                                  detail, state=state, job=job_id, can_restore=not known or bool(was.get("copy"))))
        for job_id in (saved if saved is not None else recorded):
            if job_id not in present:
                record = saved[job_id] if saved is not None else {}
                old = _payload(record) if saved is not None else recorded[job_id]
                self.rows.append(_row(f"cron:{job_id}", "cron_removed", "Cron job",
                                      _short(record.get("name") or job_id, 60), f"removed, {_job_runs(old)}",
                                      state=["removed"], job=job_id, can_restore=saved is not None))

    def _files(self) -> None:
        cut = set(self.incomplete)
        for key in sorted(set(self.before) | set(self.now)):
            try:
                self._file(key, cut)
            except Exception:  # what was recorded of this one file cannot be compared: a row, and the others go on
                rel, was = self.before.get(key) or self.now[key]
                self.rows.append(_row(f"file:{rel}", "file_changed", "File", rel, UNCOMPARED, state=[rel], rel=rel,
                                      can_restore=bool(was.get("copy"))))
        for root in TIER1_TREES:
            if root in cut and self.home.fold(root) not in self.scan.host_written:
                # More files than one listing takes: the files both looks saw are compared above, the rest is
                # this row. A revert moves out every file of the folder that the record does not have.
                self.rows.append(_row(f"folder:{root}", "folder_cut", "Folder", root, "too many files to compare",
                                      state=[root, "cut"], rel=root))

    def _file(self, key: str, cut: set) -> None:
        rel, was = self.before.get(key, (None, _ABSENT))
        now_rel, now = self.now.get(key, (None, _ABSENT))
        rel, known = rel or now_rel, was if was is not _ABSENT else now
        same_link = was["type"] == "link" and was.get("link") == now.get("link")
        if now["type"] == "link" and chat_store.own_link(self.store.parent, rel, now.get("link")):
            return  # macOS: the launcher's own link to the chats, there while the sandbox is on
        if now["type"] == "link" and now.get("outside") and not same_link:
            # A revert takes the link out and puts back what the record has in its place. A file there of which
            # no copy was kept does not come back, and the row says so before it is answered.
            copies = all(entry.get("copy") for _, entry in _recorded(self, rel) if entry["type"] == "file")
            self.rows.append(_row(f"link:{rel}", "link_outside", "Link", rel, "points outside the profile",
                                  can_restore=copies, state=now.get("link"), rel=rel, target=now.get("link")))
            return
        store = bool(was.get("store") or now.get("store"))
        if rel in (CONFIG, JOBS) or not known.get("tier"):
            return  # the two shared files have their own rows; elsewhere only a link leading out counts
        if key.split("/")[0] in self.scan.host_written:
            return  # the sandbox cannot write there, whether or not the record names them
        tree = _tree_of(rel)
        if tree in LISTED_TREES and rel.count("/") == tree.count("/") + 1:
            return self._install(rel, was, now, cut)
        if tree in LISTED_TREES and self.home.fold("/".join(rel.split("/")[:tree.count("/") + 2])) in self.installs:
            return  # a program a setting names inside an install that is a row: that row covers it
        # Permissions are compared for the files that run here and the folders that hold them. Not for a
        # credential store: where there are permission bits, the sandbox is kept from these files. Not for the
        # text the agent reads: its permissions decide nothing that runs here.
        mode = (not store and known["tier"] == 1 and rel not in _MODE_SET_BY_HERMES and _mode_differs(was, now))
        if not store and "dir" in (was["type"], now["type"]) and (was["type"] == now["type"] or _ABSENT in (was, now)):
            if mode:  # a folder that is there with other permissions is a row of its own, beside those of its files
                self.rows.append(_row(f"file:{rel}", "file_changed", "Folder", rel, _mode_detail(was, now),
                                      state=_file_row_state(now, True), rel=rel, chmod=True))
            return  # a folder that is there, came or went: its files are the rows
        same = was is not _ABSENT and now is not _ABSENT and _same(was, now)
        if same and not mode:
            return
        what = "new" if was is _ABSENT else "removed" if now is _ABSENT else "changed"
        if (_tree_of(rel) or rel.split("/")[0]) in cut and what != "changed":
            return  # the listing did not finish there: only what both looks saw is compared
        state = _file_row_state(now, mode)
        if store:
            # Beta decision: every credential store that changed is a row that is always reverted (``fixed``),
            # the sign-in store (auth.json) included, although only the env files have a pinned copy to come
            # back from: a replaced store is moved to the held folder and the user signs in again; a removed
            # one cannot be brought back. Where the sandbox cannot write these files at all (Linux masks
            # them) such a change came from a host process. To treat them otherwise, change this branch (or
            # pin the store beside the env files).
            folder = "dir" in (was["type"], now["type"])
            label = "Env file" if rel in ENV_FILES else "Credential folder" if folder else "Credential file"
            word = {"new": "created", "changed": "replaced", "removed": "removed"}[what]
            self.rows.append(_row(f"env:{rel}", f"env_{word}", label, rel, word, fixed=True, state=state, rel=rel,
                                  can_restore=what == "new"))
        elif known["tier"] == 1:
            label = ("Program file" if known.get("ref") else "Hook approvals" if rel == ALLOWLIST
                     else TIER1_TREES.get(_tree_of(rel) or "", "File"))
            # A file that differs in nothing but its permissions needs no copy: a revert sets them in place.
            detail = _mode_detail(was, now) if same else f"{what}, {_mode_detail(was, now)}" if mode else what
            self.rows.append(_row(f"file:{rel}", f"file_{what}", label, rel, detail, state=state, rel=rel,
                                  can_restore=(same or what == "new" or bool(was.get("copy"))
                                               or was["type"] == "link"), **({"chmod": True} if same else {})))
        else:
            label = TIER2_FILES.get(rel) or TIER2_TREES.get(rel.split("/")[0], "File")
            self.items.append(_row(f"t2:{rel}", f"file_{what}", label, rel, what, tier=2, state=state, rel=rel,
                                   can_restore=what == "new"))

    def _install(self, rel: str, was: dict, now: dict, cut: set) -> None:
        """One row for an entry at the top of a folder of installs that is new, differs or is gone. Its detail
        says how the number of files differs: what changed in which file is not known, by name, size and time."""
        if was is not _ABSENT and now is not _ABSENT and _install_state(was) == _install_state(now):
            return
        what = "new" if was is _ABSENT else "removed" if now is _ABSENT else "changed"
        if _tree_of(rel) in cut and what != "changed":
            return  # the listing of the folder of installs did not finish: only what both looks saw is compared

        def files(count: int) -> str:
            return f"{count:,} file" if count == 1 else f"{count:,} files"

        detail = what
        if what == "new" and now["type"] == "dir":
            detail = f"new, {files((now.get('install') or {}).get('files') or 0)}"
        elif what == "changed" and was["type"] == now["type"] == "dir":
            had, has = ((entry.get("install") or {}).get("files") or 0 for entry in (was, now))
            detail = ("changed: files differ in name, size or time" if had == has
                      else f"changed: {files(abs(has - had))} {'more' if has > had else 'fewer'}")
        self.installs.add(self.home.fold(rel))
        self.rows.append(_row(f"install:{rel}", f"install_{what}", TIER1_TREES[_tree_of(rel)], rel, detail,
                              state=_install_state(now) if now is not _ABSENT else ["absent"], rel=rel,
                              can_restore=what != "removed"))

    def _programs(self) -> None:
        """One row for each entry of the record whose program folders differ from what the record holds of them
        (``_program_record``). Only the entries and the folders of the record are looked at, within the limits
        of one look (``_Programs``): an entry the sandbox added is a settings row and costs no walk here, and an
        entry whose setting the sandbox changed or removed still has its folders compared. A record holds
        ``programs`` or does not: one without it gives no such row."""
        record = self.base.get("programs")
        entries = record.get("entries") if isinstance(record, dict) else None
        if not isinstance(entries, dict) or not isinstance(record.get("folders"), dict):
            return
        # A file with a row of its own is no part of an entry's row: what the record holds an entry of, what
        # this look found among the files that settings name, and what the rows so far name.
        rowed = {key for known in (self.before, self.now) for key, (_, entry) in known.items()
                 if entry.get("tier") == 1}
        rowed |= {self.home.fold(row["_rel"]) for row in self.rows if isinstance(row.get("_rel"), str)}
        roots = record.get("roots") if isinstance(record.get("roots"), list) else []
        look = _Programs(self.home, roots[1:], rowed.__contains__)
        for key, entry in entries.items():
            try:
                row = self._program(str(key), entry, record["folders"], look)
            except Exception:  # what the record or a folder holds cannot be compared: a row all the same
                section, _, name = str(key).partition(".")
                row = _row(f"prog:{key}", "program_changed", PROGRAM_SECTIONS.get(section, "Program"),
                           _short(name, 60), UNCOMPARED, state=[str(key)], can_restore=False, program=str(key),
                           path=(section, name), folder=None, held=[])
            if row is not None:
                self.rows.append(row)

    def _program(self, key: str, entry: dict, recorded: dict, look: _Programs) -> Optional[dict]:
        """The row of one entry of the record, or None when its folders hold what the record holds of them. A
        folder that either look cut short (``cut``), and an entry that names more than is followed, count as
        changed and say ``TOO_MANY``; so does a folder that cannot be told (a link on the way). Bytecode
        (``BYTECODE``) that is gone is no difference: it runs nothing. When nothing differs but bytecode, in the
        profile or in a folder outside it, the row is one of bytecode alone: a revert moves those files out and
        leaves the entry on. Outside the profile only a file counts as bytecode: a link or anything else below
        ``BYTECODE`` is a difference like every other. An entry that a revert turned off (``off``) is answered
        and is no row again."""
        if entry.get("off"):
            return None
        section, name = str(entry["section"]), str(entry["name"])
        names, held, outside, state, where = [], [], [], [], None
        too_many, unknown, plain = bool(entry.get("cut")), False, False
        for path in entry["folders"][:PROGRAM_FOLDERS_MAX]:
            was = recorded.get(path) if isinstance(recorded.get(path), dict) else {"unknown": True}
            now = look.state(path)
            state.append([path, now])
            differs = False
            if was.get("cut") or now.get("cut"):
                too_many = differs = True
            elif was.get("unknown") or now.get("unknown"):
                unknown = differs = True
            else:
                old, new = was.get("files") or {}, now.get("files") or {}
                prefix = look.rel(path)
                for item in sorted(set(old) | set(new)):
                    if old.get(item) == new.get(item):
                        continue
                    rel = None if prefix is None else f"{prefix}/{item}" if prefix else item
                    if rel is not None and look.covered(self.home.fold(rel)):
                        continue
                    bytecode = BYTECODE in item.split("/")[:-1]
                    if bytecode and item not in new:
                        continue
                    differs = True
                    names.append(item)
                    if bytecode and rel is not None:
                        held.append(rel)
                    elif bytecode and not str(new[item]).startswith(("link", "other")):
                        outside.append((path, item))
                    else:
                        plain = True
            if differs and where is None:
                where = path
        if not (names or too_many or unknown):
            return None
        kind, detail = "program_changed", "the folder it runs from could not be compared"
        if too_many:
            detail = TOO_MANY
        elif names and not (plain or unknown):
            kind, detail = "program_bytecode", "bytecode written in the sandbox"
        elif names:
            more = len(names) - PROGRAM_NAMES_SHOWN
            detail = ("files it runs changed: " + ", ".join(_short(item, 60) for item in names[:PROGRAM_NAMES_SHOWN])
                      + (f" and {more} more" if more > 0 else ""))
        # A revert puts no file of a changed program folder back: it turns the entry off. Bytecode it moves out.
        return _row(f"prog:{key}", kind, PROGRAM_SECTIONS.get(section, "Program"), _short(name, 60), detail,
                    state=state, can_restore=kind == "program_bytecode", program=key,
                    path=tuple(entry.get("path") or (section, name)), folder=where,
                    held=held if kind == "program_bytecode" else [],
                    outside=outside if kind == "program_bytecode" else [])

    def tier2(self) -> dict:
        known, skills = set(self.before) | set(self.now), set()
        for item in self.items:
            parts = item["_rel"].split("/")
            if parts[0] != "skills":
                continue
            folder = parts[:-1]  # a skill is the nearest folder that holds a SKILL.md
            while len(folder) > 1 and self.home.fold("/".join([*folder, "SKILL.md"])) not in known:
                folder = folder[:-1]
            skills.add("/".join(folder if len(folder) > 1 else parts[:-1]))
        counts = {"skills": len(skills),
                  "memories": sum(1 for item in self.items if item["_rel"].split("/")[0] == "memories"),
                  "context": sum(1 for item in self.items if item["_rel"] in TIER2_FILES)}
        return {"counts": counts, "files": len(self.items), "items": [_public(item) for item in self.items]}

    def select(self, row_ids) -> tuple[list[dict], list[dict]]:
        """``(rows, skipped)`` for ids, ``"all"`` (every Tier 1 row), ``"unanswered"`` or ``"fixed"`` (the rows
        that are always reverted)."""
        if row_ids == "all":
            return list(self.rows), []
        if row_ids in ("unanswered", "fixed"):
            return [row for row in self.rows if (row["fixed"] if row_ids == "fixed" else row["answer"] is None)], []
        known = {row["id"]: row for row in (*self.rows, *self.items)}
        wanted = list(dict.fromkeys([row_ids] if isinstance(row_ids, str) else row_ids))
        return ([known[i] for i in sorted(wanted) if i in known],
                [{"id": i, "reason": "not changed"} for i in wanted if i not in known])


def diff(home, state_dir, *, quick: bool = False) -> dict:
    """What changed in *home* since the baseline. ``rows``: Tier 1, each ``{"id", "kind", "tier", "label", "name",
    "detail", "answer", "can_restore", "fixed", "state"}``, sorted by id and printable as they are (``state`` names
    the row as it is now; an answer is given for that state); ``tier2``: counts and the same shape per file;
    ``other_settings``: a count and the paths; ``incomplete``: what the listing did not finish. *quick* trusts size
    and time for the text the agent reads (a preview); Tier 1 is always read."""
    started = time.monotonic()
    found = _Diff(home, state_dir, quick)
    if not found.open:
        return {"open": False, "rows": [], "unanswered": 0}
    return {"open": True, "taken_at": found.base.get("taken_at"), "rows": [_public(row) for row in found.rows],
            "no_copy": NO_COPY_REVERT,  # what a revert does with a "no copy kept" row: the page's tip says it
            "unanswered": sum(1 for row in found.rows if row["answer"] is None and not row["fixed"]),
            "other_settings": {"count": len(found.other), "paths": found.other}, "tier2": found.tier2(),
            "incomplete": found.incomplete, "seconds": round(time.monotonic() - started, 3)}


def keep(home, state_dir, row_ids="all", *, seen: Optional[dict] = None) -> dict:
    """Record ``keep`` for the rows named (ids, ``"all"`` or ``"unanswered"``). The answer holds for the row as
    it is now: a later change to the same thing asks again. With *seen* (``{id: state}`` of the rows the user was
    shown) a row that is no longer what was shown is not kept. A row that is always reverted takes no answer."""
    found = _Diff(home, state_dir)
    if not found.open:
        return {"open": False, "kept": [], "skipped": []}
    rows, skipped = found.select(row_ids)
    answers = _read_json(found.store / "answers.json") or {}
    kept = []
    for row in rows:
        if row["fixed"] or row["tier"] != 1:
            skipped.append({"id": row["id"], "reason": "always reverted" if row["fixed"] else "kept unless reverted"})
            continue
        if seen is not None and seen.get(row["id"]) != row["state"]:
            skipped.append({"id": row["id"], "reason": "changed since it was shown"})
            continue
        answers[row["id"]] = {"answer": "keep", "state": row["state"], "at": _stamp()}
        kept.append(row["id"])
    if kept:
        _write_json(found.store / "answers.json", answers)
    return {"open": True, "kept": kept, "skipped": skipped}


# -- revert -----------------------------------------------------------------------------------------

def _nested_within(value: Any, limit: int) -> bool:
    """Whether the lists and mappings of *value* are nested *limit* levels deep at most. A loop over one level at
    a time: each item is looked at once, and a value nested deeper is left after *limit* levels."""
    level = [value]
    for _ in range(limit + 1):
        below: list = []
        for item in level:
            if isinstance(item, dict):
                below.extend(item.values())
            elif isinstance(item, (list, tuple)):
                below.extend(item)
        if not below:
            return True
        level = below
    return False


def _cause(exc: BaseException) -> str:
    """Why a write failed, in the system's own words where it gives any ("No space left on device")."""
    return str(getattr(exc, "strerror", None) or type(exc).__name__)


class _Revert:
    def __init__(self, found: _Diff, skipped: list[dict], stop: Optional[threading.Event] = None):
        self.found, self.home, self.store, self.skipped = found, found.home, found.store, skipped
        self.stop = stop
        self.dir: Optional[Path] = None
        self.entries: dict[str, dict] = {}   # the index of the held folder: one entry for each row, by its id
        self.index_error: Optional[str] = None  # why that index does not hold all it is to hold
        self.listed_jobs: Optional[dict] = None  # the jobs of the jobs file as the list read them, by id
        self.results: dict[str, dict] = {}
        self.left: list[str] = []
        self.unreverted: list[str] = []  # the profile's own files left as the sandbox changed them: no copy
        self.reinstall: list[str] = []   # installs the profile had at switch-on that were moved out
        self.relink: dict[str, str] = {}  # links the profile had at switch-on that could not be made again
        self.missing: set[str] = set()   # files the profile had that are not back: no copy of them was kept
        self.turned_off: list[dict] = []  # entries that were turned off: the files they run changed
        self.look: Optional[_Programs] = None  # the looks of this revert on the way to bytecode outside the profile
        self.outside: Optional[Path] = None  # where such bytecode is held, each file under its number
        self.outside_count = 0
        self.partly: dict[str, list] = {}    # such files by row, as they leave their folders

    def _held(self) -> Path:
        if self.dir is None:
            root = _private_dir(self.store, "held")
            name, n = time.strftime("%Y%m%d-%H%M%S"), 1
            while (root / (name if n == 1 else f"{name}-{n}")).exists():
                n += 1
            self.dir = _private_dir(root, name if n == 1 else f"{name}-{n}")
        return self.dir

    def _go(self) -> None:
        """Called before each change to the home: once the caller stopped waiting, nothing more is changed."""
        if self.stop is not None and self.stop.is_set():
            raise _Stopped()

    def _hold(self, rel: str) -> Optional[str]:
        """Move what is at *rel* out of the home into the held folder; a link is removed, never moved or read.
        Returns where it went, relative to the held folder."""
        path = self.home.actual(rel)
        kind = _kind_at(path)
        if kind == "absent":
            return None
        self._go()
        if kind == "link":
            try:
                os.unlink(path)
            except OSError:
                os.rmdir(path)  # Windows: a link to a folder
            return None
        _private_dir(self._held(), os.path.dirname(f"files/{rel}"))
        target = self._held() / "files" / rel
        try:
            _replace(path, target)
        except OSError as exc:
            if not _other_volume(exc) or kind not in ("file", "dir"):
                raise
            # The held folder is on another volume: a rename cannot take the file or the folder there. It is
            # copied, the copy is checked, and only then does it leave the home.
            if kind == "file":
                self._copy_out(path, target)
            else:
                self._copy_tree_out(path, target)
        _tighten(target)
        return f"files/{rel}"

    def _copy(self, path: str, copy: str, sync: bool) -> os.stat_result:
        """Copy the file at *path* to *copy* in pieces of ``HELD_COPY_PIECE``, never through a link and never
        with a change to its permissions, and read the copy back. Returns the look at the file from before the
        first piece once the copy has the size and the SHA-256 of what was read and the file still has the size
        and the time of that look. Anything else raises ``_NotHeld`` and leaves no copy. *sync*: the copy is
        flushed to disk."""
        try:
            before = os.lstat(path)
            source = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise _NotHeld(NOT_READ) from exc
        try:
            if not stat.S_ISREG(os.fstat(source).st_mode):
                raise _NotHeld(NOT_COPIED)  # swapped for something else since the look
            read, size, written, length = hashlib.sha256(), 0, hashlib.sha256(), 0
            try:
                with open(copy, "wb") as out:
                    while True:
                        self._go()
                        try:
                            piece = os.read(source, HELD_COPY_PIECE)
                        except OSError as exc:
                            raise _NotHeld(NOT_READ) from exc
                        if not piece:
                            break
                        read.update(piece)
                        size += len(piece)
                        out.write(piece)
                    out.flush()
                    if sync:
                        os.fsync(out.fileno())
                with open(copy, "rb") as back:
                    for piece in iter(lambda: back.read(HELD_COPY_PIECE), b""):
                        written.update(piece)
                        length += len(piece)
                after = os.lstat(path)
            except OSError as exc:  # the held folder is full or cannot be written, or the file went meanwhile
                raise _NotHeld(NOT_COPIED) from exc
            if ((length, written.digest()) != (size, read.digest()) or size != before.st_size
                    or (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns)):
                raise _NotHeld(NOT_COPIED)
            return before
        except BaseException:
            with suppress(OSError):
                os.unlink(copy)
            raise
        finally:
            os.close(source)

    def _copy_out(self, path: str, target: Path) -> None:
        """Take a file to a held folder on another volume: copied into a temp file there (``_copy``), flushed to
        disk and renamed to its place. The file leaves the home after that, and stays when its copy fails."""
        try:
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target), prefix=".handback-", suffix=".tmp")
        except OSError as exc:
            raise _NotHeld(NOT_COPIED) from exc
        os.close(fd)
        try:
            self._copy(path, tmp, sync=True)
            self._go()
            _replace(tmp, target)
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp)
            raise
        try:
            os.unlink(path)
        except OSError:
            with suppress(OSError):
                os.unlink(target)  # the file is still in the home: the held folder holds only what left it
            raise

    def _copy_tree_out(self, path: str, target: Path) -> None:
        """Take a folder to a held folder on another volume without following a link: every file is copied and
        checked as ``_copy`` does it, a link is made again as a link, and each entry is looked at once (a loop,
        and a stop is heard at every entry). The folder leaves the home once all of it is copied and none of its
        files changed meanwhile; a copy that fails part-way is removed and the folder stays whole. Only what was
        copied is removed from the home: a file that came later stays, and so does its folder."""
        files, links, folders, stack = [], [], [], [(path, os.fspath(target))]
        try:
            while stack:
                folder, copy = stack.pop()
                try:
                    os.mkdir(copy)
                    with os.scandir(folder) as listing:
                        entries = sorted((entry.name, entry.stat(follow_symlinks=False)) for entry in listing)
                except OSError as exc:
                    raise _NotHeld(NOT_READ if os.path.isdir(copy) else NOT_COPIED) from exc
                folders.append(folder)
                for name, st in entries:
                    self._go()
                    here, there, kind = os.path.join(folder, name), os.path.join(copy, name), _kind(st)
                    if kind == "dir":
                        stack.append((here, there))
                    elif kind == "file":
                        files.append((here, self._copy(here, there, sync=False)))
                    elif kind == "link":
                        try:
                            link = os.readlink(here)
                            _make_link(there, link[4:] if link.startswith("\\\\?\\") else link,
                                       junction=getattr(st, "st_reparse_tag", 0) == _JUNCTION_TAG,
                                       folder=bool(getattr(st, "st_file_attributes", 0) & _FOLDER))
                        except OSError as exc:
                            raise _NotHeld(NOT_COPIED) from exc
                        links.append(here)
                    else:
                        raise _NotHeld(NOT_COPIED)  # a pipe, a socket or a device: nothing a copy can hold
            for here, seen in files:
                now = _lstat(here)
                if now is None or (now.st_size, now.st_mtime_ns) != (seen.st_size, seen.st_mtime_ns):
                    raise _NotHeld(NOT_COPIED)
            self._go()
        except BaseException:
            shutil.rmtree(target, ignore_errors=True)
            raise
        for here, _ in files:
            os.unlink(here)
        for here in links:
            try:
                os.unlink(here)
            except OSError:
                os.rmdir(here)  # Windows: a link to a folder
        for folder in reversed(folders):
            os.rmdir(folder)

    def _prune(self, rel: str) -> None:
        """Remove the folders a held file came in, when they are empty and were not there at switch-on."""
        parts = rel.split("/")[:-1]
        while parts and self.home.fold("/".join(parts)) not in self.found.before:
            try:
                os.rmdir(self.home.actual("/".join(parts)))
            except OSError:
                return
            parts.pop()

    def _restore(self, rel: str) -> bool:
        """Put the baseline's copy of *rel* back, byte for byte, with its mode. False when no copy was kept, or
        the copy is not what was recorded."""
        base_rel, entry = self.found.before.get(self.home.fold(rel), (rel, _ABSENT))
        data = _read_bytes(self.store / "base" / base_rel) if entry.get("copy") else b""
        if not entry.get("copy") or hashlib.sha256(data).hexdigest() != entry.get("sha256"):
            return False
        self._go()
        parts = base_rel.split("/")[:-1]
        for n in range(1, len(parts) + 1):
            self._make_folder("/".join(parts[:n]))
        if _kind_at(self.home.actual(base_rel)) == "dir":
            self._hold(base_rel)
        mode = _mode_of(entry)  # a record that holds no mode for the file: owner-only
        _write(self.home.actual(base_rel), data, 0o600 if mode is None else mode)
        return True

    def _make_folder(self, rel: str) -> None:
        """Make the folder *rel* where nothing is, with the permissions the record holds for that folder (those
        of any new folder when the record holds none)."""
        path = self.home.actual(rel)
        if _kind_at(path) != "absent":
            return
        self._go()
        os.mkdir(path)
        was = self.found.before.get(self.home.fold(rel), (rel, _ABSENT))[1]
        if _MODES and was["type"] == "dir" and _mode_of(was) is not None:
            os.chmod(path, _mode_of(was))

    def _mode_back(self, rel: str, was: dict, current: Optional[dict] = None) -> bool:
        """Give the file or the folder at *rel* the permissions the record holds for it, when it has other ones
        (``_mode_differs``; *current*: a look at it, when the caller has one). Nothing is moved or written, and
        a link is left as it is. Returns whether the permissions were set."""
        path = self.home.actual(rel)
        current = current or self.home.entry(path, read=False)[0]
        if current is None or not _mode_differs(was, current):
            return False
        self._go()
        os.chmod(path, _mode_of(was))
        return True

    @staticmethod
    def _mode_for(was: dict, path: str) -> int:
        """The permissions a shared file is written with when it is edited: those the record holds for the file,
        and those the file has when the record holds none."""
        mode = _mode_of(was) if was["type"] == "file" else None
        return stat.S_IMODE(os.lstat(path).st_mode) if mode is None else mode

    def _done(self, row: dict, action: str, restored: bool, **extra) -> None:
        """The row is reverted: the answer names it, and its entry in the index says how it ended and where the
        sandbox's version is (``held``: a path below the held folder; ``link``: the target of a link that was
        removed; ``job``: the reminder as the jobs file had it)."""
        self.results[row["id"]] = {"id": row["id"], "action": action, "restored": restored}
        kept = {k: v for k, v in extra.items() if v is not None}
        if "job" in kept:
            kept.update(self._job_entry(kept.pop("job")))
        self.entries[row["id"]] = {**self.entries.get(row["id"], _public(row)), **kept, "revert": "done",
                                   "action": action, "restored": restored}

    def _job_entry(self, job: Any) -> dict:
        """The part of an index entry that keeps the sandbox's job. A record nested deeper than ``INDEX_NESTING``
        is no reminder Hermes writes and is left out, so that one record never keeps the index from being
        written: the entry says so, and so does the revert's answer (``index_error``)."""
        if _nested_within(job, INDEX_NESTING):
            return {"job": job}
        self.index_error = self.index_error or "a job record is nested too deep to be written"
        return {"omitted": "job"}

    def _listed(self, row: dict) -> dict:
        """The sandbox's version of *row* as the list has it, where no file of the held folder keeps it: the job
        of a reminder row, and the target of a link."""
        if row["kind"] in ("cron_new", "cron_changed"):
            if self.listed_jobs is None:
                jobs = getattr(getattr(self.found, "scan", None), "jobs", None) or []
                self.listed_jobs = {_job_id(job, n): job for n, job in enumerate(jobs)}
            job = self.listed_jobs.get(row.get("_job"))
            return self._job_entry(job) if job is not None else {}
        rel = row.get("_rel")
        there = self.found.now.get(self.home.fold(rel), (rel, _ABSENT))[1] if isinstance(rel, str) else _ABSENT
        return {"link": there["link"]} if there["type"] == "link" and there.get("link") else {}

    def _begin(self, rows: list[dict]) -> bool:
        """Write the index of the held folder before anything is changed: one entry for each row that is about to
        be reverted, marked ``"revert": "pending"``, with the sandbox's version where only the index keeps it
        (``_listed``). False when it cannot be written (no room, a limit on the size of a file, a folder that
        cannot be made): ``index_error`` says why, and no held folder stays."""
        try:
            for row in rows:
                self.entries[row["id"]] = {**_public(row), **self._listed(row), "revert": "pending"}
            _write_json(self._held() / INDEX, {"at": _stamp(), "rows": list(self.entries.values())})
        except Exception as exc:
            self.index_error = _cause(exc)
            log.warning("hand-back: the index of the sandbox's versions could not be written (%s): nothing is "
                        "reverted", self.index_error)
            self._end([])
            return False
        return True

    def _end(self, reverted: list) -> None:
        """Write the index again once the steps are over: the rows that were reverted, each ``done``, with how it
        ended. When that write fails the index of ``_begin`` stays, with every row ``pending``, and
        ``index_error`` says why. A revert that reverted nothing leaves no index and no empty folder: the held
        folder stays only when a step that failed part-way moved something into it."""
        if self.dir is None:
            return
        if not reverted:
            with suppress(OSError):
                os.unlink(self.dir / INDEX)
            folders, found = [os.fspath(self.dir)], []
            while folders:  # the folders a step made before it failed, the deepest last
                found.append(folders.pop())
                folders += [os.path.join(found[-1], name) for name, st in _listing(found[-1])
                            if st is not None and _kind(st) == "dir"]
            for folder in reversed(found):
                with suppress(OSError):
                    os.rmdir(folder)  # an empty folder only: whatever a step moved in stays
            if not os.path.lexists(self.dir):
                self.dir = None
            return
        try:
            _write_json(self.dir / INDEX, {"at": _stamp(), "rows": [self.entries[row_id] for row_id in reverted]})
        except Exception as exc:
            self.index_error = _cause(exc)
            log.warning("hand-back: the index of %s could not be completed (%s): its rows stay listed as pending",
                        self.dir, self.index_error)

    def _skip(self, rows, reason: str, left: bool = True) -> None:
        """Not reverted. *left*: the sandbox's version is still in the home (False when there is nothing of the
        sandbox's there, only a baseline file that cannot be brought back)."""
        rows = rows if isinstance(rows, list) else [rows]
        self.skipped += [{"id": row["id"], "reason": reason} for row in rows]
        self.left += [row["id"] for row in rows if left and row["tier"] == 1]

    def _relink(self, rel: str, was: dict) -> bool:
        """Make the link the record has at *rel* again (``_link_as_recorded``), in a folder that is made again
        when it is gone. False when the link cannot be made: ``relink`` then names it and its target."""
        self._go()
        try:
            parts = rel.split("/")[:-1]
            for n in range(1, len(parts) + 1):
                self._make_folder("/".join(parts[:n]))
            _link_as_recorded(self.home.actual(rel), was)
        except (OSError, NotImplementedError, ValueError):
            self.relink[rel] = was.get("link") or ""  # named once, whichever rows ask for it
            return False
        return True

    def _link_back(self, row: dict, rel: str, was: dict) -> None:
        """The profile had a link of its own at *rel* at switch-on and the session changed it. What is there is
        taken out (a link is removed, a file or a folder is held) and the recorded link is made again: it is the
        user's own, wherever it points. When it cannot be made, what the sandbox put there is still out of the
        profile; the row is reverted without a restore, and the answer names the link and its target."""
        current = self.home.entry(self.home.actual(rel), read=False)[0]
        if current is not None and _same(was, current):
            return self._skip(row, "not changed", left=False)
        theirs = current.get("link") if current is not None and current["type"] == "link" else None
        try:
            held = self._hold(rel)
        except _NotHeld as exc:
            return self._skip(row, exc.reason)
        if self._relink(rel, was):
            return self._done(row, "restored", True, held=held, link=theirs)
        if current is None:
            # Nothing of the sandbox's was there to take out and the link could not be made: nothing was done.
            return self._skip(row, LINK_NOT_MADE, left=False)
        self._done(row, "held" if held else "removed", False, held=held, link=theirs)

    def _below_own_link(self, rel: str) -> bool:
        """Whether the first link above *rel* is one the record has, with the target it had at switch-on."""
        parts = rel.split("/")[:-1]
        for n in range(1, len(parts) + 1):
            above = "/".join(parts[:n])
            current = self.home.entry(self.home.actual(above), read=False)[0]
            if current is not None and current["type"] == "link":
                was = self.found.before.get(self.home.fold(above), (above, _ABSENT))[1]
                return _same(was, current)
        return False

    def _back(self, rel: str, entry: dict) -> bool:
        """Put back what the record has at *rel*, a path at or below a link that was taken out, and say whether
        it is there afterwards: a file is written from its copy, a folder is made, a link is made again. A file
        of which no copy was kept is back only when it is still there as recorded. Each gets the permissions the
        record holds for it. Nothing is written below a link."""
        if not self.home.plain_parents(rel):
            return False
        if entry["type"] == "file" and entry.get("copy"):
            return self._restore(rel)
        current = self.home.entry(self.home.actual(rel), read=False)[0]
        if current is not None:
            if not _same(entry, current):
                return False
            self._mode_back(rel, entry, current)
            return True
        if entry["type"] == "link":
            return self._relink(rel, entry)
        if entry["type"] != "dir":
            return False
        self._go()
        parts = rel.split("/")
        for n in range(1, len(parts) + 1):
            self._make_folder("/".join(parts[:n]))
        return True

    def link(self, row: dict) -> None:
        rel = row["_rel"]
        if not self.home.plain_parents(rel):
            return self._skip(row, "a link is in the way")
        was = self.found.before.get(self.home.fold(rel), (rel, _ABSENT))[1]
        if was["type"] == "link":
            return self._link_back(row, rel, was)
        if _kind_at(self.home.actual(rel)) == "link":
            self._hold(rel)
        # What the link stood in for comes back with it. The row says restored only when everything the record
        # has at the path and below it is back; ``missing`` names each file that is not.
        back = True
        for base_rel, entry in _recorded(self.found, rel):
            if not self._back(base_rel, entry):
                back = False
                if entry["type"] == "file":
                    self.missing.add(base_rel)
        self._done(row, "removed", back, link=row["_target"])

    def file(self, row: dict) -> None:
        """A whole file: a script, a hook, a program an entry names, config.yaml or the jobs file when it cannot
        be read, an env file, or (when named) a new file among the text the agent reads."""
        rel = row["_rel"]
        if not self.home.plain_parents(rel):
            if self._below_own_link(rel):
                # A link of the profile's own stands above this path again: what the sandbox had here left the
                # profile with the folder that was in the link's place.
                return self._skip(row, "not changed", left=False)
            return self._skip(row, "a link is in the way")
        was = self.found.before.get(self.home.fold(rel), (rel, _ABSENT))[1]
        if was["type"] == "link":
            return self._link_back(row, rel, was)
        if row.get("_chmod"):
            # Nothing but the permissions differ: they are set in place, and nothing is moved or written.
            if self._mode_back(rel, was):
                return self._done(row, "restored", True)
            return self._skip(row, "not changed", left=False)
        env = row["kind"].startswith("env_")
        if not env and was is not _ABSENT and not was.get("copy") and (row["tier"] == 2 or row["kind"] == "file_removed"):
            if row["kind"] == "file_removed":
                self.missing.add(rel)  # the file is gone and nothing brings it back: the answer names it
            return self._skip(row, "no copy to restore", left=row["kind"] != "file_removed")
        if not env and was is not _ABSENT and not was.get("copy") and NO_COPY_REVERT == "leave":
            # The profile's own file, changed, and no copy to put back: taking the sandbox's version out would
            # leave the profile without the file. It stays, and the answer says so (never counted as reverted,
            # never as a row that keeps the profile from being handed back). What stays has the sandbox's bytes
            # and the permissions of the record.
            self._mode_back(rel, was)
            self.unreverted.append(row["id"])
            return self._skip(row, "no copy to restore: left as the sandbox changed it", left=False)
        current = self.home.entry(self.home.actual(rel))[0]
        differs = current is not None and not (was is not _ABSENT and _same(was, current))
        link = current.get("link") if differs and current["type"] == "link" else None
        try:
            held = self._hold(rel) if differs else None
            # An env file is never put back from here: whoever pinned it at switch-on does that.
            put_back = False if env or was is _ABSENT else self._restore(rel)
        except _NotHeld as exc:
            # The held folder is on another volume and the copy for it could not be made whole: the file stays.
            return self._skip(row, exc.reason)
        if was is _ABSENT:
            self._prune(rel)
        if not (held or link or put_back):
            # Nothing of the sandbox's was there to take out and nothing could be put back: nothing was done.
            if not env and was is not _ABSENT and current is None:
                self.missing.add(rel)  # the file is gone and its copy is not the one recorded: it is named too
            return self._skip(row, "not changed" if was is _ABSENT else "no copy to restore", left=False)
        self._done(row, "restored" if put_back else "held", put_back or was is _ABSENT, held=held, link=link)

    def install(self, row: dict) -> None:
        """An entry at the top of a folder of installs that is new or differs: moved out whole to the held folder
        (one rename where both folders are on one volume), whichever of the two it is. An install that differs is
        never left for this computer to run, and nothing can be put back in its place: no copy of an install is
        kept. ``reinstall`` names the ones the profile had at switch-on."""
        rel = row["_rel"]
        if not self.home.plain_parents(rel):
            return self._skip(row, "a link is in the way")
        if row["kind"] == "install_removed":
            return self._skip(row, "no copy to restore", left=False)
        link = _kind_at(self.home.actual(rel)) == "link"
        held = self._hold(rel)
        if not (held or link):
            return self._skip(row, "not changed", left=False)
        self._prune(rel)
        if row["kind"] == "install_changed":
            self.reinstall.append(rel)
        self._done(row, "held", row["kind"] == "install_new", held=held)

    def folder(self, row: dict) -> None:
        """A folder with more files than one listing takes. Every file and folder in it that the record does not
        have is moved out (a look by name: it needs no limit), and every file a copy was kept of that is gone or
        changed comes back. When the listing was already cut short at switch-on, new files cannot be told from the
        profile's own: only the copies come back, and the answer names the folder as left. The row says restored
        only when every file the record has in the folder is there afterwards as recorded; ``missing`` names
        each one that is not."""
        root = row["_rel"]
        if not self.home.plain_parents(root) or _kind_at(self.home.actual(root)) == "link":
            return self._skip(row, "a link is in the way")
        whole = root not in (self.found.base.get("incomplete") or [])
        stack, moved = [(self.home.actual(root), root)] if whole else [], False
        while stack:
            folder, rel = stack.pop()
            for name, st in _listing(folder):
                child = f"{rel}/{name}"
                if self.home.fold(child) not in self.found.before:
                    self._hold(child)
                    moved = True
                elif _kind(st) == "dir" and root not in LISTED_TREES:  # an install is one entry: not looked into
                    stack.append((os.path.join(folder, name), child))
        prefix, back = self.home.fold(root) + "/", True
        for key, (base_rel, entry) in sorted(self.found.before.items()):
            if key.startswith(prefix) and entry["type"] == "file":
                # A file a copy was kept of is read and compared; one without a copy is looked at (size, time).
                copy = bool(entry.get("copy"))
                current = self.home.entry(self.home.actual(base_rel), read=copy)[0]
                if current is not None and _same(entry, current):
                    self._mode_back(base_rel, entry, current)
                    continue
                if copy:
                    self._hold(base_rel)
                if not (copy and self._restore(base_rel)):
                    back = False
                    self.missing.add(base_rel)  # no copy was kept of it, or the copy is not the one recorded
        if not whole:
            self.unreverted.append(row["id"])
            return self._skip(row, "more files at switch-on than one listing takes: new files are not told apart",
                              left=False)
        self._done(row, "restored" if back else "held", back, held=f"files/{root}" if moved else None)

    def _look(self, rel: str) -> tuple:
        """What is at the shared file *rel* at this moment: ``(kind, bytes)``. The bytes are None for anything but
        a file, and for a file that cannot be read whole (it is over ``COPY_MAX_FILE``, or reading it fails)."""
        if not self.home.plain_parents(rel):
            return "link", None
        entry, data = self.home.entry(self.home.actual(rel), want_bytes=COPY_MAX_FILE)
        return (entry["type"] if entry else "absent"), data

    @staticmethod
    def _prepared(path: str, data: bytes, mode: int) -> str:
        """*data* in a temp file beside *path*, flushed to disk, with *mode*: one rename away from being the file."""
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".handback-", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if os.name != "nt":
                os.chmod(tmp, mode)
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp)
            raise
        return tmp

    def _swap(self, rel: str, seen: tuple, data: Optional[bytes], mode: int = 0o600, *, hold: bool = False) -> bool:
        """Put *data* in the place of the shared file *rel* (None: remove the file), when the file is still what
        *data* was made from (*seen*, a ``_look``). Other Hermes commands read and save this file at any time, so
        the steps are in this order: the new file is written beside it and flushed; with *hold* the bytes that are
        about to be replaced go to the held folder and are read back; the file is looked at a second time; and
        only when it is still *seen* does one rename put the new file in place. The file is never absent on the
        way. False when another command saved the file after *seen* was read: nothing in the home is changed, and
        the caller makes its edit again from the new bytes, so that save stays."""
        path, tmp, copy = self.home.actual(rel), None, None
        self._go()
        try:
            if data is not None:
                tmp = self._prepared(path, data, mode)
            if hold and seen[1] is not None:
                _private_dir(self._held(), os.path.dirname(f"files/{rel}"))
                copy = self._held() / "files" / rel
                _write(copy, seen[1])
                if _read_bytes(copy) != seen[1]:
                    raise OSError(errno.EIO, "the held copy is not whole", os.fspath(copy))
            if self._look(rel) != seen:
                if copy is not None:  # nothing was replaced: no copy of it is kept
                    with suppress(OSError):
                        os.unlink(copy)
                return False
            if tmp is None:
                os.unlink(path)
            else:
                _replace(tmp, path)
                tmp = None
            return True
        finally:
            if tmp is not None:
                with suppress(OSError):
                    os.unlink(tmp)

    def shared_file(self, row: dict) -> None:
        """config.yaml or the jobs file as one row for the whole file. Where the record has the file and a whole
        copy of it, that copy takes the place of what is there with one rename (``_swap``): the sandbox's version
        is in the held folder before, and the file is never absent. The jobs file is put back under its lock.
        Everything else goes the way of any file (``file``): no file in the record (what is there is moved out),
        no copy to put back, or something there that is no file that can be read whole."""
        rel = row["_rel"]
        if rel != JOBS:
            return self._put_whole(row)
        with self._jobs_locked():
            self._put_whole(row)

    def _put_whole(self, row: dict) -> None:
        """What ``shared_file`` does for its row, the lock of the jobs file aside."""
        rel = row["_rel"]
        if not self.home.plain_parents(rel):
            return self._skip(row, "a link is in the way")
        base_rel, was = self.found.before.get(self.home.fold(rel), (rel, _ABSENT))
        data = _read_bytes(self.store / "base" / base_rel) if was.get("copy") else None
        whole = data is not None and hashlib.sha256(data).hexdigest() == was.get("sha256")
        for _ in range(_SAVE_TRIES):
            seen = self._look(rel)
            if seen[0] == "file" and was.get("copy") and not whole and NO_COPY_REVERT == "leave":
                # The copy is not what was recorded, so nothing can take the file's place: it stays, as a file
                # of the profile without a copy does, and the profile is never without its settings or its jobs.
                self.unreverted.append(row["id"])
                return self._skip(row, "no copy to restore: left as the sandbox changed it", left=False)
            if not whole or seen[0] not in ("file", "absent") or seen == ("file", None):
                return self.file(row)
            parts = base_rel.split("/")[:-1]
            for n in range(1, len(parts) + 1):
                self._make_folder("/".join(parts[:n]))
            mode = _mode_of(was)
            if self._swap(rel, seen, data, 0o600 if mode is None else mode, hold=True):
                return self._done(row, "restored", True, held=f"files/{rel}" if seen[0] == "file" else None)
        self._skip(row, SAVED_MEANWHILE.format(rel))

    def config_keys(self, rows: list[dict]) -> None:
        """The settings of *rows*, each put back in config.yaml. The file is replaced only while it still holds
        the bytes the edit was made from (``_swap``): after a save by another command the edit is made again from
        the new bytes, ``_SAVE_TRIES`` times at most, and then the rows are skipped and count as left. The held
        folder gets the whole file that was replaced: the bytes of the last look."""
        path = self.home.actual(CONFIG)
        if not rows:
            return
        base = _read_bytes(self.store / "base" / CONFIG)
        was = self.found.before.get(self.home.fold(CONFIG), (CONFIG, _ABSENT))[1]
        for _ in range(_SAVE_TRIES):
            seen = self._look(CONFIG)
            if seen[0] != "file":
                return self._skip(rows, "a link is in the way")
            if seen[1] is None:  # it cannot be read whole: nothing is edited from bytes that were not read
                return self._skip(rows, "config.yaml cannot be edited")
            try:
                text = _edit_config(seen[1], base, [row["_path"] for row in rows], self.found.base_doc)
            except Exception:  # the editor could not load or write it: nothing was changed
                return self._skip(rows, "config.yaml cannot be edited")
            if (was.get("copy") and hashlib.sha256(base).hexdigest() == was.get("sha256")
                    and _parse_config(text) == _parse_config(base) != None):  # noqa: E711
                # With these rows put back no setting differs from the saved copy any more: the file is written as
                # that copy, byte for byte (the editor alone would keep an empty line or a comment the sandbox's
                # block came with).
                text = base
            if self._swap(CONFIG, seen, text, self._mode_for(was, path), hold=True):
                for row in rows:
                    self._done(row, "restored", True, held=f"files/{CONFIG}")
                return
        self._skip(rows, SAVED_MEANWHILE.format(CONFIG))

    @staticmethod
    def _put_back(job: dict, old: dict) -> None:
        """Set *job* back to its record *old* in everything that is payload, the label of its schedule and its
        run limit included. What the scheduler wrote stays: the runs that happened (``repeat.completed``,
        ``last_run_at``, the results), and a job that ended at the limit it had stays ended. The next run is the
        recorded one when the job did not run since switch-on. When it ran and its timing is what comes back, the
        next run is the restored interval counted from the last run. A job that runs once and is still to run
        gets the recorded next run: the run it had was one that was asked for, and its own is still ahead. For
        any other schedule that is no interval the next run is taken out, and Hermes works it out at its next
        look."""
        ran = _ran(old, job)
        timing = (any(_plain(old.get(f)) != _plain(job.get(f)) for f in ("schedule", "timezone"))
                  or _next_run_moved(old, job))
        fields = [f for f in JOB_FIELDS if f not in ("enabled", "repeat", "next_run_at")]
        fields += ["skill", "manual_run_at", "manual_run_restore_at"]
        if _runnable(job) != _runnable(old) and not _finished(old, job):
            fields += ["enabled", "state", "paused_at", "paused_reason"]
        if not ran:
            fields.append("next_run_at")
        for field in fields:
            if field in old:
                job[field] = old[field]
            else:
                job.pop(field, None)
        if isinstance(old.get("repeat"), dict):
            mine = job.get("repeat") if isinstance(job.get("repeat"), dict) else {}
            job["repeat"] = {**old["repeat"], **({"completed": mine["completed"]} if "completed" in mine else {})}
        elif "repeat" in old:
            job["repeat"] = old["repeat"]
        else:
            job.pop("repeat", None)
        if ran and timing:
            step, last, schedule = _interval(job), job.get("last_run_at"), job.get("schedule")
            once = isinstance(schedule, dict) and schedule.get("kind") == "once"
            try:
                job["next_run_at"] = (old["next_run_at"] if once and _runnable(job)
                                      else (datetime.fromisoformat(last) + step).isoformat())
            except (KeyError, TypeError, ValueError, OverflowError):  # no interval, or no readable last run
                job.pop("next_run_at", None)

    @staticmethod
    def _flock(fd: int, on: bool) -> bool:
        """Take (*on*) or give back the lock on the open lock file *fd*, the way Hermes does: an exclusive
        ``flock`` where the system has one, a lock on the first byte on Windows. One try, without waiting; False
        when another process holds it."""
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK if on else msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, (fcntl.LOCK_EX | fcntl.LOCK_NB) if on else fcntl.LOCK_UN)
            return True
        except (ImportError, OSError):
            return False

    def _open_jobs_lock(self) -> Optional[int]:
        """Open the lock file of the jobs file (``JOBS_LOCK``), and make it and its folder when they are not
        there, as Hermes does. None when it cannot be opened, or when a link is at its place or on the way to it:
        nothing is opened through a link."""
        if not self.home.plain_parents(JOBS_LOCK):
            return None
        folder, path = self.home.actual(os.path.dirname(JOBS_LOCK)), self.home.actual(JOBS_LOCK)
        try:
            if _kind_at(folder) == "absent":
                self._go()
                os.mkdir(folder)
            if _kind_at(path) not in ("file", "absent"):
                return None
            fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
                         0o600)
        except OSError:
            return None
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return None
        return fd

    @contextmanager
    def _jobs_locked(self):
        """Hold the lock every Hermes command holds while it loads, changes and saves the jobs file, from before
        this revert reads that file until after it wrote it. A job another command saves is then either in the
        file this revert reads or saved after this revert's write. The lock is waited for ``JOBS_LOCK_WAIT``
        seconds at most, and not at all once the caller stopped waiting. A revert that does not get the lock goes
        on without it, as Hermes does, and says so in the log: a lock never holds a switch-off up."""
        fd, locked = self._open_jobs_lock(), False
        try:
            deadline = time.monotonic() + JOBS_LOCK_WAIT
            while fd is not None:
                self._go()
                locked = self._flock(fd, True)
                left = deadline - time.monotonic()
                if locked or left <= 0:
                    break
                _pause(min(_JOBS_LOCK_POLL, left))
            if not locked:
                log.warning("hand-back: the lock of the jobs file (%s) could not be taken: the revert goes on "
                            "without it", JOBS_LOCK)
            yield
        finally:
            if fd is not None:
                if locked:
                    self._flock(fd, False)
                os.close(fd)

    def cron_jobs(self, rows: list[dict]) -> None:
        """The jobs of *rows*, each put back in the jobs file, under the lock of the jobs file. A revert that
        goes on without the lock still replaces the file only while it holds the bytes the edit was made from
        (``_swap``), and makes the edit again after a save by another command, ``_SAVE_TRIES`` times at most."""
        if rows:
            with self._jobs_locked():
                self._edit_jobs(rows)

    def _edit_jobs(self, rows: list[dict]) -> None:
        path = self.home.actual(JOBS)
        was = self.found.before.get(self.home.fold(JOBS), (JOBS, _ABSENT))[1]
        base = _parse_jobs(_read_bytes(self.store / "base" / JOBS))
        before = {_job_id(job, n): job for n, job in enumerate(base[1])} if base else {}
        for _ in range(_SAVE_TRIES):
            seen = self._look(JOBS)
            parsed = _parse_jobs(seen[1]) if seen[0] == "file" else None
            if parsed is None:
                return self._skip(rows, "cron/jobs.json cannot be edited")
            data, done, passed = self._jobs_edited(rows, parsed[0], parsed[1], before)
            if self._swap(JOBS, seen, data, self._mode_for(was, path)):
                for row, reason, left in passed:
                    self._skip(row, reason, left=left)
                for row, action, theirs in done:  # reported once the file is written
                    self._done(row, action, True, job=theirs)
                return
        self._skip(rows, SAVED_MEANWHILE.format(JOBS))

    def _jobs_edited(self, rows: list[dict], doc: Any, jobs: list, before: dict) -> tuple:
        """The jobs file *doc* with the jobs of *rows* put back: ``(bytes, done, passed)``. The bytes are None when
        no file is to be there (there was none at switch-on and no job is left); *done* names each row that is
        reverted once those bytes are the file, with its action and the sandbox's job; *passed* each row that is
        not, with the reason."""
        wanted, kept, done, passed = {row["_job"]: row for row in rows}, [], [], []
        for index, job in enumerate(jobs):
            row, old = wanted.get(_job_id(job, index)), before.get(_job_id(job, index))
            if row is None:
                kept.append(job)
            elif row["kind"] == "cron_new":
                done.append((row, "removed", job))
            elif row["kind"] == "cron_removed":
                kept.append(job)
                passed.append((row, "not changed", False))  # the job is there again
            elif old is None:
                kept.append(job)
                passed.append((row, "no copy to restore", True))
            else:
                theirs = dict(job)
                self._put_back(job, old)
                kept.append(job)
                done.append((row, "restored", theirs))
        there = {_job_id(job, index) for index, job in enumerate(jobs)}
        for row in rows:  # a job that is gone comes back as it was recorded
            if row["kind"] == "cron_removed" and row["_job"] not in there:
                if row["_job"] in before:
                    kept.append(before[row["_job"]])
                    done.append((row, "restored", None))
                else:
                    passed.append((row, "no copy to restore", False))
        if isinstance(doc, dict):
            doc["jobs"] = kept
        if not kept and self.home.fold(JOBS) not in self.found.before:
            return None, done, passed  # there was no jobs file at switch-on and no job is left: no file again
        whole = doc if isinstance(doc, dict) else kept
        try:
            data = json.dumps(whole, indent=2, ensure_ascii=False).encode("utf-8")
        except UnicodeEncodeError:  # half of a surrogate pair in some value: written escaped, as it was read
            data = json.dumps(whole, indent=2).encode("ascii")
        return data, done, passed

    def bytecode(self, row: dict) -> None:
        """A row of bytecode alone: each such file leaves its folder for the held folder, and the folder it came
        in goes with it when that leaves it empty. A file in the profile goes as any file a revert takes out
        does (``_hold``). A file in a folder outside the profile goes there under a number (``_hold_outside``),
        and the index names each under the row from its move on: ``outside``, a list of ``{"held", "folder",
        "name"}``. The server, the hook or the job stays as it is: Python writes the bytecode again from the
        sources, which did not change."""
        held = None
        for rel in row["_held"]:
            if not self.home.plain_parents(rel):
                return self._skip(row, "a link is in the way")
            held = self._hold(rel) or held
            self._prune(rel)
        moved: list = []
        if row.get("_outside"):
            if self.look is None:
                roots = self.found.base["programs"].get("roots")
                self.look = _Programs(self.home, roots[1:] if isinstance(roots, list) else [], lambda key: False)
                self.look.entries = PROGRAM_MOVE_LOOKS
            self.partly[row["id"]] = moved
            for folder, item in row["_outside"]:
                name = self._hold_outside(folder, item)
                if name:
                    moved.append({"held": name, "folder": folder, "name": item})
                    self.entries.setdefault(row["id"], _public(row))["outside"] = moved
            for folder in dict.fromkeys(folder for folder, _ in row["_outside"]):  # also where a file was gone
                self._prune_outside(folder, [item for where, item in row["_outside"] if where == folder])
        self._done(row, "held", True, held=os.path.dirname(held) if held else None, outside=moved or None)

    def _hold_outside(self, folder: str, item: str) -> Optional[str]:
        """Move the file *item* of the program folder *folder*, which is outside the profile, into the held
        folder, and return where it went: ``outside/<number>``. The number is the launcher's own, so no name in
        that folder decides where a file lands; the index keeps the folder and the name. None when the file is
        gone. The path is looked at part by part from the granted folder down (``_Programs.kind``): with a link
        on the way, or a link at its end, nothing is moved, read or removed, and the row is left. One revert
        spends ``PROGRAM_MOVE_LOOKS`` such looks at most."""
        path = os.path.join(folder, *item.split("/"))
        kind = self.look.kind(path)
        if kind == "absent":
            return None
        if kind == "dir":
            raise IsADirectoryError(path)
        if kind != "file":
            raise _NotHeld(TOO_MANY_TO_MOVE if kind == "cut" else "a link is in the way")
        self._go()
        if self.outside is None:
            self.outside = _private_dir(self._held(), "outside")
        self.outside_count += 1
        target = self.outside / f"{self.outside_count:06d}"
        try:
            _replace(path, target)
        except OSError as exc:
            if not _other_volume(exc):
                raise
            # The held folder is on another volume: the file is copied, the copy is checked, and only then
            # does it leave its folder.
            self._copy_out(path, target)
        _tighten(target)
        return f"outside/{target.name}"

    def _prune_outside(self, folder: str, items: list) -> None:
        """Remove the folders the bytecode *items* of the program folder *folder* came in, the deepest first,
        where they are empty and the record holds no file below them. The program folder itself stays, and so
        does whatever is no real folder."""
        recorded = self.found.base["programs"]["folders"].get(folder)
        had: set = set()
        for name in (recorded.get("files") if isinstance(recorded, dict) else None) or ():
            above = name.rpartition("/")[0]
            while above and above not in had:
                had.add(above)
                above = above.rpartition("/")[0]
        empty: set = set()
        for name in items:
            above = name.rpartition("/")[0]
            while above and above not in had and above not in empty:
                empty.add(above)
                above = above.rpartition("/")[0]
        for above in sorted(empty, key=len, reverse=True):  # a folder is listed after every folder below it
            path = os.path.join(folder, *above.split("/"))
            if self.look.kind(path) != "dir":
                continue
            self._go()
            with suppress(OSError):
                os.rmdir(path)  # an empty folder only

    def turn_off(self, rows: list[dict]) -> None:
        """The entries of *rows*, each turned off with the switch Hermes has for it: ``enabled: false`` in the
        settings of an MCP server. No file the entry runs is moved or changed. config.yaml is edited as
        ``config_keys`` edits it (the same look, the same tries, one rename), and after it: an entry whose
        setting came back from the record is turned off as well. An entry that is not in the settings runs
        nothing and needs no edit. A row is reverted once that edit is the file; then the record takes the
        entries as off (``_record_off``), and ``turned_off`` in the answer names those the settings hold."""
        if not rows:
            return
        paths = {row["id"]: (*row["_path"], "enabled") for row in rows}
        wanted: dict = {}
        for section, name, key in paths.values():
            wanted.setdefault(section, {}).setdefault(name, {})[key] = False
        off = json.dumps(wanted).encode("utf-8")  # read as YAML: those entries as they are to be
        path = self.home.actual(CONFIG)
        was = self.found.before.get(self.home.fold(CONFIG), (CONFIG, _ABSENT))[1]
        doc: Optional[dict] = None
        for _ in range(_SAVE_TRIES):
            seen, doc = self._look(CONFIG), None
            if seen[0] == "absent":
                break  # no settings: nothing of them runs
            if seen[0] != "file":
                return self._skip(rows, "a link is in the way")
            doc = _parse_config(seen[1]) if seen[1] is not None else None
            if doc is None:
                return self._skip(rows, "config.yaml cannot be edited")
            on = [at for at in paths.values() if isinstance(_dig(doc, at[:-1]), dict) and _dig(doc, at) is not False]
            if not on:
                break
            try:
                text = _edit_config(seen[1], off, on)
                doc = _parse_config(text)
            except Exception:  # the editor could not load or write it: nothing was changed
                return self._skip(rows, "config.yaml cannot be edited")
            if doc is None or any(_dig(doc, at) is not False for at in on):
                return self._skip(rows, "config.yaml cannot be edited")
            # The held folder keeps the settings file as the sandbox left it: the first file this revert replaced.
            first = self.dir is None or not os.path.lexists(self.dir / "files" / CONFIG)
            if self._swap(CONFIG, seen, text, self._mode_for(was, path), hold=first):
                break
        else:
            return self._skip(rows, SAVED_MEANWHILE.format(CONFIG))
        self._record_off(rows, off, list(paths.values()))
        for row in rows:
            if doc is not None and _dig(doc, paths[row["id"]]) is False:
                self._done(row, "turned_off", False)
                self.turned_off.append({"id": row["id"], "label": row["label"], "name": row["name"],
                                        "folder": row.get("_folder")})
            else:
                self._done(row, "not_configured", False)

    def _record_off(self, rows: list[dict], off: bytes, paths: list) -> None:
        """Note in the record that the entries of *rows* are off. The settings it holds for them, and its copy
        of config.yaml, get ``enabled: false``: a setting that a later revert puts back from the record comes
        back off. Each entry is marked, so its folders give no second row. When the record cannot be written
        the entries are off all the same, and a later look lists their rows again."""
        try:
            base = self.found.base
            doc = base["config"].get("doc")
            held = [at for at in paths if isinstance(_dig(doc, at[:-1]), dict)]
            rel, entry = self.found.before.get(self.home.fold(CONFIG), (CONFIG, _ABSENT))
            copy = _read_bytes(self.store / "base" / rel) if entry.get("copy") else b""
            if held and copy and hashlib.sha256(copy).hexdigest() == entry.get("sha256"):
                copy = _edit_config(copy, off, held)
                _write(self.store / "base" / rel, copy)
                entry.update(size=len(copy), sha256=hashlib.sha256(copy).hexdigest())
            for at in held:
                _dig(doc, at[:-1])["enabled"] = False
            for row in rows:
                base["programs"]["entries"][row["_program"]]["off"] = True
            _write_json(self.store / "baseline.json", base)
        except Exception as exc:
            log.warning("hand-back: the record could not take the entries that were turned off (%s): their rows "
                        "are listed again", _cause(exc))

    def hooks_off(self, rows: list[dict]) -> None:
        """The shell hooks of *rows*, each turned off by taking its approval out of ``ALLOWLIST``: Hermes runs a
        hook only while that file names its event and its command text. The file is edited as the other shared
        files are (one look, ``_SAVE_TRIES`` tries, one rename), after the rows that put it back. While the
        settings accept every hook without its approval (``hooks_auto_accept``), no edit of that file turns a
        hook off: the rows are left, and the reason says so. No file a hook runs is moved or changed."""
        if not rows:
            return
        entries = self.found.base["programs"]["entries"]
        pairs = {(str(entries[row["_program"]].get("event")), str(entries[row["_program"]].get("command")))
                 for row in rows}
        settings = self._look(CONFIG)
        doc = _parse_config(settings[1]) if settings[0] == "file" and settings[1] is not None else None
        if settings[0] != "absent" and doc is None:
            return self._skip(rows, "config.yaml cannot be read")
        accept = (doc or {}).get("hooks_auto_accept", False)
        if accept is True or (isinstance(accept, str) and accept.strip().lower() in ("1", "true", "yes", "on")):
            return self._skip(rows, HOOKS_ACCEPTED)
        path = self.home.actual(ALLOWLIST)
        was = self.found.before.get(self.home.fold(ALLOWLIST), (ALLOWLIST, _ABSENT))[1]
        for _ in range(_SAVE_TRIES):
            seen = self._look(ALLOWLIST)
            if seen[0] == "absent":
                break  # no approval is kept: no hook runs
            if seen[0] != "file":
                return self._skip(rows, "a link is in the way")
            data, readable = _without_approvals(seen[1], pairs)
            if not readable:
                return self._skip(rows, f"{ALLOWLIST} cannot be edited")
            if data is None:
                break
            # The held folder keeps the approvals as the sandbox left them: the first file this revert replaced.
            first = self.dir is None or not os.path.lexists(self.dir / "files" / ALLOWLIST)
            if self._swap(ALLOWLIST, seen, data, self._mode_for(was, path), hold=first):
                break
        else:
            return self._skip(rows, SAVED_MEANWHILE.format(ALLOWLIST))
        self._record_file_off(rows, ALLOWLIST, lambda copy: _without_approvals(copy, pairs)[0])
        for row in rows:
            self._done(row, "turned_off", False)
            self.turned_off.append({"id": row["id"], "label": row["label"], "name": row["name"],
                                    "folder": row.get("_folder")})

    def jobs_off(self, rows: list[dict]) -> None:
        """The cron jobs of *rows*, each paused as ``hermes cron pause`` pauses a job (``_jobs_paused``), under
        the lock of the jobs file and after the rows that put jobs back: a job that came back from the record
        is paused as well. A job that is not in the file runs nothing and needs no edit. No file a job runs is
        moved or changed. ``turned_off`` in the answer names the jobs the file holds, each with its id."""
        if rows:
            with self._jobs_locked():
                self._pause_jobs(rows)

    def _pause_jobs(self, rows: list[dict]) -> None:
        entries = self.found.base["programs"]["entries"]
        ids = {row["id"]: str(entries[row["_program"]].get("job")) for row in rows}
        wanted, there, made = set(ids.values()), set(), (None, None)
        path = self.home.actual(JOBS)
        was = self.found.before.get(self.home.fold(JOBS), (JOBS, _ABSENT))[1]
        for _ in range(_SAVE_TRIES):
            seen = self._look(JOBS)
            if seen[0] == "absent":
                break  # no jobs file: no job runs
            parsed = _parse_jobs(seen[1]) if seen[0] == "file" else None
            if parsed is None:
                return self._skip(rows, "cron/jobs.json cannot be edited")
            data, there = _jobs_paused(parsed, wanted)
            if data is None or self._swap(JOBS, seen, data, self._mode_for(was, path)):
                made = (seen[1], data)
                break
        else:
            return self._skip(rows, SAVED_MEANWHILE.format(JOBS))
        recorded = self.found.base["cron"].get("jobs") or {}
        for job_id in wanted:
            if isinstance(recorded.get(job_id), dict):
                recorded[job_id]["enabled"] = False
        # A copy that held the bytes the file held gets the bytes the file got: the two stay the same.
        self._record_file_off(rows, JOBS, lambda copy: made[1] if copy == made[0]
                              else _jobs_paused(_parse_jobs(copy), wanted)[0])
        for row in rows:
            if ids[row["id"]] in there:
                self._done(row, "turned_off", False)
                self.turned_off.append({"id": row["id"], "label": row["label"], "name": row["name"],
                                        "folder": row.get("_folder"), "job": ids[row["id"]]})
            else:
                self._done(row, "not_configured", False)

    def _record_file_off(self, rows: list[dict], rel: str, edit) -> None:
        """Note in the record that the entries of *rows* are off. Its copy of the shared file *rel* gets the
        edit the file got (*edit*: the copy's bytes to the new ones, None for no change), so a later revert that
        puts the file back from the copy leaves them off, and the file reads as it was recorded. Each entry is
        marked, so its folders give no second row. When the record cannot be written the entries are off all
        the same, and a later look lists their rows again."""
        try:
            base = self.found.base
            name, entry = self.found.before.get(self.home.fold(rel), (rel, _ABSENT))
            copy = _read_bytes(self.store / "base" / name) if entry.get("copy") else b""
            if copy and hashlib.sha256(copy).hexdigest() == entry.get("sha256"):
                new = edit(copy)
                if new is not None:
                    _write(self.store / "base" / name, new)
                    entry.update(size=len(new), sha256=hashlib.sha256(new).hexdigest())
            for row in rows:
                base["programs"]["entries"][row["_program"]]["off"] = True
            _write_json(self.store / "baseline.json", base)
        except Exception as exc:
            log.warning("hand-back: the record could not take the entries that were turned off (%s): their rows "
                        "are listed again", _cause(exc))

    def _try(self, call, rows) -> None:
        """Run one step; one that fails (a file held open or read-only, a value that cannot be written back) or
        that the caller stopped waiting for skips its rows and leaves the other steps to go on."""
        try:
            call(rows)
        except Exception as exc:
            rest = [row for row in (rows if isinstance(rows, list) else [rows]) if row["id"] not in self.results]
            # A file or a folder that could not be copied whole to the held folder says so in its own words.
            self._skip(rest, NOT_REACHED if isinstance(exc, _Stopped) else exc.reason if isinstance(exc, _NotHeld)
                       else f"could not be changed ({exc.__class__.__name__})")

    def run(self, rows: list[dict]) -> dict:
        def of(*prefixes):
            return [row for row in rows if row["kind"].startswith(prefixes)]

        if rows and not self._begin(rows):
            # Without its index the held folder would not keep the sandbox's version of every row: nothing is
            # changed, and the rows count as left.
            self._skip(rows, NOT_INDEXED)
            rows = []
        for row in of("link_"):  # links first: nothing below is restored through one
            self._try(self.link, row)
        for row in of("install_"):
            self._try(self.install, row)
        for row in of("config_file", "cron_file", "file_", "env_"):
            self._try(self.shared_file if row["kind"] in ("config_file", "cron_file") else self.file, row)
        self._try(self.config_keys, of("config_added", "config_changed", "config_removed"))
        self._try(self.cron_jobs, of("cron_new", "cron_changed", "cron_removed"))
        for row in of("program_bytecode"):
            self._try(self.bytecode, row)
        # After the rows of settings, approvals and jobs: what came back from the record is turned off too.
        off = {section: [row for row in of("program_changed") if row["_path"][0] == section]
               for section in ("hooks", "cron")}
        self._try(self.turn_off, [row for row in of("program_changed") if row["_path"][0] not in off])
        self._try(self.hooks_off, off["hooks"])
        self._try(self.jobs_off, off["cron"])
        for row in of("folder_"):
            self._try(self.folder, row)
        reverted = [row["id"] for row in rows if row["id"] in self.results]
        # A row that ended after some of its bytecode had left a folder outside the profile stays in the index,
        # pending: the index alone says where those files came from.
        self._end(reverted + [row_id for row_id, moved in self.partly.items() if moved and row_id not in reverted])
        return {"open": True, "reverted": reverted, "skipped": self.skipped, "left": sorted(self.left),
                **({"unreverted": sorted(self.unreverted)} if self.unreverted else {}),
                **({"reinstall": sorted(self.reinstall)} if self.reinstall else {}),
                **({"relink": [{"path": path, "target": target} for path, target in self.relink.items()]}
                   if self.relink else {}),
                **({"missing": sorted(self.missing)} if self.missing else {}),
                **({"turned_off": self.turned_off} if self.turned_off else {}),
                **({"index_error": self.index_error} if self.index_error else {}),
                "held": str(self.dir) if self.dir is not None else None, "results": [self.results[i] for i in reverted]}


def revert(home, state_dir, row_ids="all", *, stop: Optional[threading.Event] = None) -> dict:
    """Put the baseline back for the rows named: ids, ``"all"`` (every Tier 1 row), ``"unanswered"`` (those
    without a ``keep``) or ``"fixed"`` (those that are never offered: env files and credential stores). The
    sandbox's version of each goes to ``handback/held/<time>/`` with an index (``held.json``). The index is
    written before the first change, with every row ``pending``, and again at the end with the rows that were
    reverted (``held`` reads both). When it cannot be written first, nothing is changed: every row is skipped
    with ``NOT_INDEXED`` and is in ``left``. ``index_error`` (only then, and when the index does not hold all
    it is to hold after rows were reverted: its last write failed, or a job record was left out) says why;
    ``reverted`` and ``results`` name what was reverted all the same. A row that no
    longer differs is skipped, so a second revert does nothing; so is a row where nothing of the sandbox's is in
    the home and no copy was kept (a credential file it removed): nothing can be done for it here. A row whose
    file cannot be moved or written is skipped with the reason and the others go on. Text the agent reads is
    touched only when named, and only a new file can be held: no copy of the others was kept. ``left`` names the
    Tier 1 rows asked for whose sandbox version is still in the home afterwards: with any, the profile is not
    ready to be handed back. ``unreverted`` (only when there are any) names the rows that were left on purpose:
    the profile's own file, changed, with no copy to put back (``NO_COPY_REVERT``); they hold nothing up.
    ``reinstall`` (only when there are any) names the installs the profile had at switch-on that differed and
    were moved out: they are not put back, and the servers have to be installed again.
    A link the profile had at switch-on is made again with its recorded target, whatever the session left in its
    place. ``relink`` (only when there are any) names the links that could not be made, each ``{"path",
    "target"}``: what the sandbox put there is out of the profile, and the user makes the link.
    A link that leads out of the home is removed, and what the record has in its place comes back: the files a
    copy was kept of, the folders, the links. ``missing`` (only when there are any) names the files of the record
    that are not back because no copy was kept: below such a link, in a folder with more files than one listing
    takes (the row of either is reverted with ``restored`` false), and a file the sandbox removed (its row is
    skipped and not left).
    A file or a folder whose permissions alone differ gets the recorded ones in place: nothing of it goes to the
    held folder. Whatever a revert writes or makes again gets the permissions the record holds for it, and a
    file that is moved out and has a second name keeps its own (``_tighten``).
    An entry whose program folders differ (an MCP server whose helper module changed) is turned off in its
    settings, and no file it runs is moved: ``turned_off`` (only when there are any) names each such entry,
    ``{"id", "label", "name", "folder"}``, with the first of its folders that differs. A row of bytecode alone
    is reverted by moving that bytecode to the held folder; its entry stays on. A shell hook is turned off by
    taking its approval out of ``ALLOWLIST``, a cron job by pausing it (its item in ``turned_off`` has ``job``).
    Once *stop* is set nothing more is changed in the home: the rows not reached are skipped and in ``left``."""
    found = _Diff(home, state_dir)
    if not found.open:
        return {"open": False, "reverted": [], "skipped": [], "left": [], "held": None, "results": []}
    rows, skipped = found.select(row_ids)
    return _Revert(found, skipped, stop).run(rows)


def revert_from_copies(home, state_dir, *, stop: Optional[threading.Event] = None) -> dict:
    """A revert when the list cannot be made (the look at the whole home fails or does not come back). It needs
    no such look: every file a copy was kept of at switch-on (config.yaml and cron/jobs.json whole, the hook
    approvals, scripts, hook files, the programs entries name) that is gone or differs from that copy is put back,
    every file in the folders that run that the record does not have is moved out, and so is every install that
    is new or differs. The answer has the shape of ``revert``'s, one row per file or install. What only the full
    look finds stays as it is: a link that leads out of the home, a changed file no copy was kept of, the text
    the agent reads; the baseline is left open for a later review. The folders the recorded MCP servers run from
    are compared as the list compares them, and an entry whose folder differs is turned off (``revert``)."""
    found = _Diff(home, state_dir, listed=False)
    if not found.open:
        return {"open": False, "reverted": [], "skipped": [], "left": [], "held": None, "results": []}
    return _Revert(found, [], stop).run(list(found.rows))


def revert_within(seconds: float, home, state_dir, row_ids="all", *, from_copies: bool = False) -> dict:
    """``revert`` (``revert_from_copies`` with *from_copies*), waited for *seconds* at most. A step that is late is
    told to stop: it changes nothing more in the home and names the rows it did not reach in ``left``, and its
    answer is waited for ``STOP_GRACE`` seconds longer (the one write that was under way). ``TimeoutError`` when
    it still does not come back; it writes nothing after that either."""
    stop, box = threading.Event(), {}

    def run() -> None:
        try:
            box["value"] = (revert_from_copies(home, state_dir, stop=stop) if from_copies
                            else revert(home, state_dir, row_ids, stop=stop))
        except BaseException as exc:  # handed to the caller below
            box["error"] = exc

    worker = threading.Thread(target=run, name="openshell-handback-revert", daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        stop.set()
        worker.join(STOP_GRACE)
    if worker.is_alive():
        raise TimeoutError(f"took longer than {seconds:g} seconds")
    if "error" in box:
        raise box["error"]
    return box["value"]


# -- what the user kept ------------------------------------------------------------------------------

def _state_now(where: _Home, item: dict, doc: Optional[dict], jobs: Optional[list]) -> Optional[str]:
    """The state digest of what a kept *item* names, as the home has it now (None when it cannot be told). A
    kept setting whose state is in the form that names a model entry by a few fields (``_route_state``) answers
    with that item's own state while the entry has that state in that form."""
    kind = str(item.get("kind") or "")
    if kind.startswith("program_"):
        # The folders an entry runs from are not read again for a status that is polled: a kept entry stays
        # listed while the settings hold it.
        path = tuple(item.get("path") or ())
        if path[:1] == ("cron",):
            return item.get("state") if any(_job_id(job, n) == path[-1] for n, job in enumerate(jobs or [])) else ""
        if doc is None:
            return None
        held = _dig(doc, path)  # the settings of a server, or the hooks of an event
        return item.get("state") if isinstance(held, dict) or (isinstance(held, list) and held) else ""
    if kind.startswith("config_") and kind != "config_file":
        if doc is None:
            return None
        path = tuple(item.get("path") or ())
        value = _tier1(doc).get(path)
        return item["state"] if item.get("state") == _route_state(path, value) else _digest(value)
    if kind.startswith("cron_") and kind != "cron_file":
        found = next((job for n, job in enumerate(jobs or []) if _job_id(job, n) == item.get("job")), None)
        if found is None:
            return _digest(["removed"]) if kind == "cron_removed" else ""
        payload = _payload(found)
        # As a row names it: without the next run unless that was the change, or by the fields of version 1.
        states = [_digest({k: v for k, v in payload.items() if k != "next_run_at"}), _digest(payload),
                  _digest(_payload(found, v1=True))]
        return item["state"] if item.get("state") in states else states[0]
    rel = item.get("rel")
    if not isinstance(rel, str) or not where.plain_parents(rel):
        return ""
    if kind.startswith("install_"):
        now = where.entry(where.actual(rel), read=False)[0]
        if now is not None and now["type"] == "dir":
            now["install"] = _install_summary(where.actual(rel))
        return _digest(_install_state(now) if now is not None else ["absent"])
    now = where.entry(where.actual(rel))[0] or _ABSENT
    if kind == "link_outside":
        return _digest(now.get("link"))
    if kind in ("config_file", "cron_file"):
        return _digest([now["type"], now.get("sha256"), now.get("link")])
    # As a row names it: without the permissions unless they were what differed.
    states = [_digest(_file_row_state(now)), _digest(_file_row_state(now, True))]
    return item["state"] if item.get("state") in states else states[0]


def _kept_in_home(home, items: list) -> list[dict]:
    """The *items* that are still in the home as they were kept. An item the user has since changed or removed
    is no longer the sandbox's; a config.yaml that cannot be read just now drops none of its items."""
    if not items:
        return []
    where = _Home(home, None)
    config = where.entry(where.actual(CONFIG), want_bytes=COPY_MAX_FILE)[1] if where.plain_parents(CONFIG) else None
    doc = _parse_config(config) if config is not None else ({} if _kind_at(where.actual(CONFIG)) == "absent" else None)
    parsed = _parse_jobs(where.entry(where.actual(JOBS), want_bytes=COPY_MAX_FILE)[1]) if where.plain_parents(JOBS) else None
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        try:
            now = _state_now(where, item, doc, parsed[1] if parsed else None)
        except Exception:  # its state cannot be read: the item stays
            now = None
        if now is None or now == item.get("state"):
            out.append(item)
    return out


def remember_kept(home, state_dir, row_ids: Iterable[str]) -> list[dict]:
    """Call when a hand-back ends with *row_ids* kept (Tier 1 rows the user chose to keep), before the baseline
    is closed: they join the profile's record of what was kept from a sandbox (``handback/kept.json``, host
    only), each with its label, name, detail and its state as kept. Earlier items that are no longer in the home
    as they were kept leave the record. The record is what ``kept`` reads; nothing else uses it, and deleting
    the file forgets it. Returns the record."""
    store = _store(state_dir)
    wanted = set(row_ids)
    found = _Diff(home, state_dir) if wanted else None
    rows = [row for row in (found.rows if found is not None and found.open else []) if row["id"] in wanted]
    old = _read_json(store / KEPT_FILE)
    items = {item["id"]: item for item in (old.get("items") if isinstance(old, dict) else None) or []
             if isinstance(item, dict) and isinstance(item.get("id"), str)}
    for row in rows:
        items[row["id"]] = {**{key: row[key] for key in ("id", "kind", "label", "name", "detail", "state")},
                            "kept_at": _stamp(), "path": list(row["_path"]) if "_path" in row else None,
                            "job": row.get("_job"), "rel": row.get("_rel")}
    record = _kept_in_home(home, sorted(items.values(), key=lambda item: item["id"]))
    if record:
        _private_dir(store)
        _write_json(store / KEPT_FILE, {"version": VERSION, "items": record})
    else:
        _remove(store / KEPT_FILE)
    return record


def kept(home, state_dir) -> list[dict]:
    """What the user kept from a sandbox and is still in the home as it was kept: ``[{"id", "kind", "label",
    "name", "detail", "kept_at"}]``, printable as they are. These run on this computer like the user's own (a
    kept secret source is run at every start, a kept one is pinned at the next switch-on); the status and the
    page name them with one line. Cheap when nothing was kept (one read of a file that is not there)."""
    record = _read_json(_store(state_dir) / KEPT_FILE)
    items = record.get("items") if isinstance(record, dict) else None
    if not isinstance(items, list) or not items:
        return []
    shown = ("id", "kind", "label", "name", "detail", "kept_at")
    return [{key: item.get(key) for key in shown} for item in _kept_in_home(home, items)]


# -- a token for a polled status ---------------------------------------------------------------------

def stamp(home, state_dir) -> str:
    """A short token that changes when the list ``diff`` gives may have changed: size and time of the two shared
    files, of the hook approvals, of the env files and the sign-in store, of the entries of the folders that run
    (``scripts``, ``hooks``; ``_STAMP_ENTRIES`` at most) and of the text folders' tops, and of the baseline, the
    answers and the kept record. Where permissions are compared (``_MODES``) those of each are part of it: they
    change without a new size or time. A few ``stat`` calls and no file is read, so a status that is polled can
    carry it; whoever shows the list reads it again when the token differs. Never raises."""
    parts: list = []
    try:
        where, store = _Home(home, None), _store(state_dir)
        mode = (lambda st: (stat.S_IMODE(st.st_mode),)) if _MODES else (lambda st: ())
        top = [CONFIG, JOBS, ALLOWLIST, *ENV_FILES, "auth.json", ".anthropic_oauth.json", *TIER2_FILES, *TIER2_TREES]
        for path in [*(where.actual(rel) for rel in top),
                     *(os.path.join(str(store), name) for name in ("baseline.json", "answers.json", KEPT_FILE))]:
            st = _lstat(path)
            parts.append(None if st is None else (_kind(st), st.st_size, st.st_mtime_ns, *mode(st)))
        left = _STAMP_ENTRIES
        stack = [where.actual(root) for root in COPIED_TREES]
        while stack and left > 0:
            folder = stack.pop()
            for name, st in _listing(folder):
                left -= 1
                kind = _kind(st)
                parts.append((name, kind, st.st_size if kind == "file" else 0, st.st_mtime_ns, *mode(st)))
                if kind == "dir":
                    stack.append(os.path.join(folder, name))
                if left <= 0:
                    break
    except Exception:
        parts.append("unreadable")
    return _digest(parts)


_KEPT_COUNTS: dict = {}  # state folder -> (stamp, how many kept items were in the home at that stamp)


def status_view(home, state_dir) -> dict:
    """What a polled status carries of the hand-back: ``open`` (a baseline is open), ``stamp`` (above) and
    ``kept`` (how many kept items are still in the home; counted again only when the stamp differs). Never
    raises."""
    try:
        token, key = stamp(home, state_dir), os.fspath(state_dir)
        if _KEPT_COUNTS.get(key, ("", 0))[0] != token:
            _KEPT_COUNTS[key] = (token, len(kept(home, state_dir)))
        return {"open": is_open(state_dir), "stamp": token, "kept": _KEPT_COUNTS[key][1]}
    except Exception:
        return {"open": False, "stamp": "", "kept": 0}


# -- writes the launcher makes for the user ---------------------------------------------------------

def tier1_paths(home) -> dict:
    """``{path: state}`` for every Tier 1 entry of the home's config.yaml as it is now (empty when it cannot be
    read). A host route takes it before and after its own write: the paths whose state differs are the ones it
    wrote, which is what ``update_baseline_for_host_write`` wants as *config_keys*."""
    where = _Home(home, None)
    data = where.entry(where.actual(CONFIG), want_bytes=COPY_MAX_FILE)[1] if where.plain_parents(CONFIG) else None
    entries = _tier1(_parse_config(data) or {})
    return {path: _row("", "", "", "", "", state=value)["state"] for path, value in entries.items()}


def update_baseline_for_host_write(home, state_dir, *, files: Iterable[str] = (), config_keys: Iterable[str] = ()) -> dict:
    """Call right after a launcher host route wrote *files* (paths relative to the home, such as ``.env``) or the
    config.yaml keys *config_keys* (``custom_providers``, ``mcp_servers.name``, or a path as ``tier1_paths``
    gives it) for the user: their current state becomes the baseline's, so the edit is not later listed as the
    sandbox's. Only what is named is taken: config.yaml and cron/jobs.json are shared with the sandbox and are
    never taken whole (ValueError)."""
    files = [str(f).replace("\\", "/").rstrip("/") for f in files]
    paths = [tuple(map(str, key)) if isinstance(key, (tuple, list)) else tuple(str(key).split(".")) for key in config_keys]
    config_keys = [".".join(path) for path in paths]
    store = _store(state_dir)
    base = _read_json(store / "baseline.json")
    if not isinstance(base, dict) or not isinstance(base.get("manifest"), dict):
        return {"updated": False, "files": [], "config_keys": []}
    where = _Home(home, base.get("case_insensitive"))
    for rel in files:
        if where.fold(rel) in (where.fold(CONFIG), where.fold(JOBS)):
            raise ValueError(f"{rel} is shared with the sandbox and is never taken whole")
        if not rel or rel.startswith("/") or ":" in rel or ".." in rel.split("/"):
            raise ValueError(f"not a path inside the profile: {rel!r}")
    manifest = base["manifest"]
    folded = {where.fold(rel): rel for rel in manifest}
    stores = {where.fold(rel) for rel in _credential_rels(where)}
    for rel in files:
        old_rel = folded.get(where.fold(rel), rel)
        old = manifest.pop(old_rel, {})
        _remove(store / "base" / old_rel)
        is_store = where.fold(rel) in stores or bool(old.get("store"))
        entry, data = (where.entry(where.actual(rel), want_bytes=0 if is_store else COPY_MAX_FILE)
                       if where.plain_parents(rel) else (None, None))
        if entry is None:
            continue
        if is_store and entry["type"] == "dir":  # a credential folder is known by being the same folder
            entry["ino"] = getattr(_lstat(where.actual(rel)), "st_ino", None)
        entry["tier"] = old.get("tier", 1)
        entry.update({flag: True for flag, on in (("store", is_store), ("ref", old.get("ref"))) if on})
        if data is not None:
            _private_dir(store / "base", os.path.dirname(rel))
            _write(store / "base" / rel, data)
            entry["copy"] = True
        manifest[rel] = entry
    current = where.entry(where.actual(CONFIG), want_bytes=COPY_MAX_FILE)[1] if where.plain_parents(CONFIG) else None
    doc = _parse_config(current)
    if not config_keys or doc is None or base["config"]["state"] not in ("ok", "absent"):
        _write_json(store / "baseline.json", base)  # a config that cannot be read keeps its rows
        return {"updated": True, "files": files, "config_keys": []}
    base_doc = base["config"].get("doc") if isinstance(base["config"].get("doc"), dict) else {}
    copy = _edit_config(_read_bytes(store / "base" / CONFIG), current, paths, doc)
    for path in paths:
        value, node = _dig(doc, path), base_doc
        for part in path[:-1]:
            node = node.setdefault(part, {}) if value is not None else node.get(part)
            if not isinstance(node, dict):
                break
        if isinstance(node, dict) and value is None:
            node.pop(path[-1], None)
        elif isinstance(node, dict):
            node[path[-1]] = value
    _private_dir(store / "base")
    _write(store / "base" / CONFIG, copy)
    name = folded.get(where.fold(CONFIG), CONFIG)
    manifest[name] = {"mode": 0o600, "mtime_ns": 0, "link": None, "tier": 1, **manifest.get(name, {}), "type": "file",
                      "size": len(copy), "sha256": hashlib.sha256(copy).hexdigest(), "copy": True}
    base["config"] = {"state": "ok", "doc": base_doc}
    _write_json(store / "baseline.json", base)
    return {"updated": True, "files": files, "config_keys": config_keys}
