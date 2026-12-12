"""The list of cron jobs for all profiles through the launcher (launcher/proxy.py).

The desktop's Routines page asks the backend of the window's profile for the cron jobs of all profiles
(``GET /api/cron/jobs?profile=all``). The launcher answers for one profile, and the backend in the sandbox is
started with ``serve --isolated``, which lists only the profile it was started for. So the launcher passes this
one read on as it is. On every other route it refuses ``all`` like the name of a profile it does not serve: where
Hermes takes ``profile`` for a name, ``all`` is a profile's name.

The first test holds the fact this rests on, with Hermes's own functions in a Hermes root of the test's own. The
others send requests through the proxy in front of an upstream that records each request head it receives (the kit
of test_launcher.py), and check the status and what reached the upstream.
"""
import asyncio
import json
import urllib.parse
from pathlib import Path

import pytest

import test_settings_routes as SR
from openshell.launcher.host_routes import HostRoutes
from openshell.launcher.proxy import MAX_HEAD, Proxy, Upstream
from test_launcher import INNER, OUTER, FakeUpstream, _exchange, _get, _with_proxy

AUTH = f"X-Hermes-Session-Token: {OUTER}"
JOBS = "/api/cron/jobs"
STATUS = "/api/plugins/openshell/status"  # a host route, in the kit's proxy and in the launcher's own table
NOT_SERVED = "This sandboxed backend serves one profile; {!r} is not it."
METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
UPGRADE = ("Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Key: x", "Sec-WebSocket-Version: 13")
# Values of ``profile`` that Hermes's cron list reads as every profile, and values it reads as the name of one.
SPELLINGS = [pytest.param(value, True, id=name) for name, value in (
    ("all", "all"), ("upper-case", "ALL"), ("mixed-case", "All"), ("spaces-around", " all "),
    ("tab-and-line-end-around", "\tall\n"))]
SPELLINGS += [pytest.param(value, False, id=name) for name, value in (
    ("shorter", "al"), ("longer", "alll"), ("space-inside", "a ll"), ("two-names", "all,work"), ("slash", "all/"),
    ("nul", "all\x00"), ("star", "*"))]
# Targets with the value ``all`` that are not the list of cron jobs as the desktop asks for it: other routes of
# Hermes, a host route, the list's path in another spelling, and targets that the launcher and a server can split
# at different places.
OTHER_TARGETS = [pytest.param(target, id=name) for name, target in (
    ("one-job", f"{JOBS}/0123456789ab?profile=all"), ("the-runs-of-a-job", f"{JOBS}/0123456789ab/runs?profile=all"),
    ("trailing-slash", f"{JOBS}/?profile=all"), ("sessions-of-profiles", "/api/profiles/sessions?profile=all"),
    ("config", "/api/config?profile=all"), ("host-route", f"{STATUS}?profile=all"),
    ("encoded-path", "/api/cron/%6Aobs?profile=all"), ("upper-case-path", "/API/CRON/JOBS?profile=all"),
    ("path-parameter", f"{JOBS};v=1?profile=all"), ("host-before-the-path", f"//127.0.0.1{JOBS}?profile=all"),
    ("fragment-mark", f"{JOBS}?profile=all#&profile=other"))]


def core(module: str, name: str):
    """A function of Hermes's own, or a skip when this Hermes does not have it under that name."""
    try:
        return getattr(__import__(module, fromlist=[name]), name)
    except (ImportError, AttributeError):
        pytest.skip(f"this Hermes has no {module}.{name}")


class Backend:
    """Hermes's cron list as a backend of the profile ``work`` gives it. The Hermes root is the test's own and
    holds the profiles ``default``, ``other`` and ``work`` with one cron job each; the process home is the home of
    ``work``, as the launcher starts the backend in the sandbox."""

    def __init__(self, root: Path, monkeypatch):
        self.root, self.home = root, root / "profiles" / "work"
        self._record = core("hermes_cli.isolated_scope", "record_launch_scope")
        self._route = core("hermes_cli.web_routers.cron", "list_cron_jobs")
        self._list = core("hermes_cli.web_routers.cron", "_list_cron_jobs_sync")
        self._refusal = core("fastapi", "HTTPException")
        store = core("hermes_cli.web_server_cron", "_cron_store_scope")
        from hermes_constants import get_default_hermes_root

        monkeypatch.setenv("HERMES_HOME", str(self.home))
        found = Path(get_default_hermes_root()).resolve()
        if found != root.resolve():  # before anything is listed: never the profiles of another folder
            raise RuntimeError(f"the Hermes root resolves to {found}, outside the test folder {root}; refusing to "
                               "run (keep pytest's temp folder out of the Hermes folder)")
        self.close()
        for name, home in (("default", root), ("other", root / "profiles" / "other"), ("work", self.home)):
            home.mkdir(parents=True, exist_ok=True)
            (home / "config.yaml").write_text("model:\n  provider: custom\n", encoding="utf-8")
            with store(home) as cron_jobs:
                cron_jobs.create_job(prompt="say hello", schedule="every 1h", name=f"job of {name}")

    def isolated(self):
        """Record the launch scope of ``serve --isolated`` for this process. Returns the profile it lists."""
        return self._record(isolated=True, desktop_owned=False)

    def close(self) -> None:
        """Leave the process without a launch scope, as a process that was not started isolated has it."""
        self._record(isolated=False, desktop_owned=False)

    def jobs(self, profile: str) -> list:
        """The answer of the route behind ``GET /api/cron/jobs?profile=<profile>``, as (profile, job name)."""
        return sorted((job["profile"], job["name"]) for job in asyncio.run(self._route(profile)))

    def reads_as_all(self, value: str) -> bool:
        """Whether the list takes *value* for every profile: without a launch scope it then holds the jobs of
        all three. A value it takes for the name of a profile gives that profile's jobs, or a refusal."""
        try:
            listed = self._list(value)
        except self._refusal:
            return False
        return sorted(job["profile"] for job in listed) == ["default", "other", "work"]


@pytest.fixture
def backend(tmp_path, monkeypatch):
    built = Backend(tmp_path / "root", monkeypatch)
    yield built
    built.close()


def _request(method: str, path: str, port: int, *headers: str, body: bytes = b"") -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}", *headers]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def _answer(raw: bytes) -> tuple:
    """The status of a response, and its sentence when the launcher answered by itself (else None)."""
    head, _, body = raw.partition(b"\r\n\r\n")
    try:
        sentence = json.loads(body)["detail"]
    except (ValueError, KeyError, TypeError):
        sentence = None
    return int(head.split(b" ", 2)[1]), sentence


def _ask(method: str, path: str, *headers: str, body: bytes = b"") -> tuple:
    """One request through the kit's proxy: the status, the launcher's sentence, the heads the upstream received."""
    async def scenario(port, upstream):
        raw = await _exchange(port, _request(method, path, port, *headers, body=body))
        return (*_answer(raw), list(upstream.heads))
    return _with_proxy(scenario)


def _launcher(scenario, **parts):
    """The kit's ``_with_proxy`` with the parts of the proxy that a test names taken from that test."""
    async def main():
        upstream = FakeUpstream()
        up_server = await asyncio.start_server(upstream.handle, "127.0.0.1", 0)
        up_port = up_server.sockets[0].getsockname()[1]
        built = {"upstream": lambda: Upstream("127.0.0.1", up_port, INNER), "unavailable": dict,
                 "own_profile": lambda name: name in ("", "work", "current"),
                 "host_route": lambda method, path: None, "public_paths": frozenset(), **parts}
        proxy = Proxy(outer_token=OUTER, **built)
        server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0, limit=MAX_HEAD)
        port = server.sockets[0].getsockname()[1]
        try:
            return await scenario(port, upstream)
        finally:
            server.close()
            up_server.close()
    return asyncio.run(main())


# -- what the backend in the sandbox answers --------------------------------------------------------------------

def test_an_isolated_backend_lists_only_the_profile_it_was_started_for(backend):
    """Without a launch scope the list for ``all`` holds the jobs of every profile under the root. With the scope
    of ``serve --isolated`` it holds the jobs of ``work`` and of no other profile, as the list for ``work`` does."""
    every = [("default", "job of default"), ("other", "job of other"), ("work", "job of work")]
    assert backend.jobs("all") == every
    assert backend.isolated() == "work"
    assert backend.jobs("all") == [("work", "job of work")] == backend.jobs("work")


@pytest.mark.parametrize("value, is_all", SPELLINGS)
def test_the_launcher_passes_on_what_hermes_reads_as_all_and_nothing_else(value, is_all, backend):
    """Hermes's list strips the value and ignores its case; any other value is the name of a profile to it."""
    assert backend.reads_as_all(value) is is_all
    status, sentence, heads = _ask("GET", f"{JOBS}?profile={urllib.parse.quote(value, safe='')}", AUTH)
    assert (status, sentence, len(heads)) == ((200, None, 1) if is_all else (403, NOT_SERVED.format(value), 0))


# -- the one read that is passed on -----------------------------------------------------------------------------

@pytest.mark.parametrize("query", [
    "profile=all", "profile=work&profile=all", "profile=all&profile=current&profile=", "limit=5&profile=all"],
    ids=["all", "own-and-all", "all-current-empty", "beside-another-key"])
def test_the_list_for_all_profiles_reaches_the_sandbox_as_it_was_sent(query):
    """``all`` alone, and beside the values the launcher takes for its own profile. The upstream gets the target
    unchanged, with the sandbox's token and without the launcher's."""
    status, _sentence, heads = _ask("GET", f"{JOBS}?{query}", AUTH, f"Referer: http://x/?token={OUTER}")
    assert status == 200
    (head,) = heads
    assert head.startswith(f"GET {JOBS}?{query} HTTP/1.1\r\n".encode())
    assert f"X-Hermes-Session-Token: {INNER}".encode() in head and OUTER.encode() not in head


def test_the_list_for_all_profiles_without_the_launchers_token_is_answered_as_the_list_for_its_own_profile():
    for header in ((), (f"X-Hermes-Session-Token: {INNER}",)):
        own, every = (_ask("GET", f"{JOBS}?profile={value}", *header) for value in ("work", "all"))
        assert own == every == (401, "Unauthorized", [])


def test_the_list_for_all_profiles_while_the_sandbox_is_down_is_answered_as_the_list_for_its_own_profile():
    async def scenario(port, upstream):
        raws = [await _exchange(port, _get(f"{JOBS}?profile={value}", port, AUTH)) for value in ("work", "all")]
        return [_answer(raw) for raw in raws], list(upstream.heads)

    answers, heads = _launcher(scenario, upstream=lambda: None)
    assert answers == [(503, "Sandbox is not running.")] * 2 and heads == []


# -- what stays refused -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("target", OTHER_TARGETS)
def test_all_on_anything_but_the_list_of_cron_jobs_is_refused(target):
    """Where Hermes takes ``profile`` for a name, ``all`` is a profile's name."""
    assert _ask("GET", target, AUTH) == (403, NOT_SERVED.format("all"), [])


def test_all_on_a_public_path_is_refused_with_and_without_the_launchers_token():
    for header in ((), (AUTH,)):
        assert _ask("GET", "/api/status?profile=all", *header) == (403, NOT_SERVED.format("all"), [])


@pytest.mark.parametrize("method", [method for method in METHODS if method != "GET"])
def test_all_on_the_list_with_another_method_is_refused(method):
    body = b"" if method == "HEAD" else b"{}"
    assert _ask(method, f"{JOBS}?profile=all", AUTH, body=body) == (403, NOT_SERVED.format("all"), [])


def test_all_on_a_websocket_upgrade_of_the_list_is_refused():
    """An upgrade is a GET, and what follows it on the connection is not a read."""
    assert _ask("GET", f"{JOBS}?profile=all", AUTH, *UPGRADE) == (403, NOT_SERVED.format("all"), [])


def test_all_is_refused_when_a_host_route_of_the_launcher_answers_the_lists_path():
    """A host route answers for the launcher's own profile: it is not run for ``all``."""
    ran = []

    async def listed(req, body):
        ran.append(req.target)
        return 200, [], {}

    async def scenario(port, upstream):
        raw = await _exchange(port, _get(f"{JOBS}?profile=all", port, AUTH))
        return (*_answer(raw), list(upstream.heads))

    answer = _launcher(scenario, host_route=lambda method, path: listed if path == JOBS else None)
    assert answer == (403, NOT_SERVED.format("all"), []) and ran == []


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("path", [JOBS, STATUS], ids=["forwarded", "host-route"])
def test_another_profiles_name_is_refused_on_every_method_and_route(method, path):
    assert _ask(method, f"{path}?profile=other", AUTH) == (403, NOT_SERVED.format("other"), [])


@pytest.mark.parametrize("query, named", [
    ("profile=all&profile=other", "all"), ("profile=other&profile=all", "other"),
    ("profile=work&profile=all&profile=other", "all")], ids=["all-first", "other-first", "own-all-other"])
def test_all_beside_another_profiles_name_is_refused(query, named):
    """The sentence names the first value that is not the launcher's own profile, as for any such request."""
    assert _ask("GET", f"{JOBS}?{query}", AUTH) == (403, NOT_SERVED.format(named), [])


# -- the proxy as the launcher builds it: the supervisor's profile check and the table of host routes -----------

def test_the_supervisors_profile_check_and_the_host_routes_pass_the_list_on_and_nothing_else(tmp_path):
    sup = SR._supervisor(tmp_path, SR._layout(tmp_path))
    refused = [(f"{JOBS}?profile=other", "other"), (f"{JOBS}/0123456789ab?profile=all", "all"),
               (f"{STATUS}?profile=all", "all"), ("/api/env?profile=all", "all")]

    async def scenario(port, upstream):
        targets = [f"{JOBS}?profile=all", *[target for target, _named in refused]]
        raws = [await _exchange(port, _get(target, port, AUTH)) for target in targets]
        return [_answer(raw) for raw in raws], list(upstream.heads)

    answers, heads = _launcher(scenario, own_profile=sup.owns_profile, host_route=HostRoutes(sup, lambda: None).match)
    assert answers == [(200, None), *[(403, NOT_SERVED.format(named)) for _target, named in refused]]
    assert [head.split(b"\r\n", 1)[0] for head in heads] == [f"GET {JOBS}?profile=all HTTP/1.1".encode()]


@pytest.mark.parametrize("method, path, fields", [
    ("POST", "/api/env/reveal", {}), ("PUT", "/api/env", {"value": "a-value"}), ("DELETE", "/api/env", {})])
def test_all_in_the_profile_field_of_a_body_is_refused(method, path, fields, tmp_path):
    sup = SR._supervisor(tmp_path, SR._layout(tmp_path))
    body = json.dumps({"key": "MODEL_API_KEY", "profile": "all", **fields}).encode()

    async def scenario(port, upstream):
        raw = await _exchange(port, _request(method, path, port, AUTH, body=body))
        return (*_answer(raw), list(upstream.heads))

    answer = _launcher(scenario, own_profile=sup.owns_profile, host_route=HostRoutes(sup, lambda: None).match)
    assert answer == (403, NOT_SERVED.format("all"), [])
