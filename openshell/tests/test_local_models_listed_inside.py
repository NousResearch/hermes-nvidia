"""What Hermes's model picker lists inside a sandbox for the local models of this computer.

With the sandbox off, Hermes builds the picker's row of local models from the model store of the Hermes data
folder. A sandbox is granted nothing of that store, so the backend inside builds its row from the entry the
launcher writes into the managed scope for Hermes's own model server. The launcher reads the ids of the host's
row at switch-on, where it asks Hermes's picker rule, keeps them with the pin, and writes them into every entry
it writes for the server. The row inside then lists the models right after the switch-on, before anything is
asked of the server. The entry declares no name: Hermes resolves a declared name as a provider name too, and a
saved endpoint of the user's under that name would lose its row and its address.

The picker inside is Hermes's own function behind ``GET /api/model/options``, asked as ``test_local_models_option``
asks Hermes inside: the profile's config in a home of its own, the managed scope as the launcher wrote it, and a
data folder without a model store. Every connection and name lookup is refused and listed meanwhile. The model
store, Hermes's reader of the server's state and the gateways are the stand-ins of
``test_local_models_in_the_picker``: no model server runs, no process is started and no model file is opened.
"""
import asyncio
import json
import socket
import threading
import time

import pytest

import test_local_models_in_the_picker as P
import test_local_models_option as T
from openshell.launcher import pins
from openshell.launcher import settings_view as SV

server = T.server  # the fixture: Hermes's reader of its model server's state
store = P.store  # the fixture: the model store of the test's own Hermes data folder
every_look_is_due = T.every_look_is_due
SYSTEMS = P.SYSTEMS
STAGED = ("qwen3.5-0.8b", "Another.Model-Q4_K_M")
FALLBACK = P.OTHER + P.FALLBACK
OTHER_NAME = P.OTHER + P.FALLBACK.replace("llamacpp", "llama.cpp")
AUXILIARY = P.OTHER + "auxiliary:\n  vision:\n    provider: llamacpp\n    model: qwen3.5-0.8b\n"
SAVED = "http://127.0.0.1:18999/v1"  # an endpoint the user saved; nothing listens there and nothing dials it
# Ids as a file name can spell them, and one with a line break.
YAML_IDS = ["a: b", "# c", "- d", "'e'", '"f"', "{g: h}", "[i, j]", "k\nl: m", "*n", "&o p", "!!map v", "!w x",
            "| q", "> r", "%s", "@t", "`u`", "null", "true", "~", "123", "1e3", "providers:", "x: y #z", "? w", "---"]


class Wire:
    """While it is on, every connection and name lookup of the process is refused and listed, so nothing that
    Hermes sends for an answer leaves the test. A thread Hermes starts meanwhile ends before it is off."""

    def __init__(self, patch):
        self.sent, self._patch = [], patch

    def _refuse(self, host, port=None):
        self.sent.append((str(host)[:80], port))
        raise OSError("a test reaches no server")

    def _connect(self, address):
        self._refuse(*(address[:2] if isinstance(address, tuple) else (address,)))

    def __enter__(self):
        self._threads = set(threading.enumerate())
        self._context = self._patch.context()
        patch = self._context.__enter__()
        patch.setattr(socket.socket, "connect", lambda sock, address, *more: self._connect(address))
        patch.setattr(socket.socket, "connect_ex", lambda sock, address, *more: self._connect(address))
        patch.setattr(socket, "getaddrinfo", lambda host, port, *a, **k: self._refuse(host, port))
        patch.setattr(socket, "gethostbyname", self._refuse)
        return self

    def __exit__(self, *exc):
        started = set(threading.enumerate()) - self._threads
        for thread in started:
            thread.join(20)
        self._context.__exit__(*exc)
        assert not [thread.name for thread in started if thread.is_alive()]


def _inside(tmp_path, monkeypatch, layout, server, ask, config=P.OTHER):
    """``(answer, sent)``: what Hermes answers *ask* inside the sandbox (``T._inside``) and what it tried to send
    for it. As in a sandbox, no record of a model server is in reach."""
    def refused():
        with Wire(monkeypatch) as wire:
            return ask(), wire.sent

    answer, server.answer = server.answer, None
    try:
        found = T._inside(tmp_path, monkeypatch, layout, server, config=config, ask=refused)
    finally:
        server.answer = answer
    if isinstance(found, Exception):
        raise found
    return found


def _picker(refresh=False):
    """The rows of Hermes's model picker by slug, from the function behind ``GET /api/model/options``. *refresh*
    is the picker's "Refresh models"."""
    from hermes_cli import inventory

    payload = inventory.build_model_options_payload(inventory.load_picker_context(), refresh=refresh)
    return {row["slug"]: row for row in payload["providers"]}


def _pick(provider, model):
    """A model picked in the picker for one chat: Hermes's own switch, over the settings a backend hands it."""
    from hermes_cli import inventory, model_switch

    ctx = inventory.load_picker_context()
    return model_switch.switch_model(model, ctx.current_provider, ctx.current_model, ctx.current_base_url,
                                     explicit_provider=provider, user_providers=ctx.user_providers,
                                     custom_providers=ctx.custom_providers)


def _host_row():
    """The row of local models as Hermes's picker builds it on this computer for the profile bound as home;
    None when it builds none."""
    from hermes_cli import inventory

    return inventory.inject_local_runtime_row([], inventory.load_picker_context())[1]


def _to_the_server(sent):
    """Of what Hermes tried to send, the requests for a model server: at the address a sandbox is given for
    Hermes's own, and on the computer itself."""
    return [(host, port) for host, port in sent if host in (T.ALIAS, "127.0.0.1", "localhost", "::1")]


def _take(monkeypatch, layout, ids):
    """The switch's pin, taken while Hermes's listing of the model store answers *ids*: text that not every file
    system gives a file name."""
    from hermes_cli.local_runtime import bootstrap

    with monkeypatch.context() as patch:
        patch.setattr(bootstrap, "staged_model_ids", lambda: list(ids))
        return pins.take(layout)


def _listed(layout):
    """The ids in the entry the launcher writes for a pin while the server runs."""
    return T._entries(pins.route_pin(layout))["providers"]["llamacpp"].get("models", [])


# -- the picker inside, with the real driver of each system ----------------------------------------------------

@SYSTEMS
@pytest.mark.parametrize("config", [P.OTHER, FALLBACK], ids=["the picker's entry", "a fallback model"])
def test_the_picker_inside_lists_the_local_models_right_after_the_switch_on(system, config, tmp_path, monkeypatch,
                                                                           server, store):
    store.stage(*STAGED)
    sup, _gateway, layout = P._build(system, tmp_path, monkeypatch, store, config)
    host = _host_row()
    before = (layout.home / "config.yaml").read_bytes()

    async def scenario():
        await sup.start()
        try:
            asked = server.asked
            rows, sent = _inside(tmp_path, monkeypatch, layout, server, _picker, config)
            row = rows[host["slug"]]
            assert row["models"] == host["models"] and len(row["models"]) == len(STAGED)
            assert row["total_models"] == host["total_models"] and row["name"] == host["slug"]
            # the list came from the entry: nothing was asked of the server, and nothing looked for one
            assert _to_the_server(sent) == [] and server.asked == asked and server.started == []
            # a listed model picked there goes to the address the launcher handed in, with the key's placeholder
            picked, sent = _inside(tmp_path, monkeypatch, layout, server,
                                   lambda: _pick(host["slug"], host["models"][0]), config)
            assert picked.success, picked.error_message
            assert (picked.base_url, picked.api_key) == (T.INSIDE_URL, T.PLACEHOLDER)
            assert set(_to_the_server(sent)) <= {(T.ALIAS, T.PORT)}  # no other model server was asked for it
            assert (layout.home / "config.yaml").read_bytes() == before  # the profile's config is not changed
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


@SYSTEMS
def test_every_write_of_the_entry_holds_the_ids_of_the_switch_on(system, tmp_path, monkeypatch, server, store,
                                                                 every_look_is_due):
    store.stage(*STAGED)
    sup, _gateway, layout = P._build(system, tmp_path, monkeypatch, store)
    listed = _host_row()["models"]
    entry = {**T.ENTRY, "models": listed}
    pinned = pins.route_pin(layout)

    async def scenario():
        await sup.start()
        try:
            assert T._managed(layout)["providers"] == {"llamacpp": entry}
            # as a sandbox session can bring it about: one model file reaches the store, another leaves it, and
            # the profile's config takes the provider out of the picker
            store.stage("added-while-on")
            (store.folder / f"{STAGED[0]}.gguf").unlink()
            assert sorted(_host_row()["models"]) != sorted(listed)  # the store itself lists other models now
            (layout.home / "config.yaml").write_text(P._written(system, P.OTHER + P.EXCLUDED), encoding="utf-8")
            server.answer = None  # the server is stopped
            assert T._look(sup.driver) == "stopped" and "providers" not in T._managed(layout)
            server.answer = (T.HOST_URL, T.KEY)  # and is back
            assert T._look(sup.driver) == "serving" and T._managed(layout)["providers"] == {"llamacpp": entry}
            await sup.restart()
            assert pins.route_pin(layout) == pinned
            assert T._managed(layout)["providers"] == {"llamacpp": entry}
            rows, _sent = _inside(tmp_path, monkeypatch, layout, server, _picker)
            assert rows["llamacpp"]["models"] == listed
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


@SYSTEMS
def test_a_server_that_starts_after_the_sandbox_is_listed_with_the_ids_of_the_switch_on(
        system, tmp_path, monkeypatch, server, store, every_look_is_due):
    store.stage(*STAGED)
    server.answer = None
    sup, _gateway, layout = P._build(system, tmp_path, monkeypatch, store)
    listed = _host_row()["models"]

    async def scenario():
        await sup.start()
        try:
            assert await T._step(sup) == "off" and "providers" not in T._managed(layout)
            store.stage("added-while-on")
            server.answer = (T.HOST_URL, T.KEY)  # the server starts
            assert await T._step(sup) == "restart"
            assert T._managed(layout)["providers"] == {"llamacpp": {**T.ENTRY, "models": listed}}
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


@SYSTEMS
def test_a_server_without_a_key_is_listed_from_the_entry_alone(system, tmp_path, monkeypatch, server, store):
    store.stage(*STAGED)
    server.answer = (T.HOST_URL, "")
    sup, _gateway, layout = P._build(system, tmp_path, monkeypatch, store)
    listed = _host_row()["models"]

    async def scenario():
        await sup.start()
        try:
            assert T._managed(layout)["providers"] == {"llamacpp": {"base_url": T.INSIDE_URL, "models": listed}}
            rows, sent = _inside(tmp_path, monkeypatch, layout, server, _picker)
            assert rows["llamacpp"]["models"] == listed and _to_the_server(sent) == []
            # the picker's "Refresh models": the entry's ids are still the list
            rows, _sent = _inside(tmp_path, monkeypatch, layout, server, lambda: _picker(refresh=True))
            assert rows["llamacpp"]["models"] == listed
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


@SYSTEMS
def test_two_names_for_one_server_are_one_row_with_the_listed_ids(system, tmp_path, monkeypatch, server, store):
    # A fallback written as ``llama.cpp`` keeps its entry beside the picker's: one address and one key, which
    # Hermes folds into one row under the name it reads first.
    store.stage(*STAGED)
    sup, _gateway, layout = P._build(system, tmp_path, monkeypatch, store, OTHER_NAME)
    listed = _host_row()["models"]
    entry = {**T.ENTRY, "models": listed}

    async def scenario():
        await sup.start()
        try:
            text = (layout.state_dir / "managed" / "config.yaml").read_text(encoding="utf-8")
            assert T._managed(layout)["providers"] == {"llama.cpp": entry, "llamacpp": entry}
            assert "&id" not in text  # each entry is written out whole
            rows, sent = _inside(tmp_path, monkeypatch, layout, server, _picker, OTHER_NAME)
            (row,) = [row for row in rows.values() if row.get("api_url") == T.INSIDE_URL]
            assert (row["slug"], row["name"], row["models"]) == ("llama.cpp", "llama.cpp", listed)
            assert _to_the_server(sent) == []
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


def test_a_saved_endpoint_under_the_name_of_the_hosts_row_keeps_its_row_and_its_address(tmp_path, monkeypatch,
                                                                                       server, store):
    from hermes_cli import runtime_provider

    store.stage(*STAGED)
    sup, _gateway, layout = P._build("linux", tmp_path, monkeypatch, store)
    host = _host_row()
    config = P.OTHER + f"custom_providers:\n- name: {host['name']}\n  base_url: {SAVED}\n  model: mine\n"
    (layout.home / "config.yaml").write_text(config, encoding="utf-8")
    pins.take(layout)

    def typed():
        return runtime_provider.resolve_runtime_provider(requested=host["name"].lower())

    async def scenario():
        await sup.start()
        try:
            rows, _sent = _inside(tmp_path, monkeypatch, layout, server, _picker, config)
            assert rows[host["slug"]]["models"] == host["models"]
            own = [(row["name"], row["models"]) for row in rows.values() if row.get("api_url") == SAVED]
            assert own == [(host["name"], ["mine"])]
            # the name of the host's row, typed as a provider, is the user's endpoint as it is without a sandbox
            route, _sent = _inside(tmp_path, monkeypatch, layout, server, typed, config)
            assert route["base_url"] == SAVED
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


# -- a profile the picker lists no local model -----------------------------------------------------------------

@SYSTEMS
@pytest.mark.parametrize("config, staged", [(FALLBACK, False), (FALLBACK + P.EXCLUDED, True)],
                         ids=["nothing in the store", "llamacpp excluded"])
def test_a_profile_the_picker_lists_no_local_model_gets_the_entry_without_ids(system, config, staged, tmp_path,
                                                                             monkeypatch, server, store):
    if staged:
        store.stage(*STAGED)
    sup, _gateway, layout = P._build(system, tmp_path, monkeypatch, store, config)
    assert _host_row() is None
    assert T._entries(pins.route_pin(layout)) == {"providers": {"llamacpp": T.ENTRY}}

    async def scenario():
        await sup.start()
        try:
            assert T._managed(layout)["providers"] == {"llamacpp": T.ENTRY}
            rows, _sent = _inside(tmp_path, monkeypatch, layout, server, _picker, config)
            assert rows.get("llamacpp", {}).get("models", []) == []
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


# -- what the switch reads and keeps ---------------------------------------------------------------------------

@pytest.mark.parametrize("config", [P.OTHER, FALLBACK, T.DESKTOP, AUXILIARY],
                         ids=["the picker's entry", "a fallback model", "the model", "an auxiliary model"])
def test_the_entry_lists_the_ids_whichever_pinned_entry_names_the_server(config, tmp_path, server, store):
    store.stage(*STAGED)
    layout = P._profile(tmp_path, config)
    pins.take(layout)
    listed = _host_row()["models"]
    route_pin = pins.route_pin(layout)
    assert T._entries(route_pin) == {"providers": {"llamacpp": {**T.ENTRY, "models": listed}}}
    assert T._entries(route_pin, key="") == {"providers": {"llamacpp": {"base_url": T.INSIDE_URL, "models": listed}}}
    assert server.started == []


def test_ids_are_kept_and_declared_only_where_the_pickers_name_is_handed_in(tmp_path, server, store):
    # A saved endpoint under the picker's name is what Hermes uses for it, so the launcher keeps no list. A
    # fallback under another name of the server keeps its entry, which declares no id by itself.
    store.stage(*STAGED)
    layout = P._profile(tmp_path, OTHER_NAME + f"providers:\n  llamacpp:\n    base_url: {SAVED}\n")
    pins.take(layout)
    route_pin = pins.route_pin(layout)
    assert not route_pin.get("listed") and T._entries(route_pin) == {"providers": {"llama.cpp": T.ENTRY}}
    assert T._entries({**route_pin, "listed": ["a-model"]}) == {"providers": {"llama.cpp": T.ENTRY}}
    assert server.started == []


def test_a_pin_that_holds_no_list_gets_the_entry_without_ids(tmp_path, server, store):
    # A sandbox that is on keeps its pin through an update of the plugin: such a pin holds no list.
    store.stage(*STAGED)
    layout = P._profile(tmp_path)
    doc = {key: value for key, value in pins.take(layout).items() if key != "listed"}
    for listed in ({}, {"listed": "qwen3.5-0.8b"}, {"listed": {"qwen3.5-0.8b": 1}}, {"listed": [7, None, ["a"]]}):
        (pins.pin_dir(layout) / pins.PIN_FILE).write_text(json.dumps({**doc, **listed}), encoding="utf-8")
        assert T._entries(pins.route_pin(layout)) == {"providers": {"llamacpp": T.ENTRY}}, listed
    assert server.started == []


def test_the_switch_of_a_profile_that_names_the_server_itself_reads_the_list_and_sends_and_starts_nothing(
        tmp_path, server, store):
    from hermes_cli.local_runtime.supervisor import state_path

    store.stage(*STAGED)
    layout = P._profile(tmp_path, FALLBACK)
    pins.take(layout)  # once before the look, so that no module is loaded during it
    pins.release(layout)
    with P.Watch() as seen:
        pins.take(layout)
    assert seen.sent == [] and seen.started == []
    # Of the Hermes data folder outside the profile: the model store is listed, no file in it is opened, and the
    # one file Hermes's picker rule opens is the record of the model server's state.
    assert seen.outside(seen.listed, layout) == [P._real(store.folder)]
    assert set(seen.outside(seen.opened, layout)) <= {P._real(state_path())}
    assert _listed(layout) == _host_row()["models"]
    # the page of such a profile while it is off reads no list
    pins.release(layout)
    SV.model_endpoints(layout, T.DENY, T.CAPS, lambda host: [])
    with P.Watch() as seen:
        SV.model_endpoints(layout, T.DENY, T.CAPS, lambda host: [])
    assert seen.sent == [] and seen.started == [] and seen.outside(seen.listed, layout) == []
    assert server.started == []


# -- ids are text a sandbox session can have written -----------------------------------------------------------

def test_only_plain_ids_are_listed_and_500_at_most(tmp_path, monkeypatch, server, store):
    layout = P._profile(tmp_path)
    plain = ["a", "m" * 200, "Qwen3.5 0.8B (Q4)", "\u6a21\u578b-\u00e9"]
    odd = ["", "m" * 201, "a\nb", "a\rb", "a\tb", "a\x00b", "a\x1bb", "a\x7fb", "a\x85b", "a\udc80b", None, 7, ["a"],
           {"id": "a"}]
    _take(monkeypatch, layout, [odd[0], plain[0], *odd[1:6], plain[1], *odd[6:], *plain[2:]])
    assert _listed(layout) == plain
    _take(monkeypatch, layout, odd)  # the picker lists local models and none of them by a plain id
    assert T._entries(pins.route_pin(layout)) == {"providers": {"llamacpp": T.ENTRY}}
    _take(monkeypatch, layout, [f"model-{n}" for n in range(700)])
    assert _listed(layout) == [f"model-{n}" for n in range(500)]
    assert server.started == []


def test_ids_of_any_length_and_number_are_read_in_step_with_their_size(tmp_path, monkeypatch, server, store):
    layout = P._profile(tmp_path)
    many = 200_000
    started = time.monotonic()
    _take(monkeypatch, layout, ["m" * many, "\n" * many, "kept", *(["x" * 201] * many), "kept too"])
    assert _listed(layout) == ["kept", "kept too"]
    _take(monkeypatch, layout, [str(n) for n in range(many)])
    assert _listed(layout) == [str(n) for n in range(500)]
    assert time.monotonic() - started < 5
    assert server.started == []


@SYSTEMS
def test_an_id_of_yamls_own_characters_reads_back_as_the_same_text_or_is_left_out(system, tmp_path, monkeypatch,
                                                                                 server, store, every_look_is_due):
    sup, _gateway, layout = P._build(system, tmp_path, monkeypatch, store)
    _take(monkeypatch, layout, YAML_IDS)
    kept = [model for model in YAML_IDS if "\n" not in model]

    async def scenario():
        await sup.start()
        try:
            written = T._managed(layout)
            assert written["providers"] == {"llamacpp": {**T.ENTRY, "models": kept}}
            server.answer = None  # stopped: the managed scope names no server, and so no id
            assert T._look(sup.driver) == "stopped"
            without = T._managed(layout)
            # the ids added nothing but the entry's own list
            assert "providers" not in without and {**without, "providers": written["providers"]} == written
            server.answer = (T.HOST_URL, T.KEY)  # back: the look writes the same entry
            assert T._look(sup.driver) == "serving" and T._managed(layout) == written
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []
