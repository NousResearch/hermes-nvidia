"""A profile whose model is another provider's, with Hermes's local models as an option in the model picker.

Hermes's model picker lists the local models where model files are in the model store of the Hermes data folder
and ``llamacpp`` is not among ``model_catalog.excluded_providers``. A model chosen there names Hermes's own model
server (provider ``llamacpp``, no address), which a sandbox cannot find by itself. So the switch asks Hermes's
picker rule on this computer and pins one more model entry for such a profile, and the server is handed in as it
is for a model, a fallback or an auxiliary model that names it: an entry in the managed scope, the server's key as
a placeholder that is valid at that one address, and the looks that follow the server while the sandbox runs. The
entry is an option: it holds no switch, and its row says the server's state.

The model store is a folder of the test with made-up files in it, and the profile's home is bound as the process
home the way a launcher's process has it. Hermes's picker rule is the real one. Hermes's reader of the server's
state is a fake, and so are the gateways: no model server runs, no process is started, no model file is opened,
and nothing here talks to a network.
"""
import asyncio
import os
import sys
import threading
import time
from pathlib import Path

import hermes_yaml
import pytest

import test_local_models_option as T
import test_openshell_driver as LD
from openshell.launcher import openshell_driver as OD
from openshell.launcher import pins
from openshell.launcher import provider_rows as PR
from openshell.launcher import settings_view as SV
from openshell.launcher import supervisor as S
from openshell.launcher import switch as SW
from test_switch_flow import _on, env  # noqa: F401  (the switch fixture)

ALIAS, PORT, KEY, KEY_ENV = T.ALIAS, T.PORT, T.KEY, T.KEY_ENV
URL = T.HOST_URL + "/v1"  # the server as Hermes on this computer dials it
# The profile's model is another provider's; nothing in the config names Hermes's own model server.
OTHER = "model:\n  default: some-model\n  provider: custom\n  base_url: https://api.example.com/v1\n"
FALLBACK = "fallback_providers:\n- provider: llamacpp\n  model: qwen3.5-0.8b\n"
EXCLUDED = "model_catalog:\n  excluded_providers:\n  - llamacpp\n"
PICKER = "Local models in the model picker"
# The entry the switch pins for the picker's local models: Hermes's own model server, no address.
PICKED = {"label": PICKER, "provider": "llamacpp", "base_url": "", "key_env": "", "api_key_env": "", "url": "",
          "api_mode": "", "model": ""}
# The entry of the managed scope for the server where the picker lists the one model these tests stage.
LISTED = {**T.ENTRY, "models": ["qwen3.5-0.8b"]}
# What the "Local models" row says while the server does not answer and only the picker names it.
OFF_BEFORE = ("The local model server isn't running. A local model from the model picker answers in the sandbox "
              "once the server runs.")
STOPPED = ("The local model server isn't running. A local model from the model picker answers again once it is "
           "started.")
OFF_AT_START = "The local model server isn't running. When it starts, the sandbox restarts to use it."
OFF_LIMIT = ("The local model server wasn't running when the sandbox started. To use a local model, start it, then "
             "turn the sandbox off and on.")
SYSTEMS = pytest.mark.parametrize("system", ["linux", "windows"])
DRIVER = {"linux": "OpenShellDriver", "windows": "OpenShellWindowsDriver"}
# Profiles the picker offers no local model: nothing in the store, or the provider taken out of the picker.
NOT_OFFERED = pytest.mark.parametrize("config, staged", [
    (OTHER, False), (OTHER + EXCLUDED, True), (OTHER + EXCLUDED.replace("llamacpp", "llama.cpp"), True)],
    ids=["nothing in the store", "llamacpp excluded", "a name of llamacpp excluded"])

server = T.server  # the fixture: Hermes's reader of its model server's state
every_look_is_due = T.every_look_is_due


class Store:
    """Hermes's model store in the Hermes data folder of one test (``<data folder>/models``)."""

    def __init__(self, root: Path, bind):
        self.root, self.folder, self._bind = root, root / "models", bind

    def stage(self, *names: str) -> "Store":
        """Put a made-up model file into the store for each name."""
        self.folder.mkdir(parents=True, exist_ok=True)
        for name in names:
            (self.folder / f"{name}.gguf").write_bytes(b"GGUF made-up")
        return self

    def home_is(self, home: Path) -> None:
        """Bind *home* as the process home, as the launcher of that profile has it."""
        from hermes_constants import get_default_hermes_root

        self._bind("HERMES_HOME", str(home))
        found = Path(get_default_hermes_root()).resolve()
        if found != self.root.resolve():  # before anything is listed: never another folder's model store
            raise RuntimeError(f"the Hermes data folder resolves to {found}, outside the test folder {self.root}; "
                               "refusing to run (keep pytest's temp folder out of the Hermes folder)")


@pytest.fixture
def store(tmp_path, monkeypatch):
    """The model store of a Hermes data folder of the test's own (``tmp_path / "root"``, where ``LD._layout``
    and ``WD._tree`` make their profile), with the home of the profile ``work`` bound as the process home."""
    box = Store(tmp_path / "root", monkeypatch.setenv)
    box.home_is(box.root / "profiles" / "work")
    return box


def _profile(tmp_path, config=OTHER):
    """A profile that is off, with *config* and no key."""
    layout = LD._layout(tmp_path)
    (layout.home / "config.yaml").write_text(config, encoding="utf-8")
    (layout.home / ".env").write_text("", encoding="utf-8")
    return layout


def _build(system, tmp_path, monkeypatch, store, config=OTHER):
    """A supervisor with the real driver class of *system* (gateway and command line faked, as the suite does)
    for a profile with *config*, pinned as the switch pins it."""
    if system == "windows":
        store.home_is(tmp_path / "root")  # the Windows tree's profile is the data folder itself
        sup, gateway, _driver, layout = T._windows(tmp_path, monkeypatch, config)
    else:
        sup, gateway, layout = T._linux(tmp_path, monkeypatch, config)
    assert type(sup.driver).__name__ == DRIVER[system]
    return sup, gateway, layout


def _written(system, config):
    """*config* as the profile of *system* holds it (the Windows tree names its terminal)."""
    return config + ("terminal:\n  backend: local\n" if system == "windows" else "")


def _starts(system, gateway):
    """How many sandboxes the gateway was asked to create."""
    if system == "windows":
        return len([argv for argv, _env in gateway.calls if argv[1:3] == ["sandbox", "create"]])
    return len([call for call in gateway.calls if call[0] == "create"])


def _stored(system, gateway, name):
    """The values the gateway's credential store holds for one provider."""
    return gateway.providers[name] if system == "windows" else gateway.providers[name]["credentials"]


def _picker_name():
    """The provider name under which Hermes's model picker lists the local models."""
    from hermes_cli.providers import LLAMACPP_PROVIDER_ID

    return LLAMACPP_PROVIDER_ID


def _picker_rows(rows):
    """Of the Network list's model rows, the ones of the picker's entry."""
    return [row for row in rows if row[0] == PICKER]


def _local_row(rows):
    """The "Local models" row as ``(state, sentence, main, fallback)``; None when the list has none."""
    found = [row for row in rows if row.get("label") == "Local models"]
    assert len(found) <= 1
    return (found[0]["state"], found[0]["detail"], found[0]["main"], bool(found[0].get("fallback"))) if found else None


def _doc(config):
    return hermes_yaml.safe_load(config)


# -- what the switch pins and the page shows before it ---------------------------------------------------------

def test_the_switch_pins_one_entry_for_the_local_models_the_picker_offers(tmp_path, server, store):
    store.stage("qwen3.5-0.8b")
    layout = _profile(tmp_path)
    # before the switch: the page says what the sandbox gets once it is on
    rows = SV.host_rows(layout)
    assert _local_row(rows) == ("ready", T.WORKS, False, False)
    assert SV.switch_note(rows) is None and PR.refusal(layout) is None
    assert _picker_rows(T._network_rows(layout)) == [(PICKER, URL, "allowed", "model")]
    # the switch: one entry beside the profile's own, last in the list
    assert pins.take(layout)["models"] == [*pins.model_entries(_doc(OTHER)), PICKED]
    route_pin = pins.route_pin(layout)
    assert OD.local_server_names(route_pin) == (["llamacpp"], [PICKER])
    found = OD.discover_routes(layout.home, {}, route_pin)
    assert [(r["label"], r["env"], r["host"], r["port"], r["placement"], r["source"]) for r in found.routes] == [
        (PICKER, KEY_ENV, ALIAS, PORT, "bearer", "configured")]
    assert found.changed == [] and found.withheld == []
    assert OD.local_models(route_pin, T._opened(found.routes)) == []  # the key's provider opens the address
    assert T._entries(route_pin) == {"providers": {"llamacpp": LISTED}}
    # a server without a key: the launcher's own rule for its port, as for any entry that names the server
    server.answer = (T.HOST_URL, "")
    found = OD.discover_routes(layout.home, {}, route_pin)
    assert found.routes == []
    models = OD.local_models(route_pin, T._opened(found.routes))
    assert [(m["label"], m["host"], m["port"]) for m in models] == [(PICKER, ALIAS, PORT)]
    assert T._entries(route_pin, key="") == {"providers": {"llamacpp": {"base_url": T.INSIDE_URL,
                                                                        "models": LISTED["models"]}}}
    assert server.started == []


@NOT_OFFERED
def test_a_profile_the_picker_offers_no_local_model_is_pinned_as_it_is_without_the_option(config, staged, tmp_path,
                                                                                           server, store):
    if staged:
        store.stage("qwen3.5-0.8b")
    layout = _profile(tmp_path, config)
    rows = SV.host_rows(layout)
    assert _local_row(rows) is None and SV.switch_note(rows) is None and PR.refusal(layout) is None
    assert [row[0] for row in T._network_rows(layout)] == ["Model"]
    assert pins.take(layout)["models"] == pins.model_entries(_doc(config))
    route_pin = pins.route_pin(layout)
    assert OD.local_server_names(route_pin) == ([], [])
    found = OD.discover_routes(layout.home, {}, route_pin)
    assert found.routes == [] and found.local is None
    assert OD.local_models(route_pin) == [] and T._entries(route_pin) == {}
    assert server.asked == 0 and server.started == []  # the server is not looked for


@pytest.mark.parametrize("config, label, main, fallback", [
    (OTHER + FALLBACK, "Fallback model", False, True), (T.DESKTOP, "Model", True, False),
    (OTHER + "auxiliary:\n  vision:\n    provider: llamacpp\n    model: qwen3.5-0.8b\n", "Auxiliary model (vision)",
     False, False)], ids=["a fallback model", "the model", "an auxiliary model"])
def test_a_profile_that_names_the_server_in_a_model_route_keeps_its_names_and_labels(config, label, main, fallback,
                                                                                    tmp_path, server, store):
    store.stage("qwen3.5-0.8b")
    server.answer = None
    layout = _profile(tmp_path, config)
    # the row before the switch is the route's own, with the route's sentence
    assert _local_row(SV.host_rows(layout)) == ("not_running", T.OFF_BEFORE, main, fallback)
    assert pins.take(layout)["models"] == pins.model_entries(_doc(config))  # no entry beside the profile's own
    route_pin = pins.route_pin(layout)
    assert OD.local_server_names(route_pin) == (["llamacpp"], [label])
    assert T._entries(route_pin) == {"providers": {"llamacpp": LISTED}}


def test_a_route_under_another_name_of_the_server_keeps_its_name_beside_the_pickers(tmp_path, server, store):
    # The picker saves a local model under ``llamacpp``. A fallback written as ``llama.cpp`` is served under that
    # name as before, and its row is the fallback's.
    store.stage("qwen3.5-0.8b")
    config = OTHER + FALLBACK.replace("llamacpp", "llama.cpp")
    layout = _profile(tmp_path, config)
    assert pins.take(layout)["models"] == [*pins.model_entries(_doc(config)), PICKED]
    route_pin = pins.route_pin(layout)
    assert OD.local_server_names(route_pin) == (["llama.cpp", "llamacpp"], ["Fallback model", PICKER])
    assert T._entries(route_pin) == {"providers": {"llama.cpp": LISTED, "llamacpp": LISTED}}
    found = OD.discover_routes(layout.home, {}, route_pin)
    assert [(r["label"], r["env"], r["host"], r["port"]) for r in found.routes] == [
        ("Fallback model", KEY_ENV, ALIAS, PORT)]  # one key, one address, named after the fallback
    pins.release(layout)
    server.answer = None
    assert _local_row(SV.host_rows(layout)) == ("not_running", T.OFF_BEFORE, False, True)


def test_a_saved_endpoint_under_the_pickers_name_keeps_the_name(tmp_path, server, store):
    # Hermes uses a saved endpoint of that name before its own server, so the launcher leaves the name to it.
    store.stage("qwen3.5-0.8b")
    config = OTHER + "providers:\n  llamacpp:\n    base_url: http://127.0.0.1:18999/v1\n"
    layout = _profile(tmp_path, config)
    assert _local_row(SV.host_rows(layout)) is None
    assert pins.take(layout)["models"] == pins.model_entries(_doc(config))
    found = OD.discover_routes(layout.home, {}, pins.route_pin(layout))
    assert found.routes == [] and found.local is None and server.asked == 0
    assert [m["port"] for m in OD.local_models(pins.route_pin(layout))] == [18999]


def test_a_server_that_is_off_holds_no_switch_and_the_row_says_its_state(tmp_path, server, store):
    store.stage("qwen3.5-0.8b")
    server.answer = None
    layout = _profile(tmp_path)
    rows = SV.host_rows(layout)
    assert _local_row(rows) == ("not_running", OFF_BEFORE, False, False)
    assert SV.switch_note(rows) is None  # the line before the switch is for the profile's model only
    assert PR.refusal(layout) is None and SW.refuse_unready(layout) is None  # nothing holds the switch
    assert _picker_rows(T._network_rows(layout)) == []  # no address to show: the Providers row says why
    assert pins.take(layout)["models"][-1] == PICKED  # pinned all the same: the server can start later
    assert server.started == []


def test_the_switch_turns_on_and_pins_the_entry_while_the_server_is_off(env, server, store):  # noqa: F811
    store.stage("qwen3.5-0.8b")
    server.answer = None
    layout = env["layout"]
    (layout.home / "config.yaml").write_text(OTHER, encoding="utf-8")
    result = _on(env)  # the switch itself, with the service manager and the launcher's answers faked
    assert env["log"][-1] == "mark" and "note" not in result  # nothing held it, and nothing to say before it
    assert pins.route_pin(layout)["models"] == [*pins.model_entries(_doc(OTHER)), PICKED]
    assert server.started == []


# -- the sandbox, with the real driver of each system ----------------------------------------------------------

@SYSTEMS
def test_a_local_model_picked_in_a_sandboxed_chat_reaches_the_server(system, tmp_path, monkeypatch, server, store):
    store.stage("qwen3.5-0.8b")
    sup, gateway, layout = _build(system, tmp_path, monkeypatch, store)
    before = (layout.home / "config.yaml").read_bytes()
    assert [entry for entry in pins.route_pin(layout)["models"] if entry["provider"] == "llamacpp"] == [PICKED]

    async def scenario():
        await sup.start()
        try:
            managed = T._managed(layout)
            assert managed["providers"] == {"llamacpp": LISTED} and managed["local_runtime"] == T.NO_BOOT
            assert (layout.home / "config.yaml").read_bytes() == before  # the profile's config is not changed
            (row,) = sup.driver.registered_providers()
            assert (row["env"], row["endpoints"], row["placement"]) == (KEY_ENV, [f"{ALIAS}:{PORT}"], "bearer")
            # the key goes to the gateway's credential store and nowhere the sandbox reads
            assert _stored(system, gateway, row["name"]) == {KEY_ENV: KEY}
            assert KEY not in (layout.state_dir / "managed" / "config.yaml").read_text("utf-8")
            assert sup.driver.policy()["model_overrides"] == {"local_runtime": T.NO_BOOT,
                                                              "providers": {"llamacpp": LISTED}}
            # Hermes inside resolves the provider its picker saves a local model under, for one chat and as the
            # profile's model, to that address, with the placeholder as its key
            for config, requested in ((OTHER, _picker_name()), (T.DESKTOP, None)):
                route = T._inside(tmp_path, monkeypatch, layout, server, config=config, requested=requested)
                assert (route["base_url"], route["api_key"]) == (T.INSIDE_URL, T.PLACEHOLDER), requested
            assert _local_row(sup.status()["providers"]) == ("ready", T.WORKS, False, False)
            assert _picker_rows(await T._launcher_network_rows(sup)) == [(PICKER, URL, "allowed", "model")]
            assert sup.driver.keys_saved({}, sup._route_pin()) is True  # a key saved on the page needs no restart
            server.answer = None  # the server is stopped
            assert T._look(sup.driver) == "stopped" and "providers" not in T._managed(layout)
            said = T._inside(tmp_path, monkeypatch, layout, server, config=OTHER, requested=_picker_name())
            assert type(said).__name__ == "LocalRuntimeUnavailableError" and str(said).startswith(T.TURNED_OFF)
            assert _local_row(sup.status()["providers"]) == ("not_running", STOPPED, False, False)
            assert _picker_rows(await T._launcher_network_rows(sup)) == [(PICKER, URL, "blocked", None)]
            server.answer = (T.HOST_URL, KEY)  # started again, at its address and with its key
            assert T._look(sup.driver) == "serving" and T._managed(layout)["providers"] == {"llamacpp": LISTED}
            assert _local_row(sup.status()["providers"]) == ("ready", T.WORKS, False, False)
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


@SYSTEMS
@NOT_OFFERED
def test_the_sandbox_of_a_profile_the_picker_offers_no_local_model_starts_without_the_server(
        system, config, staged, tmp_path, monkeypatch, server, store):
    if staged:
        store.stage("qwen3.5-0.8b")
    sup, _gateway, layout = _build(system, tmp_path, monkeypatch, store, config)

    async def scenario():
        await sup.start()
        try:
            managed = T._managed(layout)
            assert "providers" not in managed and "local_runtime" not in managed
            assert sup.driver.registered_providers() == []
            assert sup.driver.policy().get("model_overrides") in (None, {})
            assert _local_row(sup.status()["providers"]) is None
            assert sup.driver.local_server_state() is None and T._look(sup.driver) is None  # nothing to follow
            assert [row[0] for row in await T._launcher_network_rows(sup)] == ["Model"]
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.asked == 0 and server.started == []


@SYSTEMS
def test_a_server_that_starts_after_the_sandbox_gets_one_restart_by_itself(system, tmp_path, monkeypatch, server,
                                                                           store, every_look_is_due):
    store.stage("qwen3.5-0.8b")
    server.answer = None
    sup, gateway, layout = _build(system, tmp_path, monkeypatch, store)

    async def scenario():
        await sup.start()  # the server is off: the sandbox starts all the same
        try:
            assert await T._step(sup) == "off" and _starts(system, gateway) == 1  # no server: nothing to restart for
            managed = T._managed(layout)
            assert "providers" not in managed and managed["local_runtime"] == T.NO_BOOT
            assert sup.driver.registered_providers() == []
            assert _local_row(sup.status()["providers"]) == ("not_running", OFF_AT_START, False, False)
            assert _picker_rows(await T._launcher_network_rows(sup)) == []
            asked = time.monotonic()
            said = T._inside(tmp_path, monkeypatch, layout, server, config=OTHER, requested=_picker_name())
            assert type(said).__name__ == "LocalRuntimeUnavailableError" and str(said).startswith(T.TURNED_OFF)
            assert time.monotonic() - asked < 5  # said at once: Hermes inside waits for no server to start
            lines = []
            sup.on_down.append(lambda why: lines.append((why, (sup.restart_note or {}).get("label"))))
            server.answer = (T.HOST_URL, KEY)  # the server starts
            assert await T._step(sup) == "restart"
            assert _starts(system, gateway) == 2 and sup.state == "running"  # one restart, and nobody asked for it
            assert lines == [("restarting", T.RESTARTING)]  # the page's line while it restarts
            assert T._managed(layout)["providers"] == {"llamacpp": LISTED}  # the new start found the server
            assert [row["endpoints"] for row in sup.driver.registered_providers()] == [[f"{ALIAS}:{PORT}"]]
            route = T._inside(tmp_path, monkeypatch, layout, server, config=OTHER, requested=_picker_name())
            assert (route["base_url"], route["api_key"]) == (T.INSIDE_URL, T.PLACEHOLDER)
            assert await T._step(sup) == "serving" and _starts(system, gateway) == 2  # and no second one
            assert _local_row(sup.status()["providers"]) == ("ready", T.WORKS, False, False)
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


def test_past_the_restart_limit_the_row_of_an_option_says_how_to_use_a_local_model(tmp_path, monkeypatch, server,
                                                                                   store, every_look_is_due):
    store.stage("qwen3.5-0.8b")
    sup, _api, layout = _build("linux", tmp_path, monkeypatch, store)
    limit = S.LOCAL_SERVER_LIMIT

    async def scenario():
        await sup.start()
        try:
            for n in range(1, limit + 1):  # the server comes back on another port each time: a restart each
                server.answer = (f"http://127.0.0.1:{PORT + n}", KEY)
                assert await T._step(sup) == "restart" and sup.state == "running"
            server.answer = (f"http://127.0.0.1:{PORT + limit + 1}", KEY)
            assert await T._step(sup) == "restart_limit"
            assert _local_row(sup.status()["providers"]) == ("not_running", T.RESTART_LIMIT, False, False)
            server.answer = None
            await sup.restart()
            assert await T._step(sup) == "off_limit"
            assert _local_row(sup.status()["providers"]) == ("not_running", OFF_LIMIT, False, False)
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


# -- the provider limit ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("fallbacks, fits", [(OD.MAX_SANDBOX_PROVIDERS - 3, True),
                                             (OD.MAX_SANDBOX_PROVIDERS - 2, False)],
                         ids=["one provider is free", "the profile's keys take every provider"])
def test_at_the_provider_limit_the_key_of_the_pickers_entry_is_the_one_left_out(fallbacks, fits, tmp_path,
                                                                                monkeypatch, server, store):
    # The profile's own keys: the model's, one per fallback model, and one of a provider no model uses.
    store.stage("qwen3.5-0.8b")
    sup, api, _rec, layout = LD._supervisor(tmp_path, monkeypatch)
    keys = {f"EXTRA_{i:02d}_KEY": f"value-{i:02d}-" + "v" * 16 for i in range(fallbacks)}
    entries = "".join(f"- provider: custom\n  base_url: http://host.openshell.internal:{19000 + i}/v1\n"
                      f"  key_env: EXTRA_{i:02d}_KEY\n" for i in range(fallbacks))
    config = (layout.home / "config.yaml").read_text(encoding="utf-8") + "fallback_providers:\n" + entries
    (layout.home / "config.yaml").write_text(config, encoding="utf-8")
    assert pins.take(layout)["models"][-1] == PICKED
    secrets = {"LLAMA_API_KEY": LD.SECRET, "OPENROUTER_API_KEY": "made-up-openrouter-" + "o" * 24, **keys}
    monkeypatch.setattr(S, "_profile_secrets", lambda _layout: dict(secrets))
    said = f"{KEY_ENV} is not handed in: a sandbox takes {OD.MAX_SANDBOX_PROVIDERS} providers"

    async def scenario():
        await sup.start()
        try:
            view = sup.policy()["enforced"]
            handed = {name for row in sup.driver.registered_providers() for name in row["envs"]}
            assert handed == set(secrets) | ({KEY_ENV} if fits else set())  # every key of the profile's own
            assert len(api.providers) == OD.MAX_SANDBOX_PROVIDERS and view["keys_withheld"] == []
            assert [note for note in view["provider_notes"] if "providers" in note] == ([] if fits else [said])
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


# -- a config written while the sandbox is on --------------------------------------------------------------------

@SYSTEMS
@pytest.mark.parametrize("at_the_switch, staged", [(OTHER + EXCLUDED, True), (OTHER, False)],
                         ids=["llamacpp excluded at the switch", "nothing in the store at the switch"])
def test_what_is_written_while_the_sandbox_is_on_hands_no_server_in(system, at_the_switch, staged, tmp_path,
                                                                    monkeypatch, server, store, every_look_is_due):
    if staged:
        store.stage("qwen3.5-0.8b")
    sup, _gateway, layout = _build(system, tmp_path, monkeypatch, store, at_the_switch)
    pinned = pins.route_pin(layout)
    assert pinned["models"] == pins.model_entries(_doc(_written(system, at_the_switch)))

    async def scenario():
        await sup.start()
        try:
            # as the sandbox can write it: the picker's exclusion gone and a fallback on Hermes's own server
            # added; and a model file reaches the store
            inside = OTHER + FALLBACK
            (layout.home / "config.yaml").write_text(_written(system, inside), encoding="utf-8")
            store.stage("another-model")
            assert await T._step(sup) is None  # no pinned entry names the server: nothing to follow
            await sup.restart()
            assert pins.route_pin(layout) == pinned
            managed = T._managed(layout)
            assert "providers" not in managed and "local_runtime" not in managed
            assert sup.driver.registered_providers() == [] and sup.driver.local_server_state() is None
            assert _picker_rows(await T._launcher_network_rows(sup)) == []
            # a local model chosen in a chat: Hermes inside says that its server is off
            said = T._inside(tmp_path, monkeypatch, layout, server, config=inside, requested=_picker_name())
            assert type(said).__name__ == "LocalRuntimeUnavailableError" and str(said).startswith(T.TURNED_OFF)
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


@SYSTEMS
def test_an_entry_pinned_at_the_switch_stays_whatever_is_written_while_the_sandbox_is_on(system, tmp_path,
                                                                                        monkeypatch, server, store):
    store.stage("qwen3.5-0.8b")
    sup, _gateway, layout = _build(system, tmp_path, monkeypatch, store)
    pinned = pins.route_pin(layout)
    assert pinned["models"][-1] == PICKED

    async def scenario():
        await sup.start()
        try:
            # as the sandbox can write it: the provider taken out of the picker
            (layout.home / "config.yaml").write_text(_written(system, OTHER + EXCLUDED), encoding="utf-8")
            await sup.restart()
            assert pins.route_pin(layout) == pinned
            assert T._managed(layout)["providers"] == {"llamacpp": LISTED}
            assert [row["endpoints"] for row in sup.driver.registered_providers()] == [[f"{ALIAS}:{PORT}"]]
            assert _picker_rows(await T._launcher_network_rows(sup)) == [(PICKER, URL, "allowed", "model")]
            assert _local_row(sup.status()["providers"]) == ("ready", T.WORKS, False, False)
        finally:
            await sup.stop()

    asyncio.run(scenario())
    assert server.started == []


# -- what asking Hermes's picker rule costs ----------------------------------------------------------------------

_SENDS = ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto", "socket.bind")
_STARTS = ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.startfile")
_LISTS = ("os.scandir", "os.listdir")
_watching: list = []  # the watch that is on now, when one is
_hooked = False


def _real(path) -> str:
    return os.path.normcase(os.path.realpath(os.fsdecode(path)))


def _below(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder + os.sep)


def _seen(event: str, args: tuple) -> None:
    for watch in _watching[-1:]:
        watch.note(event, args)


class Watch:
    """What the thread that turns it on opens, lists, sends and starts until it is turned off. An audit hook
    cannot be removed, so one is added for the run and does nothing while no watch is on."""

    def __init__(self):
        self.thread, self.opened, self.listed, self.sent, self.started = threading.get_ident(), [], [], [], []

    def __enter__(self):
        global _hooked
        if not _hooked:
            sys.addaudithook(_seen)
            _hooked = True
        _watching.append(self)
        return self

    def __exit__(self, *exc):
        _watching.remove(self)

    def note(self, event: str, args: tuple) -> None:
        if threading.get_ident() != self.thread:
            return
        if event in _SENDS:
            self.sent.append((event, repr(args[1:])[:200]))
        elif event in _STARTS:
            self.started.append((event, repr(args)[:200]))
        elif event == "open" or event in _LISTS:
            named = args[0] if args and args[0] is not None else "."
            if isinstance(named, int):  # a file that is open already: no name is looked up
                return
            try:
                (self.opened if event == "open" else self.listed).append(_real(named))
            except (TypeError, ValueError, OSError):
                (self.opened if event == "open" else self.listed).append(repr(named)[:200])

    def outside(self, paths: list, layout) -> list:
        """Of *paths*, the ones in the Hermes data folder that are neither the profile's own nor the launcher's
        for it."""
        root, own = _real(layout.root), (_real(layout.home), _real(layout.state_dir))
        return sorted({path for path in paths if _below(path, root) and not any(_below(path, f) for f in own)})


def test_asking_what_the_picker_offers_lists_the_model_store_and_sends_and_starts_nothing(tmp_path, server, store):
    from hermes_cli.local_runtime.supervisor import state_path

    store.stage("qwen3.5-0.8b", "another-model")
    layout = _profile(tmp_path)
    asks = {"the switch pins the profile": lambda: pins.take(layout),
            "the page lists the model addresses": lambda: SV.model_endpoints(layout, T.DENY, T.CAPS, lambda host: [])}
    for name, ask in asks.items():
        pins.release(layout)
        ask()  # once before the look, so that no module is loaded during it
        pins.release(layout)
        with Watch() as seen:
            ask()
        assert seen.sent == [] and seen.started == [], name
        # Of the Hermes data folder outside the profile: the model store is listed, no file in it is opened, and
        # the one file Hermes's picker rule opens is the record of the model server's state.
        assert seen.outside(seen.listed, layout) == [_real(store.folder)], name
        assert set(seen.outside(seen.opened, layout)) <= {_real(state_path())}, name
    assert pins.take(layout)["models"][-1] == PICKED  # and the answer was "offered"
    assert server.started == []


@pytest.mark.parametrize("catalog", [
    "", EXCLUDED, EXCLUDED.replace("llamacpp", "llama-cpp"), "model_catalog:\n  excluded_providers: llamacpp\n",
    "model_catalog:\n  excluded_providers:\n  - openrouter\n  - ' LlamaCpp '\n",
    "model_catalog:\n  excluded_providers:\n  - openrouter\n", "model_catalog:\n  excluded_providers: []\n"],
    ids=["no list", "llamacpp", "another name of it", "a name that is no list", "as text with blanks and capitals",
         "another provider", "an empty list"])
def test_the_entry_is_pinned_exactly_where_hermes_own_picker_lists_local_models(catalog, tmp_path, server, store):
    # Hermes's picker rule over its own reading of the profile's config, the home bound as Hermes has it.
    from hermes_cli import inventory

    store.stage("qwen3.5-0.8b")
    layout = _profile(tmp_path, OTHER + catalog)
    listed = inventory.inject_local_runtime_row([], inventory.load_picker_context())[1] is not None
    assert (pins.take(layout)["models"][-1:] == [PICKED]) is listed
    assert server.asked == 0 and server.started == []


def test_a_config_of_any_size_is_read_in_step_with_its_length(server, store):
    # Before the switch the page reads the config as it is, and a sandbox session can have written it.
    store.stage("qwen3.5-0.8b")
    entries = pins.switch_on_entries
    many = 200_000
    offered = [{"model": {"provider": "p" * many, "default": "m" * many, "base_url": "u" * many}},
               {"model": {"provider": many}, "model_catalog": {"excluded_providers": ["x" * many, *range(many)]}},
               {"model": "not a mapping", "model_catalog": "not a mapping"}]
    for config in offered:
        started = time.monotonic()
        assert entries(config)[-1:] == [PICKED]
        assert time.monotonic() - started < 5
    excluded = {"model_catalog": {"excluded_providers": [*range(many), "llamacpp"]}}
    started = time.monotonic()
    assert entries(excluded) == pins.model_entries(excluded) == []
    assert time.monotonic() - started < 5
    assert server.asked == 0 and server.started == []
