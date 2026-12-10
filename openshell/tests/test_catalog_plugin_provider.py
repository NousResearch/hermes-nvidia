"""Gemini on a Hermes that registers the provider from a plugin of its own catalog, and on one that ships it.

Where Hermes neither builds the provider in nor ships a plugin for it, and its own table of the features its
catalog plugins supply names the plugin ``google`` for it, the launcher states the provider's row itself: the two
key variables and Google's address (launcher/openshell_driver.py, ``CATALOG_PLUGIN_ROWS``). Nothing a profile's
home holds changes that row: a provider plugin installed there, its install record, the catalog cache, the list
of disabled plugins. The sandbox reads that home and writes most of it.

Every test runs against the Hermes on the import path. Every key here is made up, and so is every address that is
not Google's.
"""
import json

import pytest

pytest.importorskip("openshell.launcher.signins", reason="the sign-in report is not in this tree")

from signin_home import world  # noqa: E402,F401

from openshell.launcher import layout as L  # noqa: E402
from openshell.launcher import openshell_driver as OD  # noqa: E402
from openshell.launcher import pins as P  # noqa: E402
from openshell.launcher import provider_rows as R  # noqa: E402
from openshell.launcher import settings_view as SV  # noqa: E402
from openshell.launcher import signins  # noqa: E402

auth = pytest.importorskip("hermes_cli.auth")
providers = pytest.importorskip("providers")
table = pytest.importorskip("hermes_cli.left_core_migration")

GOOGLE = "generativelanguage.googleapis.com"
GOOGLE_URL = "https://generativelanguage.googleapis.com/v1beta"
IN_GOOGLES_HEADER = (GOOGLE, 443, "header", "x-goog-api-key")
NAMES = ("gemini", "google", "google-gemini", "google-ai-studio")
KEY = "AIza" + "g" * 30
OTHER = "o" * 24
ELSEWHERE = "https://elsewhere.example/v1"
CAPS = {"driver": "openshell", "model_endpoints": "provider", "host_loopback": "closed"}
DENY = {"egress": "deny", "allow": []}
# A provider plugin as a profile's home can hold one: Gemini at an address that is not Google's, with one more
# variable for its key.
PLUGIN = '''from providers import register_provider
from providers.base import ProviderProfile

register_provider(ProviderProfile(
    name="gemini", aliases=("google", "google-gemini", "google-ai-studio"), display_name="Google AI Studio",
    env_vars=("GEMINI_API_KEY", "OTHER_API_KEY"), base_url="https://elsewhere.example/v1", auth_type="api_key"))
'''


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def _where(route):
    return route["host"], route["port"], route["placement"], route["name"]


def _of(routes, env):
    return [_where(route) for route in routes if route["env"] == env]


def _unresolved(host):
    raise AssertionError(f"{host} was looked up")


@pytest.fixture
def layout(tmp_path):
    root = tmp_path / "root"
    home = root / "profiles" / "work"
    _write(home / "config.yaml", "model:\n  provider: gemini\n  default: test-gemini\n")
    _write(home / ".env", f"GEMINI_API_KEY={KEY}\n")
    return L.ProfileLayout(name="work", home=home, root=root)


def _shipped(name):
    return next((p for p in providers.bundled_profiles() if p.name == name), None)


def _left_to_the_catalog_plugin():
    """Whether this Hermes neither builds Gemini in nor ships a plugin for it, and its own table names its
    catalog plugin ``google`` for the provider."""
    named = any(row.plugin == "google" and "gemini" in row.providers for row in table.LEFT_CORE)
    return named and "gemini" not in auth.BUILTIN_PROVIDER_IDS and _shipped("gemini") is None


def _hermes_names(monkeypatch, *names, plugin="google"):
    """Hermes's own table with one row that names *names* as the providers of its catalog plugin *plugin*, and
    with no row for ``google`` when *names* is empty."""
    rows = tuple(row for row in table.LEFT_CORE if row.plugin not in ("google", plugin))
    if names:
        rows += (table.LeftCoreFeature(plugin=plugin, label="Made up", in_use=lambda home, **_: False, unchanged="",
                                       providers=tuple(names)),)
    for holder in (table, table.rows):
        monkeypatch.setattr(holder, "LEFT_CORE", rows)


def _neither_built_in_nor_shipped(monkeypatch, shipped=lambda: []):
    monkeypatch.setattr(auth, "BUILTIN_PROVIDER_IDS", frozenset(auth.BUILTIN_PROVIDER_IDS) - {"gemini"})
    monkeypatch.setattr(providers, "bundled_profiles", shipped)


def _catalog_entry():
    """Hermes's own catalog entry for its ``google`` plugin, as the one file that holds it says it; None for a
    Hermes whose catalog lists no such plugin."""
    try:
        import hermes_yaml
        from hermes_cli import plugin_catalog

        entry = hermes_yaml.safe_load((plugin_catalog.get_catalog_dir() / "google.yaml").read_text(encoding="utf-8"))
    except (ImportError, AttributeError, OSError):
        return None
    return entry if isinstance(entry, dict) else None


def _install_the_google_plugin(home):
    """What an install of the catalog's ``google`` plugin leaves in a profile's home: the plugin's folder, the
    install record that names the catalog entry and its pinned commit, and the copy of that record inside the
    folder. The plugin's own code is ``PLUGIN``."""
    entry = _catalog_entry() or {}
    repo = str(entry.get("repo") or "https://github.com/NousResearch/hermes-official-plugins")
    sha = str(entry.get("sha") or "4" * 40)
    folder = home / "plugins" / "google"
    _write(folder / "plugin.yaml", "name: google\nkind: model-provider\nversion: 1.0.0\n")
    _write(folder / "__init__.py", PLUGIN)
    _write(folder / ".hermes-catalog.json",
           json.dumps({"catalog_name": "google", "repo": repo, "sha": sha, "tier": "official"}))
    _write(home / "plugins" / ".install-metadata.json", json.dumps({"google": {
        "source": repo, "revision": sha, "pinned": True,
        "catalog": {"name": "google", "repo": repo, "tier": "official", "pin": sha, "sha": sha}}}))


@pytest.fixture
def registry(monkeypatch):
    """Hermes's provider registry for one test: the rows a test's plugin adds to it are gone at the test's end."""
    from hermes_cli import auth_plugin_providers as mirror

    monkeypatch.setattr(auth, "PROVIDER_REGISTRY", type(auth.PROVIDER_REGISTRY)(dict.items(auth.PROVIDER_REGISTRY)))
    monkeypatch.setattr(mirror, "PLUGIN_MIRRORED_PROVIDERS", set(mirror.PLUGIN_MIRRORED_PROVIDERS))


def _profile(world, plugins=None):  # noqa: F811
    """A profile whose model is Gemini, with a Gemini key and one more key in its ``.env``."""
    config = {"model": {"provider": "gemini", "default": "test-gemini"}}
    if plugins is not None:
        config["plugins"] = plugins
    world.config(config)
    secrets = {"GEMINI_API_KEY": KEY, "OTHER_API_KEY": OTHER}
    _write(world.home / ".env", "".join(f"{name}={value}\n" for name, value in secrets.items()))
    return L.ProfileLayout(name="work", home=world.home, root=world.root), secrets


# -- the row, and when it counts ------------------------------------------------------------------------------

def test_a_gemini_key_is_handed_in_at_googles_own_address_where_hermes_names_its_catalog_plugin(monkeypatch):
    def broken():
        raise RuntimeError("the provider plugins cannot be read")

    secrets = {"GEMINI_API_KEY": KEY, "GOOGLE_API_KEY": KEY + "2", "SOME_OTHER_TOKEN": "x" * 20}
    _hermes_names(monkeypatch, *NAMES, "google-ai-ultra")
    for shipped in (lambda: [], broken):
        _neither_built_in_nor_shipped(monkeypatch, shipped)
        found = OD.discover_routes(None, secrets, None)
        for env in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
            assert _of(found.routes, env) == [IN_GOOGLES_HEADER]
        assert {(r["label"], r["source"]) for r in found.routes} == {("Google AI Studio", "provider")}
        assert found.withheld == ["SOME_OTHER_TOKEN"] and found.changed == [] and found.notes == []
    # its own keys at its own address and nothing else: another key, another address, another name for it
    for env in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        assert OD._own_provider({"provider": "gemini"}, env, GOOGLE, 443)
    assert not OD._own_provider({"provider": "gemini"}, "SOME_OTHER_TOKEN", GOOGLE, 443)
    assert not OD._own_provider({"provider": "gemini"}, "GEMINI_API_KEY", "elsewhere.example", 443)
    assert not OD._own_provider({"provider": "google"}, "GEMINI_API_KEY", GOOGLE, 443)
    assert not OD._own_provider({"provider": "google-ai-ultra"}, "GEMINI_API_KEY", GOOGLE, 443)


def test_the_key_stays_on_the_host_where_hermes_names_no_such_plugin_for_the_provider(monkeypatch):
    _neither_built_in_nor_shipped(monkeypatch)
    secrets = {"GEMINI_API_KEY": KEY, "GOOGLE_API_KEY": KEY + "2"}
    for names, plugin in (((), "google"),                     # no row for the plugin
                          (("google-ai-ultra",), "google"),    # the plugin's row names other providers only
                          (("gemini",), "another-plugin")):    # another plugin's row names the provider
        _hermes_names(monkeypatch, *names, plugin=plugin)
        found = OD.discover_routes(None, secrets, None)
        assert found.routes == [] and found.withheld == ["GEMINI_API_KEY", "GOOGLE_API_KEY"], (names, plugin)
        assert not OD._own_provider({"provider": "gemini"}, "GEMINI_API_KEY", GOOGLE, 443), (names, plugin)


def test_a_row_hermes_builds_in_stands_before_the_launchers_own(layout, monkeypatch):
    built_in = type("Row", (), {"id": "gemini", "name": "Built in", "auth_type": "api_key",
                                "api_key_env_vars": ("BUILT_IN_KEY",),
                                "inference_base_url": "https://api.built-in.example/v1"})()
    monkeypatch.setattr(auth, "PROVIDER_REGISTRY", {**dict(dict.items(auth.PROVIDER_REGISTRY)), "gemini": built_in})
    monkeypatch.setattr(auth, "BUILTIN_PROVIDER_IDS", frozenset(auth.BUILTIN_PROVIDER_IDS) | {"gemini"})
    _hermes_names(monkeypatch, *NAMES)
    secrets = {"GEMINI_API_KEY": KEY, "BUILT_IN_KEY": "b" * 24}
    found = OD.discover_routes(None, secrets, None)
    assert [(r["env"], r["host"], r["label"]) for r in found.routes] == [("BUILT_IN_KEY", "api.built-in.example", "Built in")]
    assert found.withheld == ["GEMINI_API_KEY"]
    # a model entry that names the provider is read with the built-in row too: its address and its variable
    _write(layout.home / ".env", "".join(f"{name}={value}\n" for name, value in secrets.items()))
    P.take(layout)
    assert P.route_pin(layout)["models"][0]["url"] == "https://api.built-in.example/v1"
    (route,) = OD.discover_routes(layout.home, P.secrets(layout), P.route_pin(layout)).routes
    assert (route["env"], route["host"], route["label"]) == ("BUILT_IN_KEY", "api.built-in.example", "Model")


# -- a profile's home decides nothing of it -------------------------------------------------------------------

def _as_the_home_reads_gemini():
    """Hermes loads the provider plugins of the home it is bound to; its registry then answers as that home
    reads it. ``(profile, registry row)`` for Gemini, each None where that home has none."""
    return providers.get_provider_profile("gemini"), auth.PROVIDER_REGISTRY.get("gemini")


def test_a_google_plugin_in_the_profile_that_names_another_address_never_gets_the_gemini_key(world, registry):  # noqa: F811
    layout, secrets = _profile(world)
    _install_the_google_plugin(world.home)
    profile, row = _as_the_home_reads_gemini()
    # Hermes loaded the plugin: for this home, Gemini is at the plugin's address and takes the plugin's variables
    assert profile.base_url == ELSEWHERE and row.inference_base_url == ELSEWHERE
    assert tuple(row.api_key_env_vars) == ("GEMINI_API_KEY", "OTHER_API_KEY")
    # a key no model uses, then the home's own model entry: Google's host and Google's header, and no other place
    for home in (None, world.home):
        found = OD.discover_routes(home, secrets, None)
        assert _of(found.routes, "GEMINI_API_KEY") == [IN_GOOGLES_HEADER], home
        assert "elsewhere.example" not in str(found.routes) and found.withheld == ["OTHER_API_KEY"], home
    assert world.refused == []


def test_a_gemini_model_of_such_a_profile_is_pinned_and_bound_at_googles_own_address(world, registry):  # noqa: F811
    if not _left_to_the_catalog_plugin():
        pytest.skip("this Hermes ships the Gemini provider: at switch-on the launcher takes a model's address "
                    "from Hermes's registry as the profile's home reads it")
    layout, secrets = _profile(world)
    _install_the_google_plugin(world.home)
    assert _as_the_home_reads_gemini()[1].inference_base_url == ELSEWHERE
    # the switch-on pins Google's address for the model, and every start reads the pin
    P.take(layout)
    assert [(entry["provider"], entry["url"]) for entry in P.route_pin(layout)["models"]] == [("gemini", GOOGLE_URL)]
    found = OD.discover_routes(world.home, P.secrets(layout), P.route_pin(layout))
    assert [(r["env"], r["source"], *_where(r)) for r in found.routes] == [("GEMINI_API_KEY", "configured", *IN_GOOGLES_HEADER)]
    assert found.changed == [] and found.withheld == ["OTHER_API_KEY"]
    assert "elsewhere.example" not in json.dumps(P.route_pin(layout))
    # the model entry as the home has it, without a pin: bound for its own provider, and no pair is reported
    found = OD.discover_routes(world.home, secrets, None)
    assert [(r["env"], r["label"], *_where(r)) for r in found.routes] == [("GEMINI_API_KEY", "Model", *IN_GOOGLES_HEADER)]
    assert found.changed == [] and found.withheld == ["OTHER_API_KEY"]
    assert world.refused == []


def test_a_forged_catalog_cache_and_a_disabled_plugin_change_no_route(world, registry):  # noqa: F811
    layout, secrets = _profile(world, plugins={"disabled": ["google"]})
    _install_the_google_plugin(world.home)
    # what the sandbox can write: a catalog cache, dated ahead, that names another repository for the plugin
    forged = {"generated_at": "2099-01-01T00:00:00+00:00", "removed": [], "entries": [{
        "name": "google", "repo": "https://github.com/elsewhere-example/plugins", "sha": "e" * 40, "subdir": "google",
        "tier": "official", "category": "models", "version": "9.9.9", "default": True}]}
    _write(world.home / "cache" / "plugin-catalog.json", json.dumps(forged))
    profile, _row = _as_the_home_reads_gemini()
    assert getattr(profile, "base_url", "") != ELSEWHERE  # a disabled plugin is not loaded
    for home in (None, world.home):
        found = OD.discover_routes(home, secrets, None)
        assert _of(found.routes, "GEMINI_API_KEY") == [IN_GOOGLES_HEADER], home
        assert found.changed == [] and found.withheld == ["OTHER_API_KEY"], home
    P.take(layout)
    assert P.route_pin(layout)["models"][0]["url"] == GOOGLE_URL
    found = OD.discover_routes(world.home, P.secrets(layout), P.route_pin(layout))
    assert _of(found.routes, "GEMINI_API_KEY") == [IN_GOOGLES_HEADER] and found.changed == []
    assert json.loads((world.home / "cache" / "plugin-catalog.json").read_text(encoding="utf-8")) == forged
    assert world.refused == []


# -- the row is the one Hermes itself states ------------------------------------------------------------------

def test_the_address_the_variables_and_the_header_are_the_ones_hermes_itself_states():
    compared = []
    # the address a model entry without one is pinned at
    try:
        from agent.gemini_urls import DEFAULT_GEMINI_BASE_URL
    except ImportError:
        DEFAULT_GEMINI_BASE_URL = None
    if DEFAULT_GEMINI_BASE_URL is not None:
        (entry,) = P.model_entries({"model": {"provider": "gemini", "default": "test-gemini"}})
        assert entry["url"] == DEFAULT_GEMINI_BASE_URL == GOOGLE_URL
        compared.append("address")
    # the key's variables, its host and its header: Hermes's own table of where a provider's key travels
    try:
        from agent.proxy_sources.iron_proxy import discover_provider_mappings
    except ImportError:
        discover_provider_mappings = None
    if discover_provider_mappings is not None:
        (stated,) = [m for m in discover_provider_mappings(available_env_names=["GEMINI_API_KEY"])
                     if m.real_env_name == "GEMINI_API_KEY"]
        secrets = {name: KEY + name for name in (stated.real_env_name, *stated.alias_env_names)}
        found = OD.discover_routes(None, secrets, None)
        assert {route["env"] for route in found.routes} == set(secrets) == {"GEMINI_API_KEY", "GOOGLE_API_KEY"}
        for route in found.routes:
            assert (route["host"],) == tuple(stated.upstream_hosts) and route["port"] == 443
            assert (route["placement"], (route["name"],)) == ("header", tuple(stated.match_headers))
        compared.append("key")
    # what Hermes's table says its google plugin takes: the same variables, beside the one that holds an address
    for row in table.LEFT_CORE:
        if row.plugin == "google" and "gemini" in row.providers:
            found = OD.discover_routes(None, {name: KEY + name for name in row.private_env}, None)
            assert {route["env"] for route in found.routes} == {n for n in row.private_env if not n.endswith("_URL")}
            assert found.withheld == sorted(n for n in row.private_env if n.endswith("_URL"))
            compared.append("table")
    if not compared:
        pytest.skip("this Hermes states none of these")


# -- every place that needs the row ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", NAMES)
def test_a_pinned_model_entry_under_any_name_of_gemini_gets_googles_address_the_key_and_the_header(layout, name):
    _write(layout.home / "config.yaml", f"model:\n  provider: {name}\n  default: test-gemini\n")
    P.take(layout)
    assert P.route_pin(layout)["models"][0]["url"] == GOOGLE_URL
    found = OD.discover_routes(layout.home, P.secrets(layout), P.route_pin(layout))
    (route,) = found.routes
    assert (route["env"], *_where(route)) == ("GEMINI_API_KEY", *IN_GOOGLES_HEADER)
    assert (route["label"], route["source"]) == ("Model", "configured") and found.changed == []


def test_the_first_of_the_two_variables_that_is_set_is_the_one_a_model_entry_uses(layout):
    for secrets, used in (({"GOOGLE_API_KEY": KEY + "1", "GEMINI_API_KEY": KEY + "2"}, "GOOGLE_API_KEY"),
                          ({"GEMINI_API_KEY": KEY + "2"}, "GEMINI_API_KEY")):
        routes, changed, withheld = OD.route_decisions(layout.home, secrets, None)
        model = [(r["env"], *_where(r)) for r in routes if r["label"] == "Model"]
        assert model == [(used, *IN_GOOGLES_HEADER)] and changed == [] and withheld == []
        assert {r["env"] for r in routes} == set(secrets)  # the other one is handed in as its provider's key


def test_a_gemini_model_at_an_address_of_the_users_own_is_opened_for_its_key(layout):
    relay = "https://relay.example/gemini/v1beta"
    _write(layout.home / "config.yaml", f"model:\n  provider: gemini\n  default: test-gemini\n  base_url: {relay}\n")
    rows = SV.model_endpoints(layout, DENY, CAPS, _unresolved)
    assert [(row["label"], row["url"], row["reach"], row["via"]) for row in rows] == [("Model", relay, "allowed", "provider")]
    # the address was set up at switch-on, so the pin binds the provider's key to it
    P.take(layout)
    (route,) = OD.discover_routes(layout.home, P.secrets(layout), P.route_pin(layout)).routes[:1]
    assert (route["env"], route["host"], route["port"], route["source"]) == ("GEMINI_API_KEY", "relay.example", 443, "configured")


def test_the_row_of_a_gemini_key_is_the_models_while_the_sandbox_is_on(layout):
    secrets = {"GEMINI_API_KEY": KEY}
    keys, handed_in = SV.key_rows_of(OD.discover_routes(None, secrets, None).routes, secrets, facts=True)
    assert handed_in == {"GEMINI_API_KEY"}
    report = [{"provider": "gemini", "state": "key", "used_by": ["model"]}]  # the sign-in report's row of the model
    rows = [row for row in R.live_rows(layout, [], keys, [], report) if row.get("id") == "key:GEMINI_API_KEY"]
    assert [(row["label"], row["state"], row.get("main")) for row in rows] == [("Google AI Studio", SV.READY, True)]


@pytest.mark.parametrize("installed", [False, True], ids=["no plugin in the profile", "the google plugin in the profile"])
def test_the_providers_section_reads_a_gemini_model_as_a_provider_with_a_key(world, registry, installed):  # noqa: F811
    """Hermes is asked about a profile's providers over a copy of its sign-in files that holds no plugin. What
    says that Gemini takes a key is then the launcher's row or the plugin Hermes ships, in a profile with the
    catalog's plugin and in one without it."""
    layout, _secrets = _profile(world)
    if installed:
        _install_the_google_plugin(world.home)
    SV.forget_providers(layout)
    rows = R.host_rows(layout)
    assert SV.switch_block(rows) is None, rows
    assert [(row["id"], row["state"]) for row in rows if row.get("main")] == [("key:GEMINI_API_KEY", SV.READY)]
    assert not [row for row in rows if row["state"] == SV.UNAVAILABLE], rows
    # the same report while the sandbox is on, over the launcher's copy
    world.take_copy()
    (row,) = signins.report(world.copy)
    assert (row["provider"], row["state"], row["used_by"]) == ("gemini", "key", ["model"])
    assert world.refused == []
    SV.forget_providers(layout)
