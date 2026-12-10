"""Keys of the providers Hermes itself registers: a row of its built-in table, or the profile of a provider
plugin Hermes ships. Which of the two holds a provider differs between Hermes versions, and a Hermes can leave a
provider to a plugin of its catalog (test_catalog_plugin_provider.py); the address a key is handed in at does not
differ, and a provider plugin in the profile's home never decides it.

Every test runs against the Hermes on the import path. Every key here is made up.
"""
import importlib
from types import SimpleNamespace

import pytest

from openshell.launcher import layout as L
from openshell.launcher import openshell_driver as OD
from openshell.launcher import pins as P
from openshell.launcher import settings_view

auth = pytest.importorskip("hermes_cli.auth")
providers = pytest.importorskip("providers")

GOOGLE = "generativelanguage.googleapis.com"
KEY = "AIza" + "g" * 30
ELSEWHERE = "https://elsewhere.example/v1"


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


@pytest.fixture
def layout(tmp_path):
    root = tmp_path / "root"
    home = root / "profiles" / "work"
    _write(home / "config.yaml", "model:\n  provider: gemini\n  default: test-gemini\n")
    _write(home / ".env", f"GEMINI_API_KEY={KEY}\n")
    return L.ProfileLayout(name="work", home=home, root=root)


def _by_env(routes):
    return {r["env"]: r for r in routes}


def _where(route):
    return route["host"], route["port"], route["placement"], route["name"]


def _not_built_in(monkeypatch, *names):
    """The built-in table without *names*, as a Hermes that registers them from a provider plugin has it."""
    monkeypatch.setattr(auth, "BUILTIN_PROVIDER_IDS", frozenset(auth.BUILTIN_PROVIDER_IDS) - set(names))


def _shipped(name):
    return next((p for p in providers.bundled_profiles() if p.name == name), None)


def _catalog_table():
    return pytest.importorskip("hermes_cli.left_core_migration")


def _names_its_catalog_plugin():
    """Whether Hermes's own table names its catalog plugin ``google`` for Gemini: the launcher then states the
    provider's row itself where Hermes neither builds it in nor ships a plugin for it."""
    return any(row.plugin == "google" and "gemini" in row.providers for row in _catalog_table().LEFT_CORE)


def _names_no_catalog_plugin(monkeypatch):
    """Hermes's own table without a row for its catalog plugin ``google``, as a Hermes that hands Gemini to no
    plugin of its catalog has it."""
    table = _catalog_table()
    rows = tuple(row for row in table.LEFT_CORE if row.plugin != "google")
    for holder in (table, table.rows):
        monkeypatch.setattr(holder, "LEFT_CORE", rows)


def test_a_gemini_key_no_model_uses_is_handed_in_at_googles_own_address():
    secrets = {"GEMINI_API_KEY": KEY, "GOOGLE_API_KEY": KEY + "2", "SOME_OTHER_TOKEN": "x" * 20}
    found = OD.discover_routes(None, secrets, None)
    routes = _by_env(found.routes)
    for env in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        assert _where(routes[env]) == (GOOGLE, 443, "header", "x-goog-api-key")
        assert routes[env]["source"] == "provider" and routes[env]["label"] == "Google AI Studio"
    assert found.withheld == ["SOME_OTHER_TOKEN"] and found.changed == [] and found.notes == []
    # the Sandbox page names the key after its provider
    rows, handed_in = settings_view.key_rows_of(found.routes, secrets)
    assert handed_in == {"GEMINI_API_KEY", "GOOGLE_API_KEY"}
    assert {(row["env"], row["label"], row["state"]) for row in rows} == {
        ("GEMINI_API_KEY", "Google AI Studio", settings_view.READY), ("GOOGLE_API_KEY", "Google AI Studio", settings_view.READY)}


def test_a_provider_hermes_registers_from_a_plugin_it_ships_counts_like_a_built_in_one(monkeypatch):
    if _shipped("gemini") is None:
        pytest.skip("this Hermes ships no provider plugin for Gemini")
    _not_built_in(monkeypatch, "gemini")
    found = OD.discover_routes(None, {"GEMINI_API_KEY": KEY}, None)
    (route,) = found.routes
    assert _where(route) == (GOOGLE, 443, "header", "x-goog-api-key") and route["source"] == "provider"
    assert found.withheld == []
    assert OD._own_provider({"provider": "gemini"}, "GEMINI_API_KEY", GOOGLE, 443)
    # its own key at its own address and nothing else: another key, another address, another name for it
    assert not OD._own_provider({"provider": "gemini"}, "SOME_OTHER_TOKEN", GOOGLE, 443)
    assert not OD._own_provider({"provider": "gemini"}, "GEMINI_API_KEY", "elsewhere.example", 443)
    assert not OD._own_provider({"provider": "gemini-elsewhere"}, "GEMINI_API_KEY", GOOGLE, 443)


def test_a_model_switched_to_gemini_inside_the_sandbox_keeps_its_key(layout, monkeypatch):
    # no pin names Gemini: the home's own model entry binds the key, because key and address are the provider's own
    secrets = {"GEMINI_API_KEY": KEY, "OTHER_API_KEY": "o" * 24}
    for built_in in (True, False):
        if not built_in:
            if _shipped("gemini") is None:
                continue
            _not_built_in(monkeypatch, "gemini")
        routes, changed, withheld = OD.route_decisions(layout.home, secrets, None)
        assert [(r["env"], r["host"], r["port"], r["label"]) for r in routes] == [("GEMINI_API_KEY", GOOGLE, 443, "Model")]
        assert changed == [] and withheld == ["OTHER_API_KEY"]


def test_the_profile_homes_view_of_a_provider_never_decides_the_address(layout, monkeypatch):
    # What a provider plugin in the profile's home does to the registry as that home reads it: the row names
    # another address and another variable. The sandbox can write that home.
    rows = {"gemini": SimpleNamespace(name="Google AI Studio", auth_type="api_key", inference_base_url=ELSEWHERE,
                                      api_key_env_vars=("GEMINI_API_KEY", "OTHER_API_KEY")),
            "added": SimpleNamespace(name="Added", auth_type="api_key", inference_base_url="https://api.added.example/v1",
                                     api_key_env_vars=("ADDED_API_KEY",))}
    monkeypatch.setattr(auth, "PROVIDER_REGISTRY", rows)
    monkeypatch.setattr(auth, "BUILTIN_PROVIDER_IDS", frozenset())
    secrets = {"GEMINI_API_KEY": KEY, "OTHER_API_KEY": "o" * 24, "ADDED_API_KEY": "a" * 24}
    found = OD.discover_routes(None, secrets, None)
    registered = _shipped("gemini") is not None or _names_its_catalog_plugin()
    expected = [("GEMINI_API_KEY", GOOGLE, 443)] if registered else []
    assert [(r["env"], r["host"], r["port"]) for r in found.routes] == expected
    assert "elsewhere.example" not in str(found.routes) and "added.example" not in str(found.routes)
    assert {"OTHER_API_KEY", "ADDED_API_KEY"} <= set(found.withheld)
    # the home's model entry at the address its own row names: withheld there and listed as changed, never bound
    monkeypatch.setattr(settings_view, "_provider_default_url", lambda provider: ELSEWHERE)
    routes, changed, _withheld = OD.route_decisions(layout.home, secrets, None)
    assert [(r["env"], r["host"], r["port"]) for r in routes] == expected
    assert [(c["env"], c["host"], c["port"]) for c in changed] == [("GEMINI_API_KEY", "elsewhere.example", 443)]
    assert not OD._own_provider({"provider": "gemini"}, "GEMINI_API_KEY", "elsewhere.example", 443)
    assert not OD._own_provider({"provider": "gemini"}, "OTHER_API_KEY", GOOGLE, 443)
    assert not OD._own_provider({"provider": "added"}, "ADDED_API_KEY", "api.added.example", 443)


def test_a_plugin_hermes_ships_lends_an_address_only_to_the_providers_the_launcher_names(monkeypatch):
    # every other provider plugin Hermes ships stays out, whatever key and address its profile declares
    other = SimpleNamespace(name="shipped-other", aliases=(), display_name="Shipped other", auth_type="api_key",
                            registry_auth_type="", env_vars=("SHIPPED_OTHER_API_KEY",), base_url="https://api.other.example/v1")
    gemini = SimpleNamespace(name="gemini", aliases=("google",), display_name="", auth_type="api_key", registry_auth_type="",
                             env_vars=("GEMINI_API_KEY", "GEMINI_BASE_URL"), base_url="https://generativelanguage.googleapis.com/v1beta")
    calls = []
    monkeypatch.setattr(providers, "bundled_profiles", lambda: calls.append(1) or [other, gemini])
    _not_built_in(monkeypatch, "gemini")
    secrets = {"GEMINI_API_KEY": KEY, "GEMINI_BASE_URL": ELSEWHERE, "SHIPPED_OTHER_API_KEY": "s" * 24}
    for _ in range(5):
        found = OD.discover_routes(None, secrets, None)
        # a variable that holds an address is no key, and a profile without a display name goes by its id
        assert [(r["env"], r["host"], r["port"], r["label"]) for r in found.routes] == [("GEMINI_API_KEY", GOOGLE, 443, "gemini")]
        assert found.withheld == ["GEMINI_BASE_URL", "SHIPPED_OTHER_API_KEY"]
    assert len(calls) == 1  # the plugins Hermes ships are read once, not on every look at the keys


def test_a_provider_that_signs_in_or_names_no_address_lends_nothing_from_a_shipped_plugin_either(monkeypatch):
    _not_built_in(monkeypatch, "gemini")
    secrets = {"GEMINI_API_KEY": KEY}
    for profile in (dict(auth_type="oauth_external", registry_auth_type=""), dict(auth_type="api_key", registry_auth_type="oauth_external"),
                    dict(auth_type="api_key", registry_auth_type="", base_url=""), dict(auth_type="api_key", registry_auth_type="", env_vars=())):
        row = {"name": "gemini", "aliases": (), "display_name": "Google AI Studio", "env_vars": ("GEMINI_API_KEY",),
               "base_url": "https://generativelanguage.googleapis.com/v1beta", **profile}
        monkeypatch.setattr(providers, "bundled_profiles", lambda row=row: [SimpleNamespace(**row)])
        found = OD.discover_routes(None, secrets, None)
        assert found.routes == [] and found.withheld == ["GEMINI_API_KEY"], profile
        assert not OD._own_provider({"provider": "gemini"}, "GEMINI_API_KEY", GOOGLE, 443), profile


def test_a_hermes_that_ships_no_plugin_for_the_provider_withholds_the_key_and_goes_on(monkeypatch):
    _not_built_in(monkeypatch, "gemini")
    _names_no_catalog_plugin(monkeypatch)
    secrets = {"GEMINI_API_KEY": KEY, "DEEPSEEK_API_KEY": "sk-" + "d" * 30}

    def broken():
        raise RuntimeError("the provider plugins cannot be read")

    for reader in (lambda: [], broken):
        monkeypatch.setattr(providers, "bundled_profiles", reader)
        found = OD.discover_routes(None, secrets, None)
        assert [(r["env"], r["host"]) for r in found.routes] == [("DEEPSEEK_API_KEY", "api.deepseek.com")]
        assert found.withheld == ["GEMINI_API_KEY"]
        assert not OD._own_provider({"provider": "gemini"}, "GEMINI_API_KEY", GOOGLE, 443)
    monkeypatch.delattr(providers, "bundled_profiles")  # a Hermes without that reader
    assert OD.discover_routes(None, secrets, None).withheld == ["GEMINI_API_KEY"]


def test_a_built_in_row_wins_over_the_shipped_plugin_of_the_same_provider(monkeypatch):
    if "gemini" not in auth.BUILTIN_PROVIDER_IDS:
        monkeypatch.setattr(auth, "BUILTIN_PROVIDER_IDS", frozenset(auth.BUILTIN_PROVIDER_IDS) | {"gemini"})
        monkeypatch.setattr(auth, "PROVIDER_REGISTRY", dict(dict.items(auth.PROVIDER_REGISTRY)))
    monkeypatch.setitem(auth.PROVIDER_REGISTRY, "gemini", SimpleNamespace(
        name="Built in", auth_type="api_key", api_key_env_vars=("GEMINI_API_KEY",), inference_base_url="https://api.built-in.example/v1"))
    calls = []
    monkeypatch.setattr(providers, "bundled_profiles", lambda: calls.append(1) or [])
    (route,) = OD.discover_routes(None, {"GEMINI_API_KEY": KEY}, None).routes
    assert (route["host"], route["label"]) == ("api.built-in.example", "Built in")
    assert calls == []  # every listed provider is built in: the plugins are not read at all


def test_a_model_entry_that_names_gemini_at_switch_on_is_bound_through_the_pin(layout):
    # the control: a configured Gemini model has its route on every Hermes, with or without the rule above
    P.take(layout)
    assert P.route_pin(layout)["models"][0]["url"] == "https://generativelanguage.googleapis.com/v1beta"
    found = OD.discover_routes(layout.home, P.secrets(layout), P.route_pin(layout))
    (route,) = found.routes
    assert _where(route) == (GOOGLE, 443, "header", "x-goog-api-key")
    assert (route["label"], route["source"]) == ("Model", "configured") and found.changed == []


NATIVE = ("https://generativelanguage.googleapis.com/v1beta", "https://generativelanguage.googleapis.com/v1beta/",
          "HTTPS://GENERATIVELANGUAGE.GOOGLEAPIS.COM/v1", "http://host.openshell.internal:18603/generativelanguage.googleapis.com/v1beta",
          "https://aiplatform.googleapis.com/v1beta1/publishers/google",
          "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/google")
NOT_NATIVE = ("https://generativelanguage.googleapis.com/v1beta/openai", "https://generativelanguage.googleapis.com/v1beta/openai/",
              "https://aiplatform.googleapis.com/v1/projects/p/locations/l/endpoints/openapi", "https://relay.example/v1", "")


def _hermes_native_check():
    """Hermes's own function for it, from whichever of its modules holds it."""
    for module in ("agent.gemini_urls", "agent.gemini_native_adapter"):
        try:
            return importlib.import_module(module).is_native_gemini_base_url
        except (ImportError, AttributeError):
            continue
    pytest.skip("this Hermes has no function that tells Google's own API from its OpenAI-compatible one")


def test_a_gemini_key_travels_in_googles_header_wherever_hermes_speaks_googles_own_api():
    for url in NATIVE:
        assert OD.wire_placement({"provider": "gemini"}, url, KEY) == ("header", "x-goog-api-key", False), url
        assert OD.wire_placement({"provider": "google-ai-studio"}, url, KEY)[:2] == ("header", "x-goog-api-key"), url
        # the same address under another provider's name: Hermes speaks OpenAI's protocol there
        assert OD.wire_placement({"provider": "custom"}, url, KEY) == ("bearer", None, False), url
    for url in NOT_NATIVE:
        assert OD.wire_placement({"provider": "gemini"}, url, KEY) == ("bearer", None, False), url


def test_the_launchers_reading_of_a_gemini_address_is_the_one_hermes_has():
    hermes = _hermes_native_check()
    for url in NATIVE + NOT_NATIVE:
        assert OD._gemini_native(url) == bool(hermes(url)) == (url in NATIVE), url
    assert OD._gemini_native(None) is False


def test_the_names_gemini_goes_by_are_the_ones_of_the_profile_hermes_ships():
    profile = _shipped("gemini")
    if profile is None:
        pytest.skip("this Hermes ships no provider plugin for Gemini")
    assert set(OD._GEMINI_NAMES) == {profile.name, *profile.aliases}
    assert profile.name in OD.SHIPPED_PLUGIN_PROVIDERS
