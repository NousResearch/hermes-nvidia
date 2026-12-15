"""Tests that launcher_cli._request handles corrupt state and non-dict JSON responses."""

import io
import urllib.error
import urllib.request
from types import SimpleNamespace

from openshell import launcher_cli


def test_request_handles_corrupt_state_and_non_dict_http_error(tmp_path, monkeypatch):
    state_path = tmp_path / "state.json"
    token_path = tmp_path / "token"
    state_path.write_text("{bad json", encoding="utf-8")
    token_path.write_text("tok", encoding="utf-8")

    from openshell.launcher import layout as layout_mod

    layout = SimpleNamespace(name="default", state_path=state_path, token_path=token_path)
    monkeypatch.setattr(layout_mod, "current_profile", lambda: layout)

    res, err = launcher_cli._call_running("GET", "status")
    assert res is None
    assert "corrupt or unreadable" in err

    state_path.write_text('{"port": 9999}', encoding="utf-8")

    def fake_urlopen(req, timeout=300):
        raise urllib.error.HTTPError(req.full_url, 500, "Server Error", {}, io.BytesIO(b"[]"))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    res, err = launcher_cli._call_running("GET", "status")
    assert res is None
    assert err == "500: Server Error"
