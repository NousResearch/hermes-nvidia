from __future__ import annotations

from types import SimpleNamespace

from openshell.launcher.base_image import _inspect


def _fake_run(stdout: str, returncode: int = 0):
    def _run(*args, **kwargs):
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")
    return _run


def test_inspect_returns_dict_for_valid_list():
    result = _inspect("docker", "my-img:latest", _fake_run('[{"Id": "sha256:abc"}]'))
    assert result == {"Id": "sha256:abc"}


def test_inspect_returns_none_for_non_list_or_non_dict_element():
    assert _inspect("docker", "my-img:latest", _fake_run("{}")) is None
    assert _inspect("docker", "my-img:latest", _fake_run('{"error": "unexpected"}')) is None
    assert _inspect("docker", "my-img:latest", _fake_run('["not-a-dict"]')) is None
    assert _inspect("docker", "my-img:latest", _fake_run("[]")) is None
    assert _inspect("docker", "my-img:latest", _fake_run("not-json")) is None
