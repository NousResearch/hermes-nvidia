from __future__ import annotations

from openshell.launcher.activity import _tool_calls


def test_tool_calls_returns_dict_elements_from_list():
    assert _tool_calls('[{"name": "bash"}, "bad", {"name": "read"}]') == [
        {"name": "bash"},
        {"name": "read"},
    ]


def test_tool_calls_handles_non_list_json_without_type_error():
    assert _tool_calls("123") == []
    assert _tool_calls("true") == []
    assert _tool_calls('{"name": "bash"}') == []
    assert _tool_calls(123) == []
    assert _tool_calls(None) == []
    assert _tool_calls("not-json") == []
