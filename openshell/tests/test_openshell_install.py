from __future__ import annotations

import json
from pathlib import Path

from openshell.launcher.openshell_install import (
    IDENTITY_FILE,
    INSTALLED_FILE,
    installed,
    runtime_dir,
)


def test_installed_returns_dict_when_valid(tmp_path: Path):
    base = runtime_dir(tmp_path)
    base.mkdir(parents=True)
    (base / INSTALLED_FILE).write_text(json.dumps({"current": "v1"}), encoding="utf-8")
    (base / "v1").mkdir()
    (base / "v1" / IDENTITY_FILE).write_text(json.dumps({"id": "v1", "version": "1.0"}), encoding="utf-8")

    assert installed(tmp_path) == {"id": "v1", "version": "1.0"}


def test_installed_returns_none_for_non_dict_identity_json(tmp_path: Path):
    base = runtime_dir(tmp_path)
    base.mkdir(parents=True)
    (base / INSTALLED_FILE).write_text(json.dumps({"current": "v1"}), encoding="utf-8")
    (base / "v1").mkdir()
    (base / "v1" / IDENTITY_FILE).write_text("[]", encoding="utf-8")

    assert installed(tmp_path) is None
