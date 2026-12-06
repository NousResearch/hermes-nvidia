from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from openshell.launcher.mxc import DriverUnavailable, preflight


def test_preflight_raises_driver_unavailable_on_non_dict_probe_json(tmp_path: Path):
    exe = tmp_path / "wxc-exec.exe"
    exe.write_text("", encoding="utf-8")

    with (
        patch("openshell.launcher.mxc._on_windows", return_value=True),
        patch("openshell.launcher.mxc._require_native"),
        patch("openshell.launcher.mxc._require_mxc1", return_value="1.0.0"),
        patch(
            "openshell.launcher.mxc.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout="[]", stderr=""),
        ),
    ):
        with pytest.raises(DriverUnavailable, match="non-object JSON"):
            preflight(exe)
