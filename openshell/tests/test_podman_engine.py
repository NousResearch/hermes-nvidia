"""Rootless Podman as the Linux engine: engine choice, the host check, the gateway's Podman driver block, and
the driver_config key a sandbox is created with. No Podman runs: its CLI and socket are faked."""
import subprocess

import pytest

from openshell.launcher import compat as C
from openshell.launcher import gateway_service as GS
from openshell.launcher import openshell_driver as OD
from openshell.launcher.driver import DriverUnavailable

from test_gateway_service import make_ident  # noqa: E402

pytestmark = pytest.mark.host_check

LSM = "lockdown,capability,landlock,yama,apparmor\n"
SECCOMP = "kill_process kill_thread trap errno user_notif trace log allow\n"


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "hermes-root"
    r.mkdir()
    return r


@pytest.fixture
def engines(monkeypatch):
    state = {"docker": None, "podman": "/usr/bin/podman"}
    monkeypatch.delenv(C.ENGINE_ENV, raising=False)
    monkeypatch.setattr(C.shutil, "which", lambda name: state.get(name))
    return state


@pytest.mark.parametrize("docker,podman,env,want", [
    ("/usr/bin/docker", "/usr/bin/podman", None, "docker"),
    (None, "/usr/bin/podman", None, "podman"),
    (None, None, None, None),
    ("/usr/bin/docker", "/usr/bin/podman", "podman", "podman"),
    ("/usr/bin/docker", None, "podman", None),
])
def test_engine_prefers_docker_then_podman_and_honours_the_override(engines, monkeypatch, docker, podman, env, want):
    engines.update(docker=docker, podman=podman)
    if env:
        monkeypatch.setenv(C.ENGINE_ENV, env)
    assert C.linux_engine() == want


@pytest.fixture
def podman_host(engines, monkeypatch, tmp_path):
    sock = tmp_path / "podman" / "podman.sock"
    sock.parent.mkdir()
    sock.write_text("")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(C, "_platform_key", lambda: "linux")
    monkeypatch.setattr(C, "_kernel_release", lambda: "7.2.7-valve2")
    monkeypatch.setattr(C, "_machine", lambda: "x86_64")
    monkeypatch.setattr(C, "_libc", lambda: "glibc")
    monkeypatch.setattr(C, "_landlock_abi", lambda: (10, 0))
    monkeypatch.setattr(C, "_read_text", lambda path: {"/sys/kernel/security/lsm": LSM,
                                                       "/proc/sys/kernel/seccomp/actions_avail": SECCOMP}.get(path))
    monkeypatch.setattr(C, "CACHE_TTL", 0.0)
    state = {"info": subprocess.CompletedProcess([], 0, "true 6.0.2\n", ""), "sock": sock}

    def run(cmd, **kw):
        assert cmd[:2] == ["/usr/bin/podman", "info"]
        return state["info"]

    monkeypatch.setattr(C.subprocess, "run", run)
    return state


def test_rootless_podman_with_its_socket_passes(podman_host):
    got = C.check()
    assert got["ok"], got
    assert got["facts"]["engine"] == "podman" and got["facts"]["podman_server"] == "6.0.2"
    assert got["facts"]["podman_socket"] == str(podman_host["sock"])


def test_rootful_podman_is_refused(podman_host):
    podman_host["info"] = subprocess.CompletedProcess([], 0, "false 6.0.2\n", "")
    assert C.check()["code"] == "podman-rootful"


def test_podman_without_its_socket_is_refused(podman_host):
    podman_host["sock"].unlink()
    got = C.check()
    assert got["code"] == "podman-socket" and "podman.socket" in got["action"]["text"]


def test_podman_not_answering_is_refused(podman_host):
    podman_host["info"] = subprocess.CompletedProcess([], 125, "", "cannot connect")
    assert C.check()["code"] == "podman-unreachable"


def test_kind_follows_the_engine(engines):
    assert GS.kind_for("linux") == "podman"
    engines["docker"] = "/usr/bin/docker"
    assert GS.kind_for("linux") == "docker"


def test_podman_config_has_the_docker_posture_and_pins_socket_and_images(root, monkeypatch, tmp_path):
    sock = tmp_path / "podman" / "podman.sock"
    sock.parent.mkdir()
    sock.write_text("")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    ident = make_ident(root, "openshell-v0.1.9")
    text = GS.render_config("podman", gw=GS.gateway_dir(root), name="hermes-abc", port=17710, root=root, ident=ident)
    assert 'bind_address = "127.0.0.1:17710"' in text and 'compute_driver = "podman"' in text
    assert "[openshell.gateway.mtls_auth]\nenabled = true" in text
    assert "[openshell.drivers.podman]" in text and f'socket_path = "{sock}"' in text
    assert 'userns = "keep-id"' in text
    assert "enable_bind_mounts = true" in text and "allow_driver_config = true" in text
    assert 'image_pull_policy = "never"' in text
    assert 'supervisor_image = "ghcr.invalid/sup@sha256:aa"' in text
    assert 'sandbox_runtime_image = "ghcr.invalid/sbx@sha256:bb"' in text
    assert "[openshell.drivers.podman.resource_admission]\nenabled = false" in text
    assert "docker" not in text and "0.0.0.0" not in text


def test_podman_config_without_a_socket_is_refused(root, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    with pytest.raises(DriverUnavailable, match="podman.socket"):
        GS.render_config("podman", gw=GS.gateway_dir(root), name="n", port=1, root=root,
                         ident=make_ident(root, "openshell-v0.1.9"))


def test_podman_gateway_gets_the_local_tls_dir(root, monkeypatch):
    spec = GS.service_spec("podman", gw=GS.gateway_dir(root), port=17710, root=root,
                           ident=make_ident(root, "openshell-v0.1.9"))
    assert spec["env"]["OPENSHELL_LOCAL_TLS_DIR"] == str(GS.gateway_dir(root) / "pki")


def test_the_driver_kind_defaults_to_docker():
    assert OD.OpenShellConfig.__dataclass_fields__["driver_kind"].default == "docker"


def test_a_podman_gateway_gets_the_mounts_under_the_podman_key(tmp_path, monkeypatch):
    import asyncio

    import test_openshell_driver as LD

    sup, api, rec, layout = LD._supervisor(tmp_path, monkeypatch)
    sup.driver.cfg.driver_kind = "podman"

    async def scenario():
        await sup.start()
        try:
            (spec,) = [c[2] for c in api.calls if c[0] == "create"]
            config = spec["template"]["driver_config"]
            assert list(config) == ["podman"]
            mounts = config["podman"]["mounts"]
            assert mounts and all(set(m) <= {"type", "source", "target", "read_only"} for m in mounts)
            assert {m["type"] for m in mounts} == {"bind"}
        finally:
            await sup.stop()

    asyncio.run(scenario())


def test_podman_localhost_name_of_the_kept_base_image_is_not_removed():
    from openshell.launcher import base_image as BI

    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        if cmd[1] == "images":
            return subprocess.CompletedProcess(cmd, 0, "localhost/hermes-sandbox-base:abc-u1000g1000\n"
                                                        "localhost/hermes-sandbox-base:old-u1000g1000\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    BI._remove_stale("/usr/bin/podman", "hermes-sandbox-base:abc-u1000g1000", run)
    removed = [c[-1] for c in calls if c[1:3] == ["image", "rm"]]
    assert removed == ["localhost/hermes-sandbox-base:old-u1000g1000"]
