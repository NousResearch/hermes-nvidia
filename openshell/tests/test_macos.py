"""The sandbox on a Mac: OpenShell on Podman or Docker, with Hermes for Linux in an image. Every engine is a fake, so
these run on any computer."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from openshell.launcher import base_image, compat, engine, gateway_service, layout, linux_runtime
from openshell.launcher import openshell_driver as D
from openshell.launcher import openshell_install as inst
from openshell.launcher.driver import DriverUnavailable

PODMAN = "/opt/homebrew/bin/podman"


@pytest.fixture
def mac(monkeypatch):
    monkeypatch.setattr(engine, "on_mac", lambda: True)
    monkeypatch.setattr(engine, "mac_engine", lambda: "podman")
    monkeypatch.setattr(engine, "find", lambda name: f"/opt/homebrew/bin/{name}")


def done(out="", code=0, err=""):
    return subprocess.CompletedProcess([], code, out, err)


def info(rootless=True, kernel="7.1.10-200.fc44.aarch64"):
    return json.dumps({"host": {"kernel": kernel, "arch": "arm64", "security": {"rootless": rootless}},
                       "version": {"Version": "6.1.3"}})


# -- the check --------------------------------------------------------------------------------------

@pytest.mark.parametrize("said,code", [
    ({"version": "6", "kernel": "7.1.10", "arch": "arm64", "rootless": True}, "ok"),
    ({"version": "6", "kernel": "6.1.0", "arch": "arm64", "rootless": True}, "engine-kernel"),
    ({"version": "6", "kernel": "7.1.10", "arch": "arm64", "rootless": False}, "podman-rootful"),
    ({"error": "connection refused"}, "podman-unreachable"),
])
def test_the_check_names_what_is_missing(mac, monkeypatch, said, code):
    monkeypatch.setattr(compat, "_machine", lambda: "arm64")
    monkeypatch.setattr(engine, "facts", lambda name, cli: said)
    got = compat.check_macos()
    assert got["code"] == code and got["ok"] is (code == "ok") and got["platform"] == "macos"


def test_an_intel_mac_and_a_mac_without_an_engine_are_refused(mac, monkeypatch):
    monkeypatch.setattr(compat, "_apple_silicon", lambda: False)
    assert compat.check_macos()["code"] == "arch"
    monkeypatch.setattr(compat, "_apple_silicon", lambda: True)
    monkeypatch.setattr(compat, "_machine", lambda: "arm64")
    monkeypatch.setattr(engine, "mac_engine", lambda: None)
    assert compat.check_macos()["code"] == "engine-missing"


def test_podman_facts_are_read_from_its_json():
    got = engine.facts("podman", PODMAN, run=lambda *a, **k: done(info()))
    assert got == {"version": "6.1.3", "kernel": "7.1.10-200.fc44.aarch64", "arch": "arm64", "rootless": True}
    assert "error" in engine.facts("podman", PODMAN, run=lambda *a, **k: done(code=125, err="refused"))


# -- the engine's virtual machine -------------------------------------------------------------------

@pytest.mark.parametrize("out,words", [("-1 1", "no Landlock"), ("2 1", "Landlock ABI 2"), ("9 0", "does not share"),
                                       ("", "could not run")])
def test_the_probe_refuses_an_engine_that_cannot_hold_a_sandbox(tmp_path, out, words):
    with pytest.raises(DriverUnavailable, match=words):
        engine.probe(PODMAN, "img", Path("/py"), tmp_path, run=lambda *a, **k: done(out))
    assert not list(tmp_path.iterdir())


def test_the_probe_asks_as_the_user_and_never_twice_for_one_name(tmp_path):
    seen = []
    for _ in range(2):
        engine.probe(PODMAN, "img", Path("/py"), tmp_path, run=lambda c, **k: seen.append(c) or done("9 1"))
    assert "keep-id" in seen[0] and seen[0][-1] != seen[1][-1]


def test_a_folder_the_machine_does_not_see_is_not_shared(mac, monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "_shared", {})
    assert engine.shares(Path("/Users/me/code"))
    assert not engine.shares(Path("/opt/x"), run=lambda *a, **k: done("xfs\n"))
    assert engine.shares(Path("/private/x"), run=lambda *a, **k: done("virtiofs\n"))


def test_a_folder_over_the_sandboxs_own_hermes_is_refused(mac):
    for path in ("/opt", "/opt/hermes", "/opt/hermes/code"):
        with pytest.raises(layout.LayoutError, match="keeps its own Hermes"):
            layout._on_a_mac(Path(path))


# -- the install and the gateway --------------------------------------------------------------------

def test_the_mac_pin_is_the_linux_release_with_mac_programs():
    pins = inst.load_pins()
    got, linux = inst.pinned("darwin"), pins["linux"]
    names = got["assets"]["aarch64"]
    assert "apple-darwin" in names["openshell"] and "apple-darwin" in names["openshell-gateway"]
    assert "linux" in names["openshell-supervisor"] and "linux" in names["openshell-sandbox"]
    assert got["images"] == linux["images"] and got["release_url"] == linux["release_url"]
    wheels = {d["name"]: [w["file"] for w in d["wheels"]] for d in got["python_deps"]}
    assert all("macosx" in f for f in wheels["grpcio"]) and "macosx" in wheels["protobuf"][0]
    assert "@sha256:" in pins["linux_runtime"]["uv"]


def ident():
    return {"id": "openshell-macos-v0.1.9", "platform": "darwin",
            "images": {"openshell-supervisor": {"ref": "s@sha256:1"}, "openshell-sandbox": {"ref": "b@sha256:2"}}}


def test_the_podman_gateway_listens_on_loopback_and_keeps_the_users_id(tmp_path):
    import tomllib

    text = gateway_service.render_config("podman", gw=tmp_path, port=4242, name="hermes-x", root=tmp_path,
                                         ident=ident(), socket_path=Path("/tmp/p.sock"))
    conf = tomllib.loads(text)["openshell"]
    podman = conf["drivers"]["podman"]
    assert conf["gateway"]["bind_address"] == "127.0.0.1:4242" and conf["gateway"]["mtls_auth"]["enabled"]
    assert podman["userns"] == "keep-id" and podman["socket_path"] == "/tmp/p.sock"
    assert podman["image_pull_policy"] == "never"
    with pytest.raises(DriverUnavailable):
        gateway_service.render_config("podman", gw=tmp_path, port=1, name="x", root=tmp_path, ident=ident())


# -- Hermes for Linux -------------------------------------------------------------------------------

@pytest.fixture
def tree(tmp_path):
    code = tmp_path / "hermes"
    for rel, text in {"pyproject.toml": "[project]\nname='hermes-agent'\nversion='1'\n", "uv.lock": "l",
                      "run.py": "1", ".env": "KEY=x", "sub/auth.json": "{}", ".env.example": "KEY=",
                      "apps/desktop/a.js": "", "sub/__pycache__/a.pyc": "", "sub/apps/keep.py": ""}.items():
        (code / rel).parent.mkdir(parents=True, exist_ok=True)
        (code / rel).write_text(text)
    (code / "link").symlink_to(tmp_path)
    return code


def test_no_key_file_and_no_link_goes_into_the_image(tree):
    assert [p.as_posix() for p in linux_runtime.source_files(tree)] == [
        ".env.example", "pyproject.toml", "run.py", "sub/apps/keep.py", "uv.lock"]


def test_a_changed_hermes_gets_another_image(tree):
    first = linux_runtime.recipe(tree, "base:1")
    assert linux_runtime.recipe(tree, "base:1").tag == first.tag != linux_runtime.recipe(tree, "base:2").tag
    (tree / "run.py").write_text("2")
    assert linux_runtime.recipe(tree, "base:1").tag != first.tag


def test_extras_follow_what_is_installed():
    project = {"name": "hermes-agent", "optional-dependencies": {
        "web": ["fastapi==1"], "slack": ["slack-sdk==1"], "voice": ["fastapi==1"], "all": ["hermes-agent[web]"], "e": []}}
    assert linux_runtime.extras(project, have=lambda n: n in ("fastapi", "hermes-agent")) == ("web",)


def test_the_image_is_built_once_and_its_context_removed(tree, tmp_path):
    root, calls, built = tmp_path / "root", [], {}

    def run(cmd, **_):
        calls.append(cmd[1])
        if cmd[1] == "build":
            context = Path(cmd[-1])
            assert (context / "code/run.py").is_file() and not (context / "code/.env").exists()
            built["key"] = cmd[cmd.index("--label") + 1].split("=")[1]
        if cmd[1:3] == ["image", "inspect"]:
            return done(json.dumps([{"Config": {"Labels": {linux_runtime.LABEL_KEY: built["key"]}}}])) if built \
                else done(code=1)
        return done()

    assert linux_runtime.ensure_runtime_image(root, PODMAN, tree, "base:1", run=run)["built"]
    assert not linux_runtime.ensure_runtime_image(root, PODMAN, tree, "base:1", run=run)["built"]
    assert calls.count("build") == 1 and not list(inst.runtime_dir(root).glob(".image-build-*"))


@pytest.mark.parametrize("module,name", [(base_image, "_remove_stale"), (linux_runtime, "_remove_older")])
def test_podmans_name_for_the_image_just_built_is_not_an_older_one(module, name):
    repo = "hermes-sandbox-base" if module is base_image else linux_runtime.REPOSITORY
    removed = []

    def run(cmd, **_):
        if "rm" in cmd:
            removed.append(cmd[-1])
        return done(f"localhost/{repo}:new\nlocalhost/{repo}:old\n")

    getattr(module, name)(PODMAN, f"{repo}:new", run)
    assert removed == [f"localhost/{repo}:old"]


# -- the driver -------------------------------------------------------------------------------------

def driver(tmp_path, listed, monkeypatch):
    cfg = SimpleNamespace(container_cli=PODMAN, managed_root=tmp_path, gateway="hermes-x")
    drv, removed = D.OpenShellDriver.__new__(D.OpenShellDriver), []

    def run(cmd, **_):
        if cmd[1] == "rm":
            removed.extend(cmd[3:])
            listed[:] = [c for c in listed if c["Id"] not in cmd[3:]]
            return done()
        return done(json.dumps(listed))

    drv.cfg, drv._run, drv._name, drv._note = cfg, run, "hermes-work", lambda m: None
    return drv, removed


def container(cid, folder):
    labels = {"openshell.ai/runtime-binary-source": f"{folder}/data/openshell-sandbox"} if folder else {}
    return {"Id": cid, "Labels": labels}


def test_only_this_gateways_podman_containers_are_ended(mac, tmp_path, monkeypatch):
    own = gateway_service.gateway_dir(tmp_path)
    drv, removed = driver(tmp_path, [container("a", own), container("b", "/elsewhere/gateway")], monkeypatch)
    assert drv._remove_containers() is True and removed == ["a"]


def test_a_container_that_names_no_gateway_is_not_taken_for_gone(mac, tmp_path, monkeypatch):
    drv, removed = driver(tmp_path, [container("a", None)], monkeypatch)
    assert drv._remove_containers() is False and removed == []


def test_a_stalled_delete_ends_the_containers_and_asks_again(mac, tmp_path, monkeypatch):
    drv, removed = driver(tmp_path, [container("a", gateway_service.gateway_dir(tmp_path))], monkeypatch)
    asked = []

    def delete(name, timeout):
        asked.append(timeout)
        if not removed:
            raise RuntimeError("not deleted within timeout")

    monkeypatch.setattr(D.OpenShellDriver, "api", SimpleNamespace(delete_sandbox=delete))
    drv._gateway = SimpleNamespace(down=lambda: None)
    drv._delete("hermes-work", 120)
    assert asked == [D.DELETE_STALL, 120] and removed == ["a"]


def test_nothing_of_the_mac_is_mounted_as_the_runtime():
    runtime = D.image_runtime()
    assert runtime.mount_paths() == [] and str(runtime.python).startswith("/opt/hermes/")


@pytest.mark.parametrize("blind", [True, False])
def test_a_key_file_only_a_file_mount_would_hide_refuses_the_start_on_a_mac(tmp_path, blind):
    home = tmp_path / "home"
    (home / "cache").mkdir(parents=True)
    secret = home / "cache" / "op_cache.json"
    secret.write_text("{}")
    masks = D.ensure_masks(tmp_path / "state")
    grants = layout.Grants(readonly=[], readwrite=[home], denied=[secret])
    request = SimpleNamespace(home=home, grants=grants, config_dir=tmp_path / "state", standin=(), env={}, folders=[])
    if blind:
        with pytest.raises(DriverUnavailable, match="another spelling"):
            D.plan_mounts(request, masks, None, case_blind=True)
    else:
        D.plan_mounts(request, masks, None, case_blind=False)


@pytest.mark.parametrize("now,lost", [(8, True), (7, False), (None, False)])
def test_a_sandbox_that_ended_with_a_gateway_launchd_replaced_is_started_again(mac, tmp_path, monkeypatch, now, lost):
    drv, _ = driver(tmp_path, [], monkeypatch)
    drv._request, drv._cached, drv._gateway_pid = object(), 1, 7
    drv._gateway = SimpleNamespace(lost=False, back=lambda: False)
    monkeypatch.setattr(gateway_service, "gateway_pid", lambda root: now)
    assert drv.gateway_lost() is lost and drv.gateway_lost() is False


def test_the_pid_is_read_from_launchctl(tmp_path):
    from openshell.launcher import login_service as LS

    defn = SimpleNamespace(name="x")
    text = "gui/501/x = {\n\tstate = running\n\tpid = 4711\n\toriginal pid = 1\n}"
    assert LS.LaunchAgent(defn, lambda *a, **k: done(text), tmp_path, uid=501).pid() == 4711


@pytest.mark.parametrize("inside", [True, False])
def test_a_launcher_that_removes_its_own_agent_is_not_ended_by_it(tmp_path, monkeypatch, inside):
    from openshell.launcher import login_service as LS

    calls = []
    agent = LS.LaunchAgent(SimpleNamespace(name="x", root=None, profile=""),
                           lambda cmd, **k: calls.append(cmd[1]) or done(), tmp_path, uid=501)
    agent.plist_path.write_text("")
    monkeypatch.setenv("XPC_SERVICE_NAME", agent.label if inside else "0")
    agent.uninstall()
    assert not agent.plist_path.exists() and ("bootout" in calls) is not inside


@pytest.mark.skipif(os.name == "nt", reason="a POSIX shell script")
@pytest.mark.parametrize("args, out, code", [
    (["-n", "10", "echo", "-n", "a b"], "a b", 0), (["echo", "x"], "x\n", 0), (["-5", "echo", "y"], "y\n", 0),
    (["--adjustment=5", "--", "echo", "z"], "z\n", 0), ([], "0\n", 0), (["-n", "10", "sh", "-c", "exit 7"], "", 7)])
def test_the_images_nice_runs_the_command_and_says_nothing(args, out, code, tmp_path):
    made = linux_runtime.CONTAINERFILE.read_text(encoding="utf-8")
    step = made[made.index("RUN printf '%s\\n' \\\n    '#!/bin/sh'") + 4:].split("\n && chmod")[0].rstrip("\\ ")
    nice = tmp_path / "nice"
    subprocess.run(["/bin/sh", "-c", step.replace("/usr/bin/nice", str(nice))], check=True)
    done = subprocess.run(["/bin/sh", str(nice), *args], capture_output=True, text=True)
    assert (done.stdout, done.stderr, done.returncode) == (out, "", code)


def test_the_image_is_built_from_the_recipe_and_hermes_alone():
    """A file of the plugin's own in the build context would be missing where a running Hermes has older code."""
    made = linux_runtime.CONTAINERFILE.read_text(encoding="utf-8")
    copied = [line.split()[1] for line in made.splitlines() if line.startswith("COPY ") and "--from" not in line]
    assert copied == ["deps/", "code/"]


@pytest.mark.parametrize("mac, before, after", [(True, None, "0"), (True, "1", "1"), (False, None, None)])
def test_grpc_fork_handlers_are_off_on_a_mac(monkeypatch, mac, before, after):
    monkeypatch.setenv("GRPC_ENABLE_FORK_SUPPORT", "x")  # so that what the call sets is undone
    monkeypatch.delenv("GRPC_ENABLE_FORK_SUPPORT") if before is None else monkeypatch.setenv(
        "GRPC_ENABLE_FORK_SUPPORT", before)
    monkeypatch.setattr(engine, "on_mac", lambda: mac)
    D._no_grpc_fork_handlers()
    assert D.os.environ.get("GRPC_ENABLE_FORK_SUPPORT") == after
