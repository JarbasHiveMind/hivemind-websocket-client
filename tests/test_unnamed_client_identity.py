"""A client built without ``identity=`` gets the identity of its program.

HIVEMIND-CRYPTO-1 §2: each application holds an identity of its own. With no
shared file, the running program names the folder, and the first connect
writes the keys there. A program that cannot be identified keeps the refusal.
"""
import json
import re
import stat
import sys

import pytest

from unnamed_client_program import SCRIPT, install, run, write

PYTHON = sys.executable


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    return install(tmp_path_factory.mktemp("venv") / "env")


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


def _files(folder):
    return sorted(str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file())


def _folder(home, name):
    return home / ".config" / "hivemind" / name


def _refused(report, home):
    return (report["app_name"] is None and report["error"][0] == "ValueError"
            and "app_name" in report["error"][1] and _files(home) == [])


def test_an_installed_command_uses_its_command_name(home, installed):
    report, output = run(home, [installed / "docsat-cmd"])
    assert report["app_name"] == "docsat-cmd"
    assert report["path"] == str(_folder(home, "docsat-cmd") / "_identity.json")
    assert report["error"][0] == "ConnectionError"  # no server on that port
    assert _files(home) == [".config/hivemind/docsat-cmd/unnamed-node.pem"]
    said = [li for li in output.splitlines() if "without identity=" in li]
    assert len(said) == 1 and "INFO" in said[0]
    assert "'docsat-cmd'" in said[0] and str(_folder(home, "docsat-cmd")) in said[0]
    assert 'NodeIdentity(app_name="<your-app>")' in said[0]


def test_an_installed_module_uses_its_module_name(home, installed):
    report, _ = run(home, [installed / "python", "-m", "docsat"])
    assert report["app_name"] == "docsat"


def test_two_scripts_of_one_file_name_are_two_nodes(home, tmp_path):
    one = write(tmp_path / "one" / "main.py")
    two = write(tmp_path / "two" / "main.py")
    names = [run(home, [PYTHON, script])[0]["app_name"] for script in (one, two)]
    assert all(re.fullmatch(r"main-[0-9a-f]{12}", name) for name in names)
    keys = {(_folder(home, name) / "unnamed-node.pem").read_bytes() for name in names}
    assert len(keys) == 2


def test_two_local_modules_of_one_name_are_two_nodes(home, tmp_path):
    """A module that is not installed is told apart by its path, as a script is."""
    names = set()
    for folder in ("one", "two"):
        write(tmp_path / folder / "main.py")
        report, _ = run(home, [PYTHON, "-m", "main"], cwd=tmp_path / folder)
        names.add(report["app_name"])
    assert len(names) == 2
    assert all(re.fullmatch(r"main-[0-9a-f]{12}", name) for name in names)


def test_a_restart_keeps_the_key_from_any_working_folder(home, tmp_path):
    script = write(tmp_path / "app" / "my sat.py")
    first, _ = run(home, [PYTHON, script])
    key = _folder(home, first["app_name"]) / "unnamed-node.pem"
    before = key.read_bytes()
    second, _ = run(home, [PYTHON, "my sat.py"], cwd=script.parent)
    assert second["app_name"] == first["app_name"]
    assert first["app_name"].startswith("my_sat-")
    assert key.read_bytes() == before
    assert stat.S_IMODE(key.stat().st_mode) == 0o600


@pytest.mark.parametrize("kind", ["sync", "async", "http"])
def test_nothing_is_written_before_connect(home, tmp_path, kind):
    report, _ = run(home, [PYTHON, write(tmp_path / "main.py")], kind,
                    host="http://127.0.0.1" if kind == "http" else "ws://127.0.0.1")
    assert report["app_name"].startswith("main-")
    assert report["before_connect"] == []
    assert report["error"][0] != "ValueError"


@pytest.mark.parametrize("kind", ["sync", "async", "http"])
def test_python_c_is_refused(home, kind):
    report, _ = run(home, [PYTHON, "-c", SCRIPT], kind)
    assert _refused(report, home), report


def test_a_program_from_stdin_is_refused(home):
    report, _ = run(home, [PYTHON, "-"], stdin=SCRIPT)
    assert _refused(report, home), report


def test_a_program_that_runs_the_code_of_others_is_refused(home, tmp_path, installed):
    write(tmp_path / "plugin.py")
    for host in ([installed / "dochost-cmd"], [installed / "python", "-m", "dochost"]):
        report, _ = run(home, [*host, "plugin"], cwd=tmp_path)
        assert _refused(report, home), report


def test_the_shared_file_wins(home, tmp_path):
    shared = write(home / ".config" / "hivemind" / "_identity.json",
                   json.dumps({"name": "provisioned"}))
    report, output = run(home, [PYTHON, write(tmp_path / "main.py")])
    assert report["path"] == str(shared)
    assert report["app_name"] is None
    assert "uses the shared ~/.config/hivemind/_identity.json" in output
    assert _files(home) == [".config/hivemind/_identity.json",
                            ".config/hivemind/provisioned.pem"]


def test_an_identity_written_under_the_command_name_is_used(home, installed):
    """``hivemind-client --app docsat-cmd set-identity`` provisions the command."""
    write(_folder(home, "docsat-cmd") / "_identity.json", json.dumps({"name": "kitchen"}))
    report, _ = run(home, [installed / "docsat-cmd"])
    assert report["app_name"] == "docsat-cmd"
    assert (_folder(home, "docsat-cmd") / "kitchen.pem").is_file()
