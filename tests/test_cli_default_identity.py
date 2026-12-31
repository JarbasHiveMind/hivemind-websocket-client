"""Which identity file `hivemind-client` reads and writes without --app.

A new user has no identity file. The first command then uses the file of the
application "hivemind-client". As soon as a shared file exists, each command
uses that one.
"""
import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from test_no_cleartext_before_handshake import KEY, PASSWORD, _WebsocketMaster

from hivemind_bus_client import scripts
from hivemind_bus_client.identity import NodeIdentity

SHARED = "_identity.json"
OWN = "hivemind-client/_identity.json"
APP = "sat/_identity.json"


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    return tmp_path / "config" / "hivemind"


@pytest.fixture
def server(tmp_path):
    master = _WebsocketMaster(str(tmp_path / "server.key"))
    master.answering = True
    yield master
    master.close()


@pytest.fixture
def clients(monkeypatch):
    made = []

    class Client(scripts._Client):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            made.append(self)

    monkeypatch.setattr(scripts, "_Client", Client)
    return made


def _store(*options, key):
    result = CliRunner().invoke(scripts.hmclient_cmds, [
        *options, "set-identity", "--key", key, "--password", PASSWORD,
        "--host", "127.0.0.1"])
    assert result.exit_code == 0, result.output


def _run(server, *options, credentials=True):
    credentials = ["--key", KEY, "--password", PASSWORD, "--host", "127.0.0.1"] \
        if credentials else []
    return CliRunner().invoke(scripts.hmclient_cmds, [
        *options, "send-mycroft", *credentials, "--port", str(server.port),
        "--msg", "speak", "--payload", "{}"])


def _files_with_a_pin(config: Path):
    return [str(path.relative_to(config)) for path in config.rglob("_identity.json")
            if json.loads(path.read_text()).get("pinned_noise_keys")]


@pytest.mark.parametrize("options, stored, used", [
    ([], [], OWN),
    ([], [["--shared"]], SHARED),
    (["--app", "sat"], [["--shared"], ["--app", "sat"]], APP),
    (["--shared"], [["--shared"], ["--app", "hivemind-client"]], SHARED),
], ids=["fresh-machine", "shared-file", "app", "shared"])
def test_the_file_that_a_command_reads_and_writes(
        config, server, clients, options, stored, used):
    for name in stored:
        _store(*name, key="-".join(name).strip("-"))
    result = _run(server, *options, credentials=not stored)
    assert result.exit_code == 0, result.output
    client = clients[0]
    assert client.identity.IDENTITY_FILE.path == str(config / used)
    assert Path(client.identity.noise_key).parent == (config / used).parent
    assert client.key == {OWN: KEY, SHARED: "shared", APP: "app-sat"}[used]
    assert client.identity.app_name == {
        OWN: "hivemind-client", SHARED: None, APP: "sat"}[used]
    assert _files_with_a_pin(config) == [used]


def test_a_shared_file_takes_the_place_of_the_first_run(config, server, clients):
    assert _run(server).exit_code == 0
    _store("--shared", key="shared")
    assert _run(server, credentials=False).exit_code == 0
    assert [c.identity.IDENTITY_FILE.path for c in clients] == [
        str(config / OWN), str(config / SHARED)]


def test_a_user_with_a_shared_file_sees_the_paths_of_the_library(config, server, clients):
    _store("--shared", key="shared")
    assert _run(server, credentials=False).exit_code == 0
    library = NodeIdentity()
    used = clients[0].identity
    assert used.IDENTITY_FILE.path == library.IDENTITY_FILE.path
    assert used.noise_key == library.noise_key
    assert used.private_key == library.private_key
    assert used.app_name is None
    assert not (config / "hivemind-client").exists()


def test_the_advice_for_a_changed_server_key_works_after_a_first_run(config, server, clients):
    assert _run(server).exit_code == 0
    identity = NodeIdentity(app_name="hivemind-client")
    identity.pin_noise_key(f"127.0.0.1:{server.port}", "09" + "00" * 31)
    result = _run(server)
    assert result.exit_code == 1
    address = ["--host", "127.0.0.1", "--port", str(server.port)]
    command = " ".join(["hivemind-client --app hivemind-client forget-server", *address])
    assert f"'{command}'" in result.output, result.output
    assert "Traceback" not in result.output
    for forget in (command.split()[1:], ["forget-server", *address]):
        identity.pin_noise_key(f"127.0.0.1:{server.port}", "09" + "00" * 31)
        result = CliRunner().invoke(scripts.hmclient_cmds, forget)
        assert f"forgot pinned key for 127.0.0.1:{server.port}" in result.output


@pytest.mark.parametrize("command, words", [
    (["set-identity", "--key", "k"], "refusing to"),
    (["set-identity"], "at least one of"),
    (["reset-pgp"], "refusing to"),
    (["forget-server"], "please set --host"),
    (["test-identity"], "NodeIdentity not set"),
    (["terminal"], "NodeIdentity not set"),
    (["ping"], "NodeIdentity not set"),
    (["send-mycroft", "--msg", "speak", "--payload", "{}"], "NodeIdentity not set"),
    (["escalate", "--msg", "speak", "--payload", "{}"], "NodeIdentity not set"),
    (["propagate", "--msg", "speak", "--payload", "{}"], "NodeIdentity not set"),
    (["escalate", "--msg", "speak", "--payload", "{"], "not JSON"),
    (["escalate", "--msg", "speak", "--payload", "[]"], "not a JSON object"),
    (["escalate", "--payload", "{}"], "Missing option '--msg'"),
    (["--app", "a/b", "ping"], "app_name must be"),
], ids=" ".join)
def test_an_error_of_the_user_has_no_traceback(config, command, words):
    result = CliRunner().invoke(scripts.hmclient_cmds, command)
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code != 0
    assert words in result.output
    assert not list(config.rglob("*.pem"))


def test_a_damaged_identity_file_is_one_line(config):
    config.mkdir(parents=True)
    (config / "_identity.json").write_text("{")
    result = CliRunner().invoke(scripts.hmclient_cmds, ["ping"])
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert "could not be parsed" in result.output
