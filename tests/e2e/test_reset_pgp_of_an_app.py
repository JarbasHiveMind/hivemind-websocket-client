"""The first write for an application that reads the shared identity file.

``hivemind-client --app X reset-pgp`` or ``set-identity`` gives the
application its own file. From then on it reads only that file, so the file
must hold all that the application needs to connect.
"""
import threading

import pytest
from click.testing import CliRunner
from hivescope import TopologyBuilder
from json_database import JsonConfigXDG
from ovos_bus_client.message import Message
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.scripts import hmclient_cmds

KEY = "reset-key"
PASSWORD = "right-horse-battery-staple-92"
QUESTION = "recognizer_loop:utterance"


@pytest.fixture
def server():
    builder = TopologyBuilder()
    master = builder.add_master("M0", use_loopback=True)
    master.register_satellite(KEY, password=PASSWORD, allowed_types=[QUESTION])
    builder.start_all()
    yield master
    builder.stop_all()


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    # conftest.py gives NodeIdentity one folder for the whole suite
    monkeypatch.setattr("hivemind_bus_client.identity.JsonConfigXDG", JsonConfigXDG)
    return tmp_path / "config" / "hivemind"


def _run(*args):
    result = CliRunner().invoke(hmclient_cmds, args)
    assert result.exit_code == 0, result.output
    return result.output


def _connect(server, identity):
    """Connect with the credentials of ``identity`` and send a question.

    The client reports a session before the server checks its Noise key, so
    only a message that arrives proves the session.
    """
    arrived = threading.Event()
    server.agent_protocol.bus.once(QUESTION, lambda message: arrived.set())
    client = HiveMessageBusClient(identity=identity)
    try:
        client.connect(FakeBus(), handshake_max_retries=1)
        client.emit_mycroft(Message(QUESTION, {"utterances": ["hello"]}))
        assert arrived.wait(10), "the server did not take the question"
    finally:
        client.close()


def _files(folder):
    return {path.name: path.read_bytes() for path in folder.iterdir() if path.is_file()}


@pytest.fixture
def unused(server, config):
    """A shared identity that did not connect yet, so it has no Noise key."""
    host, port = server.network_protocol.url.rstrip("/").rsplit(":", 1)
    _run("--shared", "set-identity", "--key", KEY, "--password", PASSWORD,
         "--host", host, "--port", port, "--siteid", "kitchen")
    return _files(config)


@pytest.fixture
def shared(server, config, unused):
    """A shared identity that connected once: the server has its Noise key."""
    _connect(server, NodeIdentity())
    return _files(config)


def test_the_app_connects_after_the_reset(server, shared, config):
    _connect(server, NodeIdentity(app_name="sat"))
    _run("--app", "sat", "reset-pgp")
    app = NodeIdentity(app_name="sat")
    assert app.IDENTITY_FILE.path == str(config / "sat" / "_identity.json")
    assert (app.access_key, app.password, app.site_id) == (KEY, PASSWORD, "kitchen")
    _connect(server, app)


def test_the_reset_gives_new_rsa_keys_and_keeps_the_pin_of_the_server(shared, config):
    before = NodeIdentity()
    _run("--app", "sat", "reset-pgp")
    app = NodeIdentity(app_name="sat")
    assert app.public_key != before.public_key
    assert app.private_key == str(config / "sat" / "HiveMindComs.pem")
    assert app.pinned_noise_keys == before.pinned_noise_keys != {}


def test_the_reset_does_not_change_the_shared_identity(shared, config):
    _run("--app", "sat", "reset-pgp")
    assert _files(config) == shared


def test_only_the_owner_can_read_the_noise_key_of_the_app(shared, config):
    _run("--app", "sat", "reset-pgp")
    noise_key = config / "sat" / "unnamed-node_noise.key"
    assert noise_key.stat().st_mode & 0o777 == 0o600


def test_a_noise_key_at_an_absolute_path_is_not_copied_over_itself(
        server, shared, config):
    noise_key = config / "unnamed-node_noise.key"
    identity = NodeIdentity()
    identity.noise_key = str(noise_key)
    identity.save()
    _run("--app", "sat", "reset-pgp")
    assert noise_key.read_bytes() == shared[noise_key.name] != b""
    _connect(server, NodeIdentity(app_name="sat"))


def test_an_app_with_its_own_file_keeps_its_own_credentials(shared, config):
    _run("--app", "sat", "set-identity", "--key", "own-key", "--password", PASSWORD,
         "--host", "own.local")
    _run("--app", "sat", "reset-pgp")
    app = NodeIdentity(app_name="sat")
    assert (app.access_key, app.default_master) == ("own-key", "ws://own.local")
    assert app.pinned_noise_keys == {}


@pytest.mark.parametrize("command", [
    ["reset-pgp"], ["set-identity", "--siteid", "attic"],
    ["set-identity", "--siteid", "attic", "--key", KEY]])
def test_a_shared_identity_without_a_noise_key_stops_the_command(
        server, unused, config, command):
    """Each of the two identities would make a Noise key for one access key."""
    result = CliRunner().invoke(hmclient_cmds, ["--app", "sat", *command])
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == 1
    assert "Connect one time first" in result.output
    assert ("hivemind-client --app sat set-identity --key <key> "
            "--password <password> --host <host>") in result.output
    assert len(result.output.splitlines()) == 1
    assert _files(config) == unused
    assert not (config / "sat" / "_identity.json").exists()
    assert not list(config.glob("sat/*.key")) + list(config.glob("sat/*.pem"))

    # the first advice works
    _connect(server, NodeIdentity(app_name="sat"))
    _run("--app", "sat", *command)
    _connect(server, NodeIdentity(app_name="sat"))
    _connect(server, NodeIdentity())


def test_a_change_of_one_field_keeps_the_credentials(server, shared, config):
    _run("--app", "sat", "set-identity", "--siteid", "attic")
    app = NodeIdentity(app_name="sat")
    assert (app.access_key, app.password, app.site_id) == (KEY, PASSWORD, "attic")
    assert app.public_key != NodeIdentity().public_key
    assert app.private_key == str(config / "sat" / "HiveMindComs.pem")
    assert _files(config) == shared
    _connect(server, app)


def test_a_new_access_key_takes_nothing_of_the_shared_identity(unused, config):
    _run("--app", "sat", "set-identity", "--key", "own-key", "--password", PASSWORD)
    app = NodeIdentity(app_name="sat")
    assert (app.access_key, app.default_master, app.site_id) == ("own-key", None, None)
    assert not (config / "sat" / "unnamed-node_noise.key").exists()
