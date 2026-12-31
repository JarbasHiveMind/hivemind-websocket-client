"""The command in a refusal removes the pin of the server that was refused."""
import re
import shlex
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol
from hivemind_bus_client.scripts import hmclient_cmds

APP = "docs-sat"
PIN = "ab" * 32
OTHER_PIN = "cd" * 32


def _changed_key(proto):
    """The server completes a Noise handshake with a key that is not the pin."""
    proto.noise_handshake = MagicMock(handshake_finished=True)
    proto.noise_handshake.read_message.return_value = b""
    with patch("hivemind_bus_client.protocol.NoiseTransport") as transport:
        transport.return_value.remote_static_key = "ef" * 32
        proto.receive_noise_handshake({"noise": {"msg": "00"}})


def _no_noise(proto):
    """The server offers only protocol 2."""
    proto.handle_handshake(HiveMessage(HiveMessageType.HANDSHAKE, {
        "max_protocol_version": 2, "password": True}))


def _refuse(client_class, refusal, default_master, default_port, host, port,
            stored_master=None):
    """Refuse the server at host:port: the command, and the pins it leaves.

    ``stored_master`` goes into the identity file while the client runs.
    """
    identity = NodeIdentity(app_name=APP)
    identity.default_master = default_master
    identity.default_port = default_port
    identity.pin_noise_key("hive.example:5678", OTHER_PIN)
    client = client_class(key="k", password="pinned-horse-battery-staple-92",
                          host=host, port=port, identity=identity)
    proto = HiveMindSlaveProtocol(client, identity=identity, site_id="s")
    identity.pin_noise_key(proto._noise_pin_id, PIN)
    with patch("hivemind_bus_client.protocol.HandShake"):
        proto.bind(FakeBus())
    proto._emit = MagicMock()
    client.close_connection = MagicMock()
    refusal(proto)

    if stored_master:
        stored = NodeIdentity(app_name=APP)
        stored.default_master = stored_master
        stored.save()
    command = re.search(r"'hivemind-client (.+)' only if", client._auth_rejected).group(1)
    CliRunner().invoke(hmclient_cmds, shlex.split(command))
    return command, NodeIdentity(app_name=APP).pinned_noise_keys


@pytest.fixture(autouse=True)
def config_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))


both_clients = pytest.mark.parametrize(
    "client_class", [HiveMessageBusClient, AsyncHiveMessageBusClient],
    ids=["sync", "async"])
both_refusals = pytest.mark.parametrize("refusal", [_changed_key, _no_noise])


@both_clients
@both_refusals
@pytest.mark.parametrize("default_master, default_port, host, port", [
    ("ws://hive.example", 5678, "wss://other.example", 5678),
    ("ws://hive.example", 5678, "ws://hive.example", 5679),
    (None, None, "ws://other.example", 5678)],
    ids=["other-host", "other-port", "no-default"])
def test_the_command_leaves_the_pin_of_another_server(
        client_class, refusal, default_master, default_port, host, port):
    command, pins = _refuse(client_class, refusal, default_master, default_port,
                            host, port)
    assert pins == {"hive.example:5678": OTHER_PIN}, command


@both_clients
@both_refusals
def test_the_command_has_no_address_for_the_server_of_the_identity(
        client_class, refusal):
    command, pins = _refuse(client_class, refusal, "ws://hive.example", None,
                            "hive.example", 5678)
    assert command == f"--app {APP} forget-server"
    assert pins == {}


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#357")
@both_clients
@both_refusals
def test_a_new_address_in_the_identity_file_keeps_its_pin(client_class, refusal):
    """``set-identity --host`` can change the file while the client runs."""
    command, pins = _refuse(client_class, refusal, "ws://old.example", 5678,
                            "ws://old.example", 5678,
                            stored_master="ws://hive.example")
    assert pins == {"hive.example:5678": OTHER_PIN}, command


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#357")
@both_clients
@both_refusals
def test_a_shell_does_not_change_the_address_in_the_command(client_class, refusal):
    """Without quotes, a shell reads [::1] as a file name pattern."""
    command, pins = _refuse(client_class, refusal, "ws://hive.example", 5678,
                            "ws://[::1]", 5678)
    assert "--host '[::1]' --port 5678" in command
    assert pins == {"hive.example:5678": OTHER_PIN}
