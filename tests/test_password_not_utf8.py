"""A password that is not valid UTF-8 is refused, and no error or log holds it.

Python keeps an invalid byte of a command line or an environment variable as a
surrogate. The error that Python raises when it encodes such a text holds the
whole text.
"""
import traceback
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from json_database import JsonStorage

from hivemind_bus_client import scripts
from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.exceptions import InvalidPassword
from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.noise import derive_psk, start_noise_handshake
from hivemind_bus_client.protocol import HiveMindSlaveProtocol

SECRET = "correct horse"
PASSWORD = SECRET + " \udcff battery staple"
GOOD = "correct-horse-battery-staple-92 \u00e7\U0001f41d"
CLIENTS = pytest.mark.parametrize(
    "client_class",
    [HiveMessageBusClient, AsyncHiveMessageBusClient, HiveMindHTTPClient])


@pytest.fixture
def identity(tmp_path):
    identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / "id.json")))
    identity.access_key = "k"
    identity.default_master = "ws://127.0.0.1"
    return identity


def _assert_refused(call):
    """``call`` names the problem and holds no part of the password."""
    with pytest.raises(InvalidPassword) as caught:
        call()
    error = caught.value
    assert "not valid UTF-8" in str(error)
    assert SECRET not in repr(error)
    # a traceback, or a tool that reads the chain, shows no other error
    assert error.__cause__ is None and error.__context__ is None
    assert SECRET not in "".join(traceback.format_exception(error))


@CLIENTS
def test_a_client_refuses_the_password_before_it_connects(client_class, identity):
    _assert_refused(lambda: client_class(password=PASSWORD, identity=identity))


@CLIENTS
def test_a_client_refuses_a_stored_password(client_class, identity):
    identity.IDENTITY_FILE["password"] = PASSWORD
    _assert_refused(lambda: client_class(identity=identity))


@CLIENTS
def test_a_client_refuses_a_new_password(client_class, identity):
    client = client_class(password=GOOD, identity=identity)
    _assert_refused(lambda: setattr(client, "password", PASSWORD))
    assert client.password == GOOD


def test_the_identity_refuses_the_password(identity):
    identity.password = GOOD
    _assert_refused(lambda: setattr(identity, "password", PASSWORD))
    assert identity.password == GOOD


def test_the_noise_handshake_refuses_the_password():
    _assert_refused(lambda: start_noise_handshake(
        initiator=True, pattern="XXpsk2", suite="25519_ChaChaPoly_BLAKE2s",
        password=PASSWORD, node_id="node", prologue=b""))


def test_the_legacy_handshake_refuses_the_password(identity):
    client = HiveMessageBusClient(password=GOOD, identity=identity)
    client._password = PASSWORD
    proto = HiveMindSlaveProtocol(client, identity=identity)
    offer = HiveMessage(HiveMessageType.HANDSHAKE, {"password": True})
    _assert_refused(lambda: proto.handle_handshake(offer))


def test_set_identity_stores_nothing(identity):
    identity.password = GOOD
    identity.save()
    with patch.object(scripts, "NodeIdentity", return_value=identity), \
            patch.object(scripts, "clear_cached_psks") as clear:
        result = CliRunner().invoke(
            scripts.hmclient_cmds, ["set-identity", "--password", PASSWORD])
    assert result.exit_code == 1
    assert isinstance(result.exception, SystemExit)  # no traceback
    assert "not valid UTF-8" in result.output
    assert SECRET not in result.output
    clear.assert_not_called()
    identity.reload()
    assert identity.password == GOOD


@pytest.mark.parametrize("option, hint", [
    ([], ""), (["--app", "my sat"], "--app 'my sat' "), (["--shared"], "--shared ")],
    ids=["no-option", "app", "shared"])
@pytest.mark.parametrize("command", [
    ["test-identity"], ["set-identity", "--siteid", "s"], ["terminal"],
    ["send-mycroft", "--msg", "speak", "--payload", "{}"],
    ["escalate", "--msg", "speak", "--payload", "{}"],
    ["propagate", "--msg", "speak", "--payload", "{}"], ["ping"]],
    ids=lambda command: command[0])
def test_a_command_with_a_bad_stored_password_says_what_to_do(command, option, hint, identity):
    identity.IDENTITY_FILE["password"] = PASSWORD
    with patch.object(scripts, "NodeIdentity", return_value=identity):
        result = CliRunner().invoke(scripts.hmclient_cmds, option + command)
    assert isinstance(result.exception, SystemExit)  # no traceback
    assert f'"hivemind-client {hint}set-identity --password"' in result.output
    assert SECRET not in result.output


def test_a_bad_stored_password_can_be_replaced(identity):
    identity.IDENTITY_FILE["password"] = PASSWORD
    identity.public_key = "pub"
    with patch.object(scripts, "NodeIdentity", return_value=identity), \
            patch.object(scripts, "clear_cached_psks"):
        result = CliRunner().invoke(
            scripts.hmclient_cmds, ["set-identity", "--password", GOOD])
    assert result.exit_code == 0, result.output
    identity.reload()
    assert identity.password == GOOD


def test_on_error_does_not_log_the_text_of_an_encoding_error():
    with pytest.raises(UnicodeEncodeError) as caught:
        derive_psk(PASSWORD, "node")
    client = HiveMessageBusClient.__new__(HiveMessageBusClient)
    with patch.object(client, "_clear_connection_state"), \
            patch.object(client, "emitter", create=True), \
            patch.object(client, "client", create=True), \
            patch("hivemind_bus_client.client.LOG") as log:
        client.on_error(None, caught.value)
    logged = "\n".join(c.args[0] % c.args[1:] for c in log.warning.call_args_list)
    assert "UnicodeEncodeError" in logged
    assert SECRET not in logged
