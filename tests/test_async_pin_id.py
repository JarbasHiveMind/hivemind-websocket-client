"""The async client pins the server key where forget-server looks.

``hivemind-client forget-server`` removes the pin under host:port. The sync
client pins the server Noise key there, and the async client must do the
same. A pin that an older async client stored under the server node id must
still guard the connection, under the id that forget-server removes.
"""
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner
from json_database import JsonStorage
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol
from hivemind_bus_client.scripts import forget_server

# hivemind-core sends its public key as the node id in HELLO
SERVER_NODE_ID = ("-----BEGIN PUBLIC KEY-----\n"
                  "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf\n"
                  "-----END PUBLIC KEY-----")
SERVER_STATIC_KEY = "ab" * 32
PIN_ID = "hive.example:5678"


@pytest.fixture
def identity(tmp_path):
    identity = NodeIdentity(identity_file=JsonStorage(
        str(tmp_path / "_identity.json"), disable_lock=True))
    identity.access_key = "sat-key"
    identity.password = "pinned-horse-battery-staple-92"
    identity.default_master = "ws://hive.example"
    identity.default_port = 5678
    identity.noise_key = str(tmp_path / "noise.key")
    identity.save()
    return identity


def _async_protocol(identity) -> HiveMindSlaveProtocol:
    client = AsyncHiveMessageBusClient(identity=identity)
    proto = HiveMindSlaveProtocol(client, identity=identity, site_id="s")
    # the RSA handshake reads a key file that this identity has no need for
    with patch("hivemind_bus_client.protocol.HandShake"):
        proto.bind(FakeBus())
    proto._emit = MagicMock()
    proto.handle_hello(HiveMessage(HiveMessageType.HELLO,
                                   {"pubkey": SERVER_NODE_ID,
                                    "node_id": SERVER_NODE_ID}))
    return proto


def _complete_noise(proto: HiveMindSlaveProtocol, server_key: str) -> None:
    """Deliver Noise message 2 from a server with this static key."""
    proto.noise_handshake = MagicMock(handshake_finished=True)
    proto.noise_handshake.read_message.return_value = b""
    proto._noise_pattern = "XXpsk2"
    # a refused key closes the socket; this test has no socket to close
    proto.hm.close_connection = MagicMock()
    message = HiveMessage(HiveMessageType.HANDSHAKE,
                          {"noise": {"msg": (b"x" * 16).hex()}})
    with patch("hivemind_bus_client.protocol.NoiseTransport") as transport:
        transport.return_value.remote_static_key = server_key
        proto.receive_noise_handshake(message)


def _forget_server(identity) -> str:
    with patch("hivemind_bus_client.scripts.NodeIdentity",
               return_value=identity):
        result = CliRunner().invoke(forget_server, [])
    assert result.exit_code == 0, result.output
    return result.output


def test_forget_server_removes_the_pin_of_the_async_client(identity):
    proto = _async_protocol(identity)
    _complete_noise(proto, SERVER_STATIC_KEY)

    assert identity.pinned_noise_keys == {PIN_ID: SERVER_STATIC_KEY}
    assert f"forgot pinned key for {PIN_ID}" in _forget_server(identity)
    assert identity.pinned_noise_keys == {}


def test_a_pin_under_the_node_id_still_guards_the_server(identity):
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)

    proto = _async_protocol(identity)

    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}
    _complete_noise(proto, "cd" * 32)
    assert proto.hm.noise_transport is None, "a changed server key was accepted"
    assert PIN_ID in proto.hm._auth_rejected
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}


def test_a_matching_noise_key_moves_the_node_id_pin_after_the_handshake(identity):
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)

    proto = _async_protocol(identity)

    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}
    _complete_noise(proto, SERVER_STATIC_KEY)
    assert identity.pinned_noise_keys == {PIN_ID: SERVER_STATIC_KEY}


def test_an_unauthenticated_hello_cannot_move_the_node_id_pin(identity):
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)

    identity.default_master = "ws://other.example"
    rogue = _async_protocol(identity)
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}
    _complete_noise(rogue, "cd" * 32)
    assert rogue.hm.noise_transport is None
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}

    identity.default_master = "ws://hive.example"
    real = _async_protocol(identity)
    _complete_noise(real, "cd" * 32)
    assert real.hm.noise_transport is None
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}


def test_the_host_port_pin_wins_without_deleting_a_node_id_pin(identity):
    identity.pin_noise_key(PIN_ID, SERVER_STATIC_KEY)
    identity.pin_noise_key(SERVER_NODE_ID, "cd" * 32)

    proto = _async_protocol(identity)

    assert identity.pinned_noise_keys == {
        PIN_ID: SERVER_STATIC_KEY,
        SERVER_NODE_ID: "cd" * 32,
    }
    _complete_noise(proto, SERVER_STATIC_KEY)
    assert proto.hm.noise_transport is not None
    assert identity.pinned_noise_keys == {
        PIN_ID: SERVER_STATIC_KEY,
        SERVER_NODE_ID: "cd" * 32,
    }
    _forget_server(identity)
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: "cd" * 32}


def test_a_verified_matching_legacy_pin_is_removed_when_a_host_pin_exists(identity):
    identity.pin_noise_key(PIN_ID, SERVER_STATIC_KEY)
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)

    proto = _async_protocol(identity)
    _complete_noise(proto, SERVER_STATIC_KEY)

    assert identity.pinned_noise_keys == {PIN_ID: SERVER_STATIC_KEY}
    _forget_server(identity)
    assert identity.pinned_noise_keys == {}


def test_a_verified_endpoint_does_not_delete_another_endpoints_legacy_pin(identity):
    other_pin_id = "other.example:5678"
    identity.pin_noise_key(other_pin_id, SERVER_STATIC_KEY)
    identity.pin_noise_key(SERVER_NODE_ID, "cd" * 32)
    identity.default_master = "ws://other.example"

    proto = _async_protocol(identity)
    _complete_noise(proto, SERVER_STATIC_KEY)

    assert proto.hm.noise_transport is not None
    assert identity.pinned_noise_keys == {
        other_pin_id: SERVER_STATIC_KEY,
        SERVER_NODE_ID: "cd" * 32,
    }


def test_the_kk_candidate_reads_a_legacy_node_id_pin(identity):
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)
    proto = _async_protocol(identity)

    # Recreate the legacy on-disk state after HELLO: only the node_id pin exists.
    identity.forget_noise_key(PIN_ID)
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)

    assert proto._kk_candidate_pin() == SERVER_STATIC_KEY


def test_a_wss_master_pins_under_the_bare_host(identity):
    identity.default_master = "wss://hive.example"
    proto = _async_protocol(identity)
    _complete_noise(proto, SERVER_STATIC_KEY)

    assert identity.pinned_noise_keys == {PIN_ID: SERVER_STATIC_KEY}


def test_the_sync_client_pins_under_host_port(identity):
    client = HiveMessageBusClient(identity=identity)
    proto = HiveMindSlaveProtocol(client, identity=identity, site_id="s")

    assert proto._noise_pin_id == PIN_ID
