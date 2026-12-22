"""The async client pins the server key where forget-server looks.

``hivemind-client forget-server`` removes the pin under host:port. The sync
client pins the server Noise key there, and the async client must do the
same. A pin that an older async client stored under the server node id must
still guard the connection. No handshake removes a pin.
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


def _protocol(identity, client_class=AsyncHiveMessageBusClient) -> HiveMindSlaveProtocol:
    client = client_class(identity=identity)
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


def _forget_server(identity, *args) -> str:
    with patch("hivemind_bus_client.scripts.NodeIdentity",
               return_value=identity):
        result = CliRunner().invoke(forget_server, args)
    assert result.exit_code == 0, result.output
    return result.output


def test_forget_server_removes_the_pin_of_the_async_client(identity):
    proto = _protocol(identity)
    _complete_noise(proto, SERVER_STATIC_KEY)

    assert identity.pinned_noise_keys == {PIN_ID: SERVER_STATIC_KEY}
    assert f"forgot pinned key for {PIN_ID}" in _forget_server(identity)
    assert identity.pinned_noise_keys == {}


def test_a_pin_under_the_node_id_still_guards_the_server(identity):
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)

    proto = _protocol(identity)

    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}
    _complete_noise(proto, "cd" * 32)
    assert proto.hm.noise_transport is None, "a changed server key was accepted"
    assert PIN_ID in proto.hm._auth_rejected
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}


def test_a_matching_noise_key_copies_the_node_id_pin_after_the_handshake(identity):
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)

    proto = _protocol(identity)

    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}
    _complete_noise(proto, SERVER_STATIC_KEY)
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY,
                                          PIN_ID: SERVER_STATIC_KEY}


def test_an_unauthenticated_hello_cannot_move_the_node_id_pin(identity):
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)

    identity.default_master = "ws://other.example"
    rogue = _protocol(identity)
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}
    _complete_noise(rogue, "cd" * 32)
    assert rogue.hm.noise_transport is None
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}

    identity.default_master = "ws://hive.example"
    real = _protocol(identity)
    _complete_noise(real, "cd" * 32)
    assert real.hm.noise_transport is None
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: SERVER_STATIC_KEY}


def test_the_host_port_pin_wins_without_deleting_a_node_id_pin(identity):
    identity.pin_noise_key(PIN_ID, SERVER_STATIC_KEY)
    identity.pin_noise_key(SERVER_NODE_ID, "cd" * 32)

    proto = _protocol(identity)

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


def test_a_forged_node_id_does_not_bypass_the_host_port_pin(identity):
    identity.pin_noise_key(PIN_ID, SERVER_STATIC_KEY)
    proto = _protocol(identity)
    proto.internal_protocol.node_id = "a-node-id-with-no-pin"

    _complete_noise(proto, "cd" * 32)

    assert proto.hm.noise_transport is None
    assert identity.pinned_noise_keys == {PIN_ID: SERVER_STATIC_KEY}


def test_a_verified_endpoint_does_not_delete_another_endpoints_legacy_pin(identity):
    other_pin_id = "other.example:5678"
    identity.pin_noise_key(other_pin_id, SERVER_STATIC_KEY)
    identity.pin_noise_key(SERVER_NODE_ID, "cd" * 32)
    identity.default_master = "ws://other.example"

    proto = _protocol(identity)
    _complete_noise(proto, SERVER_STATIC_KEY)

    assert proto.hm.noise_transport is not None
    assert identity.pinned_noise_keys == {
        other_pin_id: SERVER_STATIC_KEY,
        SERVER_NODE_ID: "cd" * 32,
    }


def test_a_failed_kk_with_a_node_id_pin_retries_once_with_xx(identity):
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)
    proto = _protocol(identity)
    assert proto._kk_candidate_pin() == SERVER_STATIC_KEY

    proto._noise_pattern = "KKpsk0"
    assert proto.kk_attempt_failed()
    proto._note_kk_failure()
    assert proto._kk_candidate_pin() is None


def test_a_node_id_pin_selects_noise_with_a_server_that_offers_only_kk(identity):
    offer = {"max_protocol_version": 3,
             "noise": {"patterns": ["KKpsk0"],
                       "suites": ["25519_ChaChaPoly_SHA256"]}}
    assert not _protocol(identity)._should_use_noise(offer)

    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)
    assert _protocol(identity)._should_use_noise(offer)


def test_the_sync_client_ignores_a_node_id_pin(identity):
    identity.pin_noise_key(SERVER_NODE_ID, "cd" * 32)
    proto = _protocol(identity, HiveMessageBusClient)
    assert proto._kk_candidate_pin() is None

    _complete_noise(proto, SERVER_STATIC_KEY)

    assert proto.hm.noise_transport is not None
    assert identity.pinned_noise_keys == {SERVER_NODE_ID: "cd" * 32,
                                          PIN_ID: SERVER_STATIC_KEY}


def test_the_refusal_names_the_command_that_removes_the_pin(identity):
    identity.pin_noise_key(SERVER_NODE_ID, SERVER_STATIC_KEY)
    proto = _protocol(identity)
    _complete_noise(proto, "cd" * 32)
    assert (f"'hivemind-client forget-server --pinned-key {SERVER_STATIC_KEY}'"
            in proto.hm._auth_rejected)

    identity.pin_noise_key(PIN_ID, SERVER_STATIC_KEY)
    proto = _protocol(identity)
    _complete_noise(proto, "cd" * 32)
    assert "'hivemind-client forget-server'" in proto.hm._auth_rejected
    assert "Another machine may be answering" in proto.hm._auth_rejected


def test_a_wss_master_pins_under_the_bare_host(identity):
    identity.default_master = "wss://hive.example"
    proto = _protocol(identity)
    _complete_noise(proto, SERVER_STATIC_KEY)

    assert identity.pinned_noise_keys == {PIN_ID: SERVER_STATIC_KEY}


def test_the_sync_client_pins_under_host_port(identity):
    client = HiveMessageBusClient(identity=identity)
    proto = HiveMindSlaveProtocol(client, identity=identity, site_id="s")

    assert proto._noise_pin_id == PIN_ID
