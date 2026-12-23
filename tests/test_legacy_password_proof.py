"""The legacy handshake completes only with a server that proves the password."""
import threading
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from poorman_handshake import HandShake, PasswordHandShake

from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol

PASSWORD = "correct-horse-battery-staple-92"
OFFER = {"max_protocol_version": 1, "handshake": True, "binarize": False,
         "encodings": ["JSON-HEX"], "ciphers": ["AES-GCM"]}


@pytest.fixture(scope="module")
def keys():
    return {"client": HandShake(), "server": HandShake()}


def _protocol(handshake):
    hm = MagicMock(password=PASSWORD, max_protocol_version=3, crypto_key=None,
                   session_id="sess", handshake_event=threading.Event())
    proto = HiveMindSlaveProtocol(hm=hm, identity=MagicMock(public_key="PUB"))
    proto.handshake = handshake
    proto.internal_protocol = MagicMock(node_id="")
    proto._emit = MagicMock()
    return proto


def _receive(proto, payload):
    proto.handle_handshake(HiveMessage(HiveMessageType.HANDSHAKE, payload))


def _assert_refused(proto, log):
    assert proto.hm.crypto_key is None
    assert not proto.hm.handshake_event.is_set()
    proto.hm.close_connection.assert_called_once()
    assert "same password for its access key" in log.error.call_args[0][0]


@pytest.mark.parametrize("announced", [True, False], ids=["key", "no-key"])
@pytest.mark.parametrize("offer", [None, OFFER, {**OFFER, "password": False}],
                         ids=["no-offer", "absent", "false"])
def test_an_envelope_without_a_password_proof_is_refused(keys, offer, announced):
    proto = _protocol(keys["client"])
    proto.mpubkey = keys["server"].pubkey if announced else ""
    if offer is not None:
        _receive(proto, offer)
    envelope = keys["server"].generate_handshake(keys["client"].pubkey)
    with patch("hivemind_bus_client.protocol.LOG") as log:
        _receive(proto, {"envelope": envelope})
    _assert_refused(proto, log)


async def test_the_async_client_closes_too(keys):
    proto = _protocol(keys["client"])
    proto.hm.close_connection = AsyncMock()
    envelope = keys["server"].generate_handshake(keys["client"].pubkey)
    with patch("hivemind_bus_client.protocol.LOG") as log:
        _receive(proto, {"envelope": envelope})
    _assert_refused(proto, log)


@pytest.mark.parametrize("server_password, completes",
                         [(PASSWORD, True), ("another-staple-battery-horse-41", False)],
                         ids=["same", "other"])
def test_a_password_server_is_accepted_only_with_the_same_password(
        keys, server_password, completes):
    proto = _protocol(keys["client"])
    _receive(proto, {**OFFER, "password": True})
    sent = proto._emit.call_args[0][0].payload
    assert "pubkey" not in sent
    server = PasswordHandShake(server_password)
    envelope = server.generate_handshake()
    server.receive_handshake(sent["envelope"])

    _receive(proto, {"envelope": envelope})
    assert proto.hm.handshake_event.is_set() is completes
    assert proto.hm.crypto_key == (server.secret if completes else None)
