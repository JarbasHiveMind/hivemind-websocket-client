"""The legacy handshake completes only with a server that proves the password."""
import asyncio
import threading
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from poorman_handshake import HandShake, PasswordHandShake

from hivemind_bus_client import protocol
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
@pytest.mark.parametrize("offer", [OFFER, {**OFFER, "password": False}],
                         ids=["absent", "false"])
def test_an_envelope_without_a_password_proof_is_refused(keys, offer, announced):
    proto = _protocol(keys["client"])
    proto.mpubkey = keys["server"].pubkey if announced else ""
    _receive(proto, offer)
    envelope = keys["server"].generate_handshake(keys["client"].pubkey)
    with patch("hivemind_bus_client.protocol.LOG") as log:
        _receive(proto, {"envelope": envelope})
    _assert_refused(proto, log)


@pytest.mark.parametrize("password", [None, PASSWORD], ids=["rsa", "password"])
def test_an_envelope_before_the_offer_is_ignored(keys, password):
    proto = _protocol(keys["client"])
    envelope = (PasswordHandShake(password).generate_handshake() if password
                else keys["server"].generate_handshake(keys["client"].pubkey))
    _receive(proto, {"envelope": envelope})
    assert proto.hm.crypto_key is None
    assert not proto.hm.handshake_event.is_set()
    proto.hm.close_connection.assert_not_called()
    assert _offer(proto)  # the handshake of this connection then starts


async def test_the_async_client_closes_too(keys):
    proto = _protocol(keys["client"])
    proto.hm.close_connection = AsyncMock()
    _receive(proto, OFFER)
    envelope = keys["server"].generate_handshake(keys["client"].pubkey)
    with patch("hivemind_bus_client.protocol.LOG") as log:
        _receive(proto, {"envelope": envelope})
    _assert_refused(proto, log)
    await asyncio.sleep(0)  # the close runs as a task
    proto.hm.close_connection.assert_awaited_once()


def test_the_answer_to_an_offer_without_a_password_has_the_public_key(keys):
    proto = _protocol(keys["client"])
    _receive(proto, {**OFFER, "password": False})
    proto.start_handshake()  # the timed retry of the client
    sent = proto._emit.call_args[0][0].payload
    assert sent["pubkey"] == keys["client"].pubkey
    assert "envelope" not in sent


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
    assert proto.hm.close_connection.called is not completes
    assert proto.hm.handshake_event.is_set() is completes
    assert proto.hm.crypto_key == (server.secret if completes else None)


def _offer(proto):
    """Send the password offer and return the envelope of the client."""
    _receive(proto, {**OFFER, "password": True})
    return proto._emit.call_args[0][0].payload["envelope"]


@pytest.fixture(params=[MagicMock, AsyncMock], ids=["sync", "async"])
def new_protocol(request, keys):
    def make():
        proto = _protocol(keys["client"])
        proto.hm.close_connection = request.param()
        return proto
    return make


def _second_offer(proto, new_protocol):
    _offer(proto)
    proto._emit.assert_called_once()  # one handshake for each connection
    return proto


def _timed_retry(proto, new_protocol):
    proto.start_handshake()
    assert proto._emit.call_count == 2
    return proto


def _reset(proto, new_protocol):
    with patch("hivemind_bus_client.protocol.HandShake"):
        proto.reset_connection_state()
    _offer(proto)
    assert proto._emit.call_count == 2  # the new connection answers its offer
    return proto


def _new_protocol(proto, new_protocol):
    proto = new_protocol()
    _offer(proto)
    return proto


@pytest.mark.parametrize("step", [_second_offer, _timed_retry, _reset, _new_protocol])
async def test_the_client_refuses_an_envelope_of_its_own(new_protocol, step):
    proto = new_protocol()
    envelope = _offer(proto)
    proto = step(proto, new_protocol)
    with patch("hivemind_bus_client.protocol.LOG") as log:
        _receive(proto, {"envelope": envelope})
    _assert_refused(proto, log)


def test_the_memory_of_sent_envelopes_has_a_limit():
    with patch.object(protocol, "_sent_ivs", {}) as sent, \
            patch.object(protocol, "_MAX_SENT_IVS", 3):
        for number in range(5):
            protocol._remember_sent_envelope(f"{number:016x}" + "0" * 32)
        assert list(sent) == [f"{number:016x}" for number in (2, 3, 4)]
