"""HTTP connect() on a protocol 2 server that has traffic of an earlier connection."""
import json
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

import pytest
import requests
from json_database import JsonStorage
from ovos_utils.fakebus import FakeBus
from poorman_handshake import PasswordHandShake

from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.protocol import HiveMindSlaveProtocol

PASSWORD = "correct-horse-battery-staple-92"
HELLO = {"msg_type": "hello", "payload": {"node_id": "server"}}
OFFER = {"msg_type": "shake", "payload": {
    "handshake": True, "password": True, "max_protocol_version": 2,
    "encodings": ["JSON-HEX"], "ciphers": ["AES-GCM"]}}


@pytest.fixture
def client(tmp_path):
    """A client whose frames the test delivers, with the requests and envelopes that it sent."""
    identity = NodeIdentity(identity_file=JsonStorage(
        str(tmp_path / "_identity.json"), disable_lock=True))
    identity.private_key = str(tmp_path / "key.pem")
    identity.create_keys()
    with patch.object(HiveMindHTTPClient, "start"):
        client = HiveMindHTTPClient(key="k", password=PASSWORD, port=5679,
                                    host="http://127.0.0.1", identity=identity)
    client.wait_for_handshake = MagicMock()
    client.envelopes = []
    client.requests = []
    client.network_lost = False

    def post(url, data=None, **_):
        client.requests.append(urlparse(url).path)
        if urlparse(url).path == "/send_message":
            if client.network_lost:
                raise requests.ConnectionError("network lost")
            frame = json.loads(data["message"])
            if "envelope" in frame.get("payload", {}):
                client.envelopes.append(frame["payload"]["envelope"])
        return MagicMock(ok=True, json=lambda: {"status": "ok"})

    with patch("hivemind_bus_client.http_client.requests.post", side_effect=post):
        yield client


def _receive(client, *frames):
    for frame in frames:
        client.on_message(json.dumps(frame))


def _envelope(server):
    return {"msg_type": "shake", "payload": {"envelope": server.generate_handshake()}}


def _assert_the_handshake_completes(client):
    server = PasswordHandShake(PASSWORD)
    answer = _envelope(server)
    server.receive_handshake(client.envelopes[-1])
    _receive(client, answer)
    assert client.handshake_event.is_set()
    assert client.crypto_key == server.secret


def test_a_second_connect_answers_the_offer_after_an_unfinished_handshake(client):
    protocol = HiveMindSlaveProtocol(client, identity=client.identity)
    for attempt in (1, 2):
        # the server does not answer the envelope of the first attempt
        client.connect(FakeBus(), protocol=protocol)
        _receive(client, HELLO, OFFER)
        assert len(client.envelopes) == attempt
    _assert_the_handshake_completes(client)


def test_an_envelope_for_an_earlier_client_does_not_end_the_connection(client):
    client.connect(FakeBus())
    # the queue of the server: the answer to the earlier client is first
    _receive(client, _envelope(PasswordHandShake(PASSWORD)))
    assert client.crypto_key is None
    assert not client.handshake_event.is_set()
    assert client.connected.is_set()
    _receive(client, HELLO, OFFER)
    _assert_the_handshake_completes(client)


def test_a_connect_that_times_out_ends_the_session_on_the_server(client):
    del client.wait_for_handshake
    with patch.object(client.handshake_event, "wait"), \
            pytest.raises(ConnectionRefusedError, match="timed out"):
        client.connect(FakeBus(), handshake_max_retries=0)  # no frame arrives
    assert client.requests[-1] == "/disconnect"
    assert not client.connected.is_set()


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#396")
def test_a_retry_that_cannot_be_sent_ends_the_session_on_the_server(client):
    del client.wait_for_handshake

    def offer_then_lose_the_network(timeout):
        _receive(client, HELLO, OFFER)
        client.network_lost = True

    with patch.object(client.handshake_event, "wait",
                      side_effect=offer_then_lose_the_network), \
            pytest.raises(requests.ConnectionError, match="network lost"):
        client.connect(FakeBus(), handshake_max_retries=1)
    assert len(client.envelopes) == 1  # the answer to the offer, not the retry
    assert client.requests[-1] == "/disconnect"
    assert not client.connected.is_set()
