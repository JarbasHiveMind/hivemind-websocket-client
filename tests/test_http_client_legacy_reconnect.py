"""HTTP connect() again with the same protocol object, on a protocol 2 server."""
import json
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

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


def test_a_second_connect_answers_the_offer_after_an_unfinished_handshake(tmp_path):
    identity = NodeIdentity(identity_file=JsonStorage(
        str(tmp_path / "_identity.json"), disable_lock=True))
    identity.private_key = str(tmp_path / "key.pem")
    identity.create_keys()
    with patch.object(HiveMindHTTPClient, "start"):  # the test delivers the frames
        client = HiveMindHTTPClient(key="k", password=PASSWORD, port=5679,
                                    host="http://127.0.0.1", identity=identity)
    client.wait_for_handshake = MagicMock()
    protocol = HiveMindSlaveProtocol(client, identity=identity)
    envelopes = []

    def post(url, data=None, **_):
        if urlparse(url).path == "/send_message":
            frame = json.loads(data["message"])
            if "envelope" in frame.get("payload", {}):
                envelopes.append(frame["payload"]["envelope"])
        return MagicMock(ok=True, json=lambda: {"status": "ok"})

    with patch("hivemind_bus_client.http_client.requests.post", side_effect=post):
        for attempt in (1, 2):
            # the server does not answer the envelope of the first attempt
            client.connect(FakeBus(), protocol=protocol)
            client.on_message(json.dumps(HELLO))
            client.on_message(json.dumps(OFFER))
            assert len(envelopes) == attempt

        server = PasswordHandShake(PASSWORD)
        answer = server.generate_handshake()
        server.receive_handshake(envelopes[-1])
        client.on_message(json.dumps(
            {"msg_type": "shake", "payload": {"envelope": answer}}))

    assert client.handshake_event.is_set()
    assert client.crypto_key == server.secret
