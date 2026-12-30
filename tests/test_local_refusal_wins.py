"""The reason of this client wins over the close text of the server."""
import json
import threading

import pytest
from json_database import JsonStorage
from ovos_utils.fakebus import FakeBus
from websockets.sync.server import serve

from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.noise import (build_prologue, noise_protocol_name,
                                       start_noise_handshake)

PASSWORD = "pinned-horse-battery-staple-92"
PATTERN, SUITE = "XXpsk2", "25519_ChaChaPoly_SHA256"
HELLO = {"pubkey": "server-key", "node_id": "server-node"}
OFFER = {"max_protocol_version": 3, "password": True,
         "noise": {"patterns": [PATTERN], "suites": [SUITE]}}


def test_the_reason_of_the_client_stays_when_the_server_closes_with_1008(tmp_path):
    def server_with_another_key(ws):
        ws.send(json.dumps({"msg_type": "hello", "payload": HELLO}))
        ws.send(json.dumps({"msg_type": "shake", "payload": OFFER}))
        noise = start_noise_handshake(
            initiator=False, pattern=PATTERN, suite=SUITE, password=PASSWORD,
            node_id=HELLO["node_id"], key_path=str(tmp_path / "server.noise"),
            prologue=build_prologue(HELLO, OFFER, noise_protocol_name(PATTERN, SUITE)))
        request = json.loads(ws.recv())["payload"]["noise"]
        noise.read_message(bytes.fromhex(request["msg"]))
        ws.send(json.dumps({"msg_type": "shake", "payload": {
            "noise": {"msg": noise.write_message(b"{}").hex()}}}))
        ws.close(1008, "text of the server")

    server = serve(server_with_another_key, "127.0.0.1", 0)
    port = server.socket.getsockname()[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / "_identity.json")))
    identity.private_key = str(tmp_path / "key.pem")
    identity.create_keys()
    identity.noise_key = str(tmp_path / "client.noise")
    identity.pin_noise_key(f"127.0.0.1:{port}", "ab" * 32)
    client = HiveMessageBusClient(key="k", password=PASSWORD, identity=identity,
                                  host="ws://127.0.0.1", port=port)
    try:
        with pytest.raises(ConnectionRefusedError) as error:
            client.connect(FakeBus(), site_id="s", handshake_max_retries=2)
        assert "does not match the pinned key" in str(error.value)
    finally:
        client.close()
        server.shutdown()
