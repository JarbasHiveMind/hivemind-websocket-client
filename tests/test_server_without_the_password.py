"""A client with a password gets no session from a server that does not know it.

HIVEMIND-CRYPTO-1 §3: there is no alternative key derivation. The server in
these tests has an RSA key of its own, which it announces in its HELLO.
"""
import asyncio
import json
import threading
from contextlib import suppress
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest
from json_database import JsonStorage
from ovos_utils.fakebus import FakeBus
from poorman_handshake import HandShake
from websockets.exceptions import ConnectionClosed
from websockets.sync.server import serve

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.encryption import decrypt_from_json
from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity

LIMIT = 30  # seconds: only a hang or a defect reaches it
OFFERS = {
    "protocol-2": {"max_protocol_version": 2},
    "protocol-3-without-noise": {"max_protocol_version": 3},
}


def _handshake(payload):
    return json.dumps({"msg_type": "shake", "payload": payload})


class _Server:
    """Offers no password and answers an RSA public key with an RSA envelope."""

    def __init__(self, offer):
        self.rsa = HandShake()
        self.key = None
        self.decrypted = []
        self.done = threading.Event()  # the client left, or it has a session
        self.greeting = [
            json.dumps({"msg_type": "hello", "payload": {
                "pubkey": self.rsa.pubkey, "node_id": "server"}}),
            _handshake({"handshake": True, "password": False, **offer})]

    def answer(self, raw):
        frame = json.loads(raw)
        if "ciphertext" in frame:
            self.decrypted.append(decrypt_from_json(
                self.key, frame, encoding="JSON-HEX", cipher="AES-GCM"))
            self.done.set()
        elif "pubkey" in frame["payload"] and self.key is None:
            self.rsa.load_public(frame["payload"]["pubkey"])
            envelope = self.rsa.generate_handshake()
            self.key = self.rsa.secret
            return [_handshake({"envelope": envelope, "encoding": "JSON-HEX",
                                "cipher": "AES-GCM"})]
        return []


class _WebsocketServer(_Server):
    scheme = "ws"

    def __init__(self, offer):
        super().__init__(offer)
        self.server = serve(self._handle, "127.0.0.1", 0)
        self.port = self.server.socket.getsockname()[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _handle(self, ws):
        try:
            for frame in self.greeting:
                ws.send(frame)
            for raw in ws:
                for frame in self.answer(raw):
                    ws.send(frame)
        except ConnectionClosed:
            pass
        self.done.set()

    def stop(self):
        self.server.shutdown()


class _HttpServer(_Server):
    scheme = "http"

    def __init__(self, offer):
        super().__init__(offer)
        server, queue = self, []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def _reply(self, body):
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if "binary" in self.path:
                    self._reply({"b64_messages": []})
                    return
                ready, queue[:] = queue[:], []
                self._reply({"messages": ready})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if "/connect" in self.path:
                    queue.extend(server.greeting)
                elif "/send_message" in self.path:
                    queue.extend(server.answer(parse_qs(body.decode())["message"][0]))
                elif "/disconnect" in self.path:
                    server.done.set()
                self._reply({"status": "ok"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def _identity(tmp_path):
    identity = NodeIdentity(identity_file=JsonStorage(
        str(tmp_path / "_identity.json"), disable_lock=True))
    identity.private_key = str(tmp_path / "key.pem")
    identity.create_keys()
    identity.noise_key = str(tmp_path / "noise.key")
    identity.save()
    return identity


@pytest.mark.parametrize("pinned", [False, True], ids=["no-pin", "pin"])
@pytest.mark.parametrize("offer", OFFERS)
@pytest.mark.parametrize("client_class, server_class", [
    (HiveMessageBusClient, _WebsocketServer),
    (AsyncHiveMessageBusClient, _WebsocketServer),
    (HiveMindHTTPClient, _HttpServer)], ids=["sync", "async", "http"])
def test_a_server_without_the_password_gets_no_session(
        client_class, server_class, offer, pinned, tmp_path):
    server = server_class(OFFERS[offer])
    identity = _identity(tmp_path)
    if pinned:
        identity.pin_noise_key(f"127.0.0.1:{server.port}", "ab" * 32)
    client = client_class(key="k", password="correct-horse-battery-staple-92",
                          host=f"{server.scheme}://127.0.0.1", port=server.port,
                          identity=identity)
    # the timed retry sends the RSA public key: do not wait 5 s for it
    client.wait_for_handshake = partial(client.wait_for_handshake, timeout=0.2)

    def connect():
        with suppress(Exception):  # a refused connection ends in an error
            # by default, HTTP stops after 5 retries and sync never stops
            connecting = client.connect(FakeBus(), site_id="s",
                                        handshake_max_retries=LIMIT * 5)
            if client_class is AsyncHiveMessageBusClient:
                asyncio.run(asyncio.wait_for(connecting, LIMIT))

    threading.Thread(target=connect, daemon=True).start()
    try:
        assert server.done.wait(LIMIT), "the client kept the connection"
        assert server.key, "the client left before the server answered"
        assert server.decrypted == []
        assert not client.crypto_key
        assert not client.handshake_event.is_set()
    finally:
        if client_class is HiveMessageBusClient:
            client.close()
        elif client_class is HiveMindHTTPClient:
            client.shutdown()
        server.stop()
