"""A client that holds a pin sends no legacy handshake.

HIVEMIND-CRYPTO-1 §3.5: on every handshake after the first one, the static key
of the server must match the pinned key. The legacy handshake has no such key.
"""
import asyncio
import json
import re
import threading
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs

import pytest
from click.testing import CliRunner
from json_database import JsonStorage
from ovos_utils.fakebus import FakeBus
from websockets.exceptions import ConnectionClosed
from websockets.sync.server import serve

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol
from hivemind_bus_client.scripts import hmclient_cmds

PASSWORD = "pinned-horse-battery-staple-92"
PIN = "ab" * 32
NODE_ID = "server-node"
SUITES = ["25519_ChaChaPoly_SHA256"]
OFFERS = {
    "protocol-2": {"max_protocol_version": 2},
    "protocol-3-without-noise": {"max_protocol_version": 3},
    "protocol-3-empty-noise": {"max_protocol_version": 3,
                               "noise": {"patterns": [], "suites": []}},
}
CLIENTS = {"sync": HiveMessageBusClient, "async": AsyncHiveMessageBusClient,
           "http": HiveMindHTTPClient}

all_offers = pytest.mark.parametrize("offer", OFFERS.values(), ids=OFFERS)
all_clients = pytest.mark.parametrize("client_class", CLIENTS.values(), ids=CLIENTS)
password_flag = pytest.mark.parametrize("password", [True, False],
                                        ids=["password", "no-password"])


def _frames(offer):
    """The cleartext HELLO and HANDSHAKE of a server."""
    return [json.dumps({"msg_type": "hello", "payload": {
                "pubkey": "server-key", "node_id": NODE_ID}}),
            json.dumps({"msg_type": "shake", "payload": offer})]


class _WebsocketServer:
    scheme = "ws"

    def __init__(self, offer):
        self.received = []

        def handle(ws):
            try:
                for frame in _frames(offer):
                    ws.send(frame)
                for raw in ws:
                    self.received.append(json.loads(raw))
            except ConnectionClosed:
                pass

        self.server = serve(handle, "127.0.0.1", 0)
        self.port = self.server.socket.getsockname()[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()


class _HttpServer:
    scheme = "http"

    def __init__(self, offer):
        self.received = received = []
        queue = []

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
                ready = []
                if "binary" not in self.path:
                    ready, queue[:] = queue[:], []
                self._reply({"messages": ready, "b64_messages": []})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if "/connect" in self.path:
                    queue.extend(_frames(offer))
                elif "/send_message" in self.path:
                    received.append(json.loads(parse_qs(body.decode())["message"][0]))
                self._reply({"status": "ok"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def identity(tmp_path):
    identity = NodeIdentity(identity_file=JsonStorage(
        str(tmp_path / "_identity.json"), disable_lock=True))
    identity.private_key = str(tmp_path / "key.pem")
    identity.create_keys()
    identity.noise_key = str(tmp_path / "noise.key")
    identity.save()
    return identity


def _connect(client_class, identity, offer, pinned):
    """Connect to a server with this offer: its received frames and the error."""
    server = (_HttpServer if client_class is HiveMindHTTPClient
              else _WebsocketServer)(offer)
    if pinned:
        # the HTTP client pins under the node_id
        identity.pin_noise_key(NODE_ID if client_class is HiveMindHTTPClient
                               else f"127.0.0.1:{server.port}", PIN)
    client = client_class(key="k", password=PASSWORD, identity=identity,
                          host=f"{server.scheme}://127.0.0.1", port=server.port)
    # the timed retry also sends a frame: do not wait 5 s for it
    client.wait_for_handshake = partial(client.wait_for_handshake, timeout=0.5)
    connect = partial(client.connect, FakeBus(), site_id="s", handshake_max_retries=2)

    async def connect_and_close():
        try:
            await asyncio.wait_for(connect(), 30)
        finally:
            await client.close()

    error = None
    try:
        if client_class is AsyncHiveMessageBusClient:
            asyncio.run(connect_and_close())
        else:
            connect()
    except Exception as e:
        error = e
    finally:
        if client_class is HiveMessageBusClient:
            client.close()
        elif client_class is HiveMindHTTPClient:
            client.shutdown()
        server.stop()
    return server.received, error


@all_clients
@all_offers
@password_flag
def test_a_client_with_a_pin_sends_no_frame(client_class, offer, password, identity):
    received, error = _connect(client_class, identity,
                               {**offer, "handshake": True, "password": password},
                               pinned=True)
    assert received == []
    assert isinstance(error, ConnectionRefusedError)


@all_clients
def test_a_client_without_a_pin_still_starts_the_legacy_handshake(client_class, identity):
    received, _ = _connect(client_class, identity,
                           {"max_protocol_version": 2, "handshake": True,
                            "password": True}, pinned=False)
    assert "envelope" in received[0]["payload"]


def _protocol(identity, client_class=HiveMessageBusClient, **kwargs):
    identity.access_key = "k"
    identity.password = PASSWORD
    identity.default_master = "ws://hive.example"
    identity.default_port = 5678
    client = client_class(identity=identity, **kwargs)
    proto = HiveMindSlaveProtocol(client, identity=identity, site_id="s")
    proto.bind(FakeBus())
    proto._emit = MagicMock()
    client.close_connection = MagicMock()
    proto.handle_hello(HiveMessage(HiveMessageType.HELLO, {
        "pubkey": "server-key", "node_id": NODE_ID}))
    return proto


def _offer(proto, offer):
    proto.handle_handshake(HiveMessage(HiveMessageType.HANDSHAKE, offer))


@pytest.mark.parametrize("password, flag", [(PASSWORD, False), ("sat123", True)],
                         ids=["no-password-flag", "weak-password"])
def test_the_offer_itself_gives_the_reason(password, flag, identity):
    """Not the timed retry, and not a reason that blames the password."""
    identity.pin_noise_key("hive.example:5678", PIN)
    proto = _protocol(identity)
    proto.hm._password = password
    _offer(proto, {"max_protocol_version": 2, "password": flag})
    proto._emit.assert_not_called()
    assert "pinned key" in (proto.hm._auth_rejected or "")


@all_offers
@password_flag
def test_the_timed_retry_sends_no_frame(offer, password, identity):
    identity.pin_noise_key("hive.example:5678", PIN)
    proto = _protocol(identity)
    proto._server_handshake_payload = {**offer, "password": password}
    proto.start_handshake()
    proto._emit.assert_not_called()
    proto.hm.close_connection.assert_called()


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#362")
def test_a_kk_only_offer_after_a_failed_kk_sends_no_legacy_frame(identity):
    identity.pin_noise_key("hive.example:5678", PIN)
    proto = _protocol(identity)
    proto._xx_retry_pin_id = "hive.example:5678"  # KKpsk0 failed before
    with patch("hivemind_bus_client.protocol.derived_psk", return_value=None), \
            patch("hivemind_bus_client.protocol.derive_psk_once") as derive:
        _offer(proto, {"max_protocol_version": 3, "password": True,
                       "noise": {"patterns": ["KKpsk0"], "suites": SUITES}})
    proto._emit.assert_not_called()
    proto.hm.close_connection.assert_called()
    # a refusal on the key thread makes close() of the sync client wait for a
    # worker that waits for the lock of that thread
    derive.assert_not_called()


@pytest.mark.parametrize("pin_id", [NODE_ID, "unknown"])
def test_an_old_pin_of_the_async_client_counts(identity, pin_id):
    identity.pin_noise_key(pin_id, PIN)
    proto = _protocol(identity, AsyncHiveMessageBusClient)
    if pin_id == "unknown":
        proto.internal_protocol.node_id = ""
    _offer(proto, {"max_protocol_version": 2, "password": True})
    proto._emit.assert_not_called()


def test_an_offer_without_noise_does_not_disturb_a_noise_handshake(identity):
    """No pin here: the first XXpsk2 handshake is in progress."""
    proto = _protocol(identity)
    _offer(proto, {"max_protocol_version": 3, "password": True,
                   "noise": {"patterns": ["XXpsk2"], "suites": SUITES}})
    proto._emit.assert_called_once()  # Noise message 1
    handshake = proto.noise_handshake
    _offer(proto, {"max_protocol_version": 2, "password": True})
    proto._emit.assert_called_once()
    assert proto.noise_handshake is handshake is not None
    proto.hm.close_connection.assert_not_called()


@pytest.mark.parametrize("client_class, pin_id", [
    (HiveMessageBusClient, "hive.example:5678"),
    (AsyncHiveMessageBusClient, "hive.example:5678"),
    (AsyncHiveMessageBusClient, NODE_ID)], ids=["sync", "async", "async-node-id"])
def test_the_command_in_the_refusal_removes_the_pin(tmp_path, monkeypatch,
                                                    client_class, pin_id):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    identity = NodeIdentity(app_name="docs-sat")
    identity.pin_noise_key(pin_id, PIN)
    proto = _protocol(identity, client_class)
    identity.save()
    _offer(proto, {"max_protocol_version": 2, "password": True})
    reason = proto.hm._auth_rejected or ""
    command = re.search(r"'hivemind-client (.+?)'", reason)
    assert command, reason

    CliRunner().invoke(hmclient_cmds, command.group(1).split())
    assert NodeIdentity(app_name="docs-sat").pinned_noise_keys == {}


def test_the_refusal_names_a_client_setting_that_prevents_noise(identity):
    identity.pin_noise_key("hive.example:5678", PIN)
    proto = _protocol(identity, max_protocol_version=2)
    with patch("hivemind_bus_client.protocol.LOG"):
        _offer(proto, {"max_protocol_version": 3, "password": True,
                       "noise": {"patterns": ["XXpsk2"], "suites": SUITES}})
    proto._emit.assert_not_called()
    assert "max_protocol_version" in proto.hm._auth_rejected
