"""The clients accept only HELLO and HANDSHAKE before the session exists.

HIVEMIND-CRYPTO-1 §3.5: before ``Split()`` a peer accepts only those two
types, and after it a peer rejects any message that is not a valid Noise
transport message.
"""
import asyncio
import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch

import pytest
from json_database import JsonStorage
from ovos_bus_client import Message
from ovos_utils.fakebus import FakeBus
from websockets.exceptions import ConnectionClosed
from websockets.sync.server import serve

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import BinaryDataCallbacks, HiveMessageBusClient
from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import (
    HiveMessage,
    HiveMessageType,
    HiveMindBinaryPayloadType,
)
from hivemind_bus_client.noise import NoiseTransportFailed
from hivemind_bus_client.serialization import get_bitstring

LIMIT = 60  # seconds: only a hang or a defect reaches it
CLIENTS = [HiveMessageBusClient, AsyncHiveMessageBusClient, HiveMindHTTPClient]
HELLO = json.dumps({"msg_type": "hello", "payload": {"node_id": "server"}})


def _bus():
    return HiveMessage(HiveMessageType.BUS, Message("speak", {"utterance": "x"}))


def _binary(bin_type):
    return get_bitstring(HiveMessageType.BINARY, b"data", compressed=False,
                         binary_type=bin_type,
                         hivemeta={"lang": "en", "utterance": "x",
                                   "file_name": "f"}).bytes


FRAMES = {
    "bus": _bus().serialize(),
    "bus-binary-frame": get_bitstring(HiveMessageType.BUS, _bus().payload,
                                      compressed=False).bytes,
    "broadcast": HiveMessage(HiveMessageType.BROADCAST, _bus(),
                             target_site_id="s").serialize(),
    "propagate": HiveMessage(HiveMessageType.PROPAGATE, _bus()).serialize(),
    "escalate": HiveMessage(HiveMessageType.ESCALATE, _bus()).serialize(),
    "query": HiveMessage(HiveMessageType.QUERY, _bus()).serialize(),
    "cascade": HiveMessage(HiveMessageType.CASCADE, _bus()).serialize(),
    "shared-bus": HiveMessage(HiveMessageType.SHARED_BUS, _bus().payload).serialize(),
    "intercom": HiveMessage(HiveMessageType.INTERCOM, {"ciphertext": "00"}).serialize(),
    "not-json": "not json",
    "truncated-json": '{"msg_type": "hello", "payload": {',
    "unknown-type": json.dumps({"msg_type": "nonsense", "payload": {}}),
    "no-type": json.dumps({"payload": {}}),
    "hello-without-an-object": json.dumps({"msg_type": "hello", "payload": []}),
    "handshake-without-an-object": json.dumps({"msg_type": "shake", "payload": "x"}),
    "not-a-binary-message": b"\x00",
    "tts": _binary(HiveMindBinaryPayloadType.TTS_AUDIO),
    "file": _binary(HiveMindBinaryPayloadType.FILE),
}


class _Server:
    """Sends HELLO and then ``frames`` on the first connection."""

    def __init__(self, frames):
        self.frames = [HELLO, *frames]
        self.connections = 0
        self.closed = threading.Event()  # the client ended the first one


class _WebsocketServer(_Server):
    scheme = "ws"

    def __init__(self, frames):
        super().__init__(frames)
        self.server = serve(self._handle, "127.0.0.1", 0)
        self.port = self.server.socket.getsockname()[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _handle(self, ws):
        self.connections += 1
        first = self.connections == 1
        try:
            for frame in self.frames if first else [HELLO]:
                ws.send(frame)
            for _ in ws:
                pass
        except ConnectionClosed:
            pass
        if first:
            self.closed.set()

    def stop(self):
        self.server.shutdown()


class _HttpServer(_Server):
    scheme = "http"

    def __init__(self, frames):
        super().__init__(frames)
        server = self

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
                binary = "binary" in self.path
                ready = [f for f in server.frames if isinstance(f, bytes) == binary]
                server.frames = [f for f in server.frames if f not in ready]
                if binary:
                    self._reply({"b64_messages": [base64.b64encode(f).decode()
                                                  for f in ready]})
                else:
                    self._reply({"messages": ready})

            def do_POST(self):
                if "/disconnect" in self.path:
                    server.closed.set()
                self._reply({"status": "ok"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class _Callbacks(BinaryDataCallbacks):
    def __init__(self, seen):
        self.seen = seen

    def handle_receive_tts(self, *args):
        self.seen.append("tts callback")

    def handle_receive_file(self, *args):
        self.seen.append("file callback")


def _identity(tmp_path):
    identity = NodeIdentity(identity_file=JsonStorage(
        str(tmp_path / "_identity.json"), disable_lock=True))
    identity.private_key = str(tmp_path / "key.pem")
    identity.create_keys()
    identity.noise_key = str(tmp_path / "noise.key")
    identity.save()
    return identity


def _listen(client, seen):
    """Record each message that reaches the application."""
    client.on_mycroft("speak", lambda _: seen.append("on_mycroft"))
    for msg_type in HiveMessageType:
        if msg_type not in (HiveMessageType.HELLO, HiveMessageType.HANDSHAKE):
            client.on(msg_type, lambda _, t=msg_type: seen.append(f"on({t})"))


@pytest.fixture(params=CLIENTS, ids=lambda c: c.__name__)
def run(request, tmp_path):
    """run(frames) -> (what reached the application, the server, the client)."""
    stops = []

    def _run(frames):
        client_class = request.param
        server = (_HttpServer if client_class is HiveMindHTTPClient
                  else _WebsocketServer)(frames)
        stops.append(server.stop)
        seen = []
        bus = FakeBus()
        bus.on("speak", lambda _: seen.append("local bus"))
        client = client_class(
            key="k", password="correct-horse-battery-staple-92",
            host=f"{server.scheme}://127.0.0.1", port=server.port,
            identity=_identity(tmp_path), bin_callbacks=_Callbacks(seen))
        _listen(client, seen)

        if client_class is AsyncHiveMessageBusClient:
            loop = asyncio.new_event_loop()
            threading.Thread(target=loop.run_forever, daemon=True).start()
            asyncio.run_coroutine_threadsafe(client.connect(bus, site_id="s"), loop)
            stops.append(lambda: loop.call_soon_threadsafe(loop.stop))
            stops.append(lambda: asyncio.run_coroutine_threadsafe(
                client.close(), loop).result(LIMIT))
        else:
            def connect():
                try:
                    client.connect(bus, site_id="s")
                except Exception:  # noqa: BLE001 - the connection ends
                    pass

            threading.Thread(target=connect, daemon=True).start()
            stops.append(client.shutdown if client_class is HiveMindHTTPClient
                         else client.close)

        deadline = time.monotonic() + LIMIT
        while not server.closed.is_set() and not seen:
            assert time.monotonic() < deadline, "the client kept the connection"
            time.sleep(0.01)
        return seen, server, client

    yield _run
    for stop in reversed(stops):
        stop()


@pytest.mark.parametrize("name", FRAMES)
def test_any_other_frame_ends_the_connection(run, name):
    seen, _, client = run([FRAMES[name]])
    assert seen == []
    assert not client.handshake_event.is_set()


def test_the_refusal_is_logged_once(run):
    logs = []
    # one LOG object serves the three client modules
    with patch("hivemind_bus_client.client.LOG.error",
               side_effect=lambda text, *_: logs.append(text)):
        seen, _, _ = run([FRAMES["bus"]] * 5)
    assert seen == []
    assert len([text for text in logs if "refusing a frame" in text]) == 1


async def test_the_async_client_reads_the_frames_of_the_next_connection(tmp_path):
    """The refusal of one connection does not carry over to the next."""
    server = _WebsocketServer([FRAMES["bus"]])
    client = AsyncHiveMessageBusClient(
        key="k", password="correct-horse-battery-staple-92",
        host="ws://127.0.0.1", port=server.port, identity=_identity(tmp_path))
    hellos = asyncio.Queue()
    client.on(HiveMessageType.HELLO, hellos.put_nowait)
    try:
        for _ in range(2):
            connecting = asyncio.create_task(client.connect(site_id="s"))
            await asyncio.wait_for(hellos.get(), LIMIT)
            # only the first connection carries the refused frame
            assert await asyncio.to_thread(server.closed.wait, LIMIT)
            connecting.cancel()
    finally:
        await client.close()
        server.stop()


# --- after the session -------------------------------------------------------

def _with_session(client_class, seen):
    """A client of each class on an established session."""
    from test_async_client import _bare_client
    from test_client import _make_client
    from test_http_client_noise_transport import _client as _http_client

    client = {HiveMessageBusClient: _make_client,
              AsyncHiveMessageBusClient: _bare_client,
              HiveMindHTTPClient: _http_client}[client_class]()
    client.bin_callbacks = _Callbacks(seen)
    client.handshake_event.set()
    client.noise_transport = MagicMock()
    client.noise_transport.decrypt_frame.side_effect = NoiseTransportFailed("bad")
    client._handle_hive_protocol = lambda message: seen.append(message.msg_type)
    client.closed = False

    def close():
        client.closed = True

    async def close_async():
        close()

    client.close_connection = (close_async if client_class is AsyncHiveMessageBusClient
                               else close)
    return client


@pytest.mark.parametrize("client_class", CLIENTS, ids=lambda c: c.__name__)
@pytest.mark.parametrize("name", FRAMES)
async def test_a_frame_that_is_no_transport_message_is_refused(client_class, name):
    seen = []
    client = _with_session(client_class, seen)
    frame = FRAMES[name]
    client.on_message(frame)
    await asyncio.sleep(0)  # the async client closes in a task
    assert seen == []
    if isinstance(frame, bytes):
        # it had the form of a transport message and did not authenticate
        assert client.closed


@pytest.mark.parametrize("client_class", CLIENTS, ids=lambda c: c.__name__)
@pytest.mark.parametrize("frame", [HELLO, json.dumps({"msg_type": "shake", "payload": {}})],
                         ids=["hello", "handshake"])
async def test_an_unencrypted_handshake_frame_is_refused_after_it(client_class, frame):
    seen = []
    _with_session(client_class, seen).on_message(frame)
    assert seen == []
