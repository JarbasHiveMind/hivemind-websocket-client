"""No client sends an application message before the handshake completes.

HIVEMIND-CRYPTO-1 §3: a node completes the handshake before it exchanges any
application message. The master here records each frame as it came off the
wire, and answers Noise message 1 only when a test tells it to.
"""
import asyncio
import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
from json_database import JsonStorage
from ovos_bus_client import Message
from websockets.exceptions import ConnectionClosed
from websockets.sync.server import serve

from hivemind_bus_client import exceptions
from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.noise import (
    NOISE_PATTERN_XX,
    NOISE_SUITE_CHACHA,
    NoiseTransport,
    build_prologue,
    noise_protocol_name,
    start_noise_handshake,
)
from hivemind_bus_client.protocol import HiveMindSlaveProtocol
from hivemind_bus_client.serialization import decode_bitstring

KEY = "no-cleartext-key"
PASSWORD = "stalled-horse-battery-staple-92"
LIMIT = 60  # seconds: only a hang or a defect reaches it


def _wait(predicate, what):
    deadline = time.monotonic() + LIMIT
    while not predicate():
        assert time.monotonic() < deadline, f"timed out: {what}"
        time.sleep(0.01)


def _parse(frame):
    """The message in a cleartext frame, or None for an encrypted one."""
    try:
        if isinstance(frame, bytes):
            return decode_bitstring(frame)
        return HiveMessage(**json.loads(frame))
    except Exception:  # noqa: BLE001 - not a cleartext frame
        return None


class _Connection:
    """The server end of one connection."""

    def __init__(self, master, send):
        self.master = master
        self.send = send
        self.wire = []  # every frame of the client, as it arrived
        self.unread = []
        self.messages = []  # what the encrypted session carried
        self.noise = None
        self.transport = None
        self.lock = threading.Lock()
        self.hello = {"pubkey": "", "node_id": "stalling-master"}
        self.offer = {"max_protocol_version": 3, "binarize": True,
                      "encodings": ["JSON-HEX"], "ciphers": ["AES-GCM"],
                      "noise": {"patterns": [NOISE_PATTERN_XX],
                                "suites": [NOISE_SUITE_CHACHA]}}
        if master.legacy:
            self.offer.update(max_protocol_version=2, password=True, noise=None)

    def open(self):
        self.send(json.dumps({"msg_type": "hello", "payload": self.hello}))
        self.send(json.dumps({"msg_type": "shake", "payload": self.offer}))

    def receive(self, frame):
        with self.lock:
            self.wire.append(frame)
            self.unread.append(frame)
        self.process()

    def process(self):
        with self.lock:
            while self.unread and self.master.answering:
                self._step(self.unread.pop(0))

    def _step(self, frame):
        if self.transport is not None:
            data = self.transport.decrypt_frame(frame)
            if data is not None:
                self.messages.append(decode_bitstring(data) if isinstance(data, bytes)
                                     else HiveMessage(**json.loads(data)))
            return
        noise = json.loads(frame)["payload"]["noise"]
        if self.noise is None:
            name = noise_protocol_name(noise["pattern"], noise["suite"])
            self.noise = start_noise_handshake(
                initiator=False, pattern=noise["pattern"], suite=noise["suite"],
                password=PASSWORD, node_id=self.hello["node_id"],
                prologue=build_prologue(self.hello, self.offer, name),
                key_path=self.master.noise_key, cache_scope=KEY)
            self.noise.read_message(bytes.fromhex(noise["msg"]))
            answer = self.noise.write_message(b'{"encoding":"JSON-HEX"}')
            self.send(json.dumps({"msg_type": "shake", "payload": {
                "noise": {"msg": answer.hex()}}}))
        else:
            self.noise.read_message(bytes.fromhex(noise["msg"]))
            self.transport = NoiseTransport(self.noise)

    @property
    def cleartext(self):
        """Types of the messages that anyone on the wire can read."""
        return [m.msg_type for m in map(_parse, self.wire) if m is not None]

    def types(self):
        return [m.msg_type for m in self.messages]


class _Master:
    def __init__(self, noise_key, legacy=False):
        self.noise_key = noise_key
        self.legacy = legacy
        self.answering = False
        self.connections = []

    def accept(self, send):
        connection = _Connection(self, send)
        self.connections.append(connection)
        return connection

    def answer(self):
        self.answering = True
        for connection in list(self.connections):
            connection.process()

    def wait_for_message_1(self, connections=1):
        _wait(lambda: len(self.connections) >= connections
              and self.connections[connections - 1].wire, "Noise message 1")
        return self.connections[connections - 1]


class _WebsocketMaster(_Master):
    scheme = "ws"
    keepalive = {}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.sockets = []
        self.server = serve(self._handle, "127.0.0.1", 0, **self.keepalive)
        self.port = self.server.socket.getsockname()[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _handle(self, ws):
        self.sockets.append(ws)
        connection = self.accept(ws.send)
        try:
            connection.open()
            for frame in ws:
                connection.receive(frame)
        except ConnectionClosed:
            pass

    def drop(self):
        self.sockets[-1].close()

    def close(self):
        self.server.shutdown()
        for ws in self.sockets:
            ws.close()


class _HttpMaster(_Master):
    scheme = "http"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.outbox = []
        master = self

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
                binary = urlparse(self.path).path == "/get_binary_messages"
                ready = [m for m in master.outbox if isinstance(m, bytes) == binary]
                for message in ready:
                    master.outbox.remove(message)
                if binary:
                    self._reply({"b64_messages": [
                        base64.b64encode(m).decode() for m in ready]})
                else:
                    self._reply({"messages": ready})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                path = urlparse(self.path).path
                if path == "/connect":
                    master.outbox = []
                    master.accept(lambda m: master.outbox.append(m)).open()
                elif path == "/send_message":
                    form = parse_qs(body.decode("latin-1"))
                    frame = form["message"][0]
                    if "binary" in form:
                        frame = base64.b64decode(frame)
                    master.connections[-1].receive(frame)
                self._reply({"status": "ok"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def drop(self):
        """A restarted listener: the client does not notice."""

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class _Sync:
    master_class = _WebsocketMaster
    client_class = HiveMessageBusClient

    def __init__(self, master, identity):
        self.client = self.client_class(
            key=KEY, password=PASSWORD, port=master.port, identity=identity,
            host=f"{master.scheme}://127.0.0.1")

    def connect(self):
        """Start connect() and do not wait for it."""
        threading.Thread(target=self._connect, daemon=True).start()

    def _connect(self):
        try:
            self.client.connect(site_id="s", handshake_max_retries=LIMIT)
        except Exception:  # noqa: BLE001 - the test closed the client
            pass

    def reconnect(self, master):
        self.client.retry = 0.1  # the worker reconnects by itself
        master.drop()

    def emit(self, message):
        self.client.emit(message)

    def emit_mycroft(self, message):
        self.client.emit_mycroft(message)

    def on_hello(self, callback):
        self.client.on(HiveMessageType.HELLO, callback)

    def close(self):
        self.client.close()


class _Http(_Sync):
    master_class = _HttpMaster
    client_class = HiveMindHTTPClient

    def reconnect(self, master):
        master.drop()
        self.connect()

    def emit_mycroft(self, message):
        self.client.emit(message)

    def close(self):
        self.client.shutdown()
        self.client.join(LIMIT)


class _Async(_Sync):
    client_class = AsyncHiveMessageBusClient

    def __init__(self, master, identity):
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        super().__init__(master, identity)

    def _run(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop)

    def connect(self):
        self._run(self.client.connect(site_id="s", handshake_max_retries=LIMIT))

    def reconnect(self, master):
        self.connect()  # no close() before it

    def emit(self, message):
        self._run(self.client.emit(message)).result(LIMIT)

    def emit_mycroft(self, message):
        self._run(self.client.emit_mycroft(message)).result(LIMIT)

    def close(self):
        self._run(self.client.close()).result(LIMIT)
        self.loop.call_soon_threadsafe(self.loop.stop)


@pytest.fixture
def start(tmp_path, monkeypatch):
    """start(driver) -> (master, driver) with a client that is not connected."""
    monkeypatch.setenv("HIVEMIND_DISABLE_PASSWORD_STRENGTH_CHECK", "1")
    running = []

    def _start(driver_class, legacy=False):
        identity = NodeIdentity(identity_file=JsonStorage(
            str(tmp_path / "_identity.json"), disable_lock=True))
        identity.private_key = str(tmp_path / "key.pem")
        identity.create_keys()
        identity.noise_key = str(tmp_path / "noise.key")
        identity.save()
        master = driver_class.master_class(str(tmp_path / "master.key"), legacy)
        running.append(master)
        driver = driver_class(master, identity)
        running.append(driver)
        return master, driver

    yield _start
    for item in reversed(running):
        item.close()


def _utterance():
    return Message("recognizer_loop:utterance", {"utterances": ["private"]})


def _failure(emit, *args):
    """The error that ``emit`` raises, or None."""
    try:
        emit(*args)
    except Exception as error:  # noqa: BLE001 - the caller asserts the type
        return error
    return None


every_client = pytest.mark.parametrize("driver_class", [_Sync, _Async, _Http])


@every_client
@pytest.mark.parametrize("legacy", [False, True], ids=["v3", "v2"])
def test_a_stalled_handshake_carries_no_message(start, driver_class, legacy):
    master, driver = start(driver_class, legacy)
    driver.connect()
    connection = master.wait_for_message_1()
    driver.client._EMIT_HANDSHAKE_TIMEOUT = 0.2

    inner = HiveMessage(HiveMessageType.BUS, _utterance())
    errors = [_failure(driver.emit_mycroft, _utterance())]
    for message in (
            _utterance(),
            inner,
            HiveMessage(HiveMessageType.SHARED_BUS, _utterance()),
            HiveMessage(HiveMessageType.ESCALATE, inner),
            HiveMessage(HiveMessageType.QUERY, inner),
            HiveMessage(HiveMessageType.INTERCOM, {"ciphertext": "00"}),
            HiveMessage(HiveMessageType.BINARY, b"\x00" * 64),
            HiveMessage(HiveMessageType.HELLO, {"site_id": "private"})):
        errors.append(_failure(driver.emit, message))

    assert set(connection.cleartext) == {HiveMessageType.HANDSHAKE}
    assert len(connection.cleartext) == len(connection.wire)
    for error in errors:
        assert isinstance(error, exceptions.HandshakeNotComplete)
        # what callers of emit() catch when the connection is not usable
        assert isinstance(error, RuntimeError)
        assert isinstance(error, ConnectionError)


@every_client
def test_a_message_that_waited_is_delivered_encrypted(start, driver_class):
    master, driver = start(driver_class)
    driver.client._EMIT_HANDSHAKE_TIMEOUT = LIMIT
    driver.connect()
    connection = master.wait_for_message_1()

    errors = []
    emitter = threading.Thread(
        target=lambda: errors.append(_failure(driver.emit, _utterance())))
    emitter.start()
    emitter.join(0.5)
    assert emitter.is_alive(), "emit() did not wait for the handshake"
    master.answer()
    emitter.join(LIMIT)

    assert errors == [None]
    _wait(lambda: HiveMessageType.BUS in connection.types(), "the utterance")
    assert connection.types()[0] == HiveMessageType.HELLO
    sent = connection.messages[connection.types().index(HiveMessageType.BUS)]
    assert sent.payload.data == {"utterances": ["private"]}
    assert set(connection.cleartext) == {HiveMessageType.HANDSHAKE}


@every_client
def test_a_reconnect_waits_for_its_own_handshake(start, driver_class):
    master, driver = start(driver_class)
    master.answer()
    driver.connect()
    _wait(driver.client.handshake_event.is_set, "the first session")
    driver.emit(_utterance())

    master.answering = False
    driver.reconnect(master)
    connection = master.wait_for_message_1(connections=2)
    driver.client._EMIT_HANDSHAKE_TIMEOUT = 0.2
    error = _failure(driver.emit, _utterance())
    assert set(connection.cleartext) == {HiveMessageType.HANDSHAKE}
    assert len(connection.cleartext) == len(connection.wire)
    assert isinstance(error, exceptions.HandshakeNotComplete)

    master.answer()
    driver.client._EMIT_HANDSHAKE_TIMEOUT = LIMIT
    driver.emit(_utterance())
    _wait(lambda: HiveMessageType.BUS in connection.types(), "the utterance")
    assert set(connection.cleartext) == {HiveMessageType.HANDSHAKE}


@pytest.mark.parametrize("driver_class", [_Sync, _Http])
def test_an_emit_on_the_receive_thread_does_not_wait(start, driver_class):
    """That thread reads the handshake frames. A wait on it would last its
    whole limit, and the handshake would wait too."""
    master, driver = start(driver_class)
    driver.client._EMIT_HANDSHAKE_TIMEOUT = LIMIT * 10
    errors = []
    driver.on_hello(lambda _: errors.append(_failure(driver.emit, _utterance())))
    master.answer()
    driver.connect()

    _wait(driver.client.handshake_event.is_set, "the handshake")
    assert HiveMessageType.BUS not in master.connections[0].cleartext
    assert isinstance(errors[0], exceptions.HandshakeNotComplete)


@pytest.mark.parametrize("event", ["message", HiveMessageType.HELLO,
                                   HiveMessageType.HANDSHAKE])
def test_a_listener_that_emits_too_early_does_not_end_the_connection(start, event):
    master, driver = start(_Sync)
    calls = []

    def listener(_):
        if not driver.client.handshake_event.is_set():
            calls.append(event)
            driver.client.emit(_utterance())

    driver.client.emitter.on(event, listener)  # before the protocol's own
    driver.client.retry = 0.1
    master.answer()
    driver.connect()

    _wait(lambda: driver.client.handshake_event.is_set()
          or len(master.connections) > 1, "the handshake")
    assert calls
    assert len(master.connections) == 1
    driver.emit(_utterance())
    _wait(lambda: HiveMessageType.BUS in master.connections[0].types(),
          "the utterance")


def test_a_protocol_error_still_ends_the_connection(start):
    master, driver = start(_Sync)
    driver.client.retry = 0.1

    def listener(_):
        raise ValueError("no")

    driver.on_hello(listener)
    driver.connect()
    _wait(lambda: len(master.connections) > 1, "the next connection")


def test_a_second_connect_with_the_same_protocol_gets_a_session(start):
    master, driver = start(_Async)
    protocol = HiveMindSlaveProtocol(driver.client)
    master.answer()
    for number in (1, 2):
        driver._run(driver.client.connect(
            site_id="s", protocol=protocol,
            handshake_max_retries=LIMIT)).result(LIMIT)
        driver.emit(_utterance())
        connection = master.connections[number - 1]
        _wait(lambda: HiveMessageType.BUS in connection.types(), "the utterance")
        assert set(connection.cleartext) == {HiveMessageType.HANDSHAKE}


def test_an_open_callback_that_emits_does_not_end_the_connection(start):
    master, driver = start(_Sync)
    calls = []

    def on_open():
        calls.append(1)
        driver.client.emit(_utterance())

    driver.client.emitter.on("open", on_open)
    master.answer()
    driver.connect()

    _wait(driver.client.handshake_event.is_set, "the handshake")
    assert calls == [1]
    assert set(master.connections[0].cleartext) == {HiveMessageType.HANDSHAKE}


def test_an_async_emit_from_an_open_callback_is_delivered(start):
    master, driver = start(_Async)
    driver.client._EMIT_HANDSHAKE_TIMEOUT = LIMIT
    tasks = []
    driver.client.emitter.on("open", lambda: tasks.append(
        asyncio.ensure_future(driver.client.emit(_utterance()))))
    master.answer()
    driver.connect()

    _wait(lambda: master.connections
          and HiveMessageType.BUS in master.connections[0].types(), "the utterance")
    assert set(master.connections[0].cleartext) == {HiveMessageType.HANDSHAKE}


def test_the_sync_client_does_not_block_an_event_loop(start):
    """hivemind-core relays to its own master from the loop of its listener."""
    master, driver = start(_Sync)
    driver.client._EMIT_HANDSHAKE_TIMEOUT = LIMIT
    driver.connect()
    connection = master.wait_for_message_1()

    async def relay():
        return _failure(driver.emit, _utterance())

    started = time.monotonic()
    error = asyncio.run(relay())
    elapsed = time.monotonic() - started
    assert set(connection.cleartext) == {HiveMessageType.HANDSHAKE}
    assert isinstance(error, exceptions.HandshakeNotComplete)
    assert elapsed < LIMIT / 2


@pytest.mark.parametrize("driver_class", [_Sync, _Async])
def test_a_session_that_ends_during_an_emit_leaves_no_cleartext(start, driver_class):
    """The local bus handlers run inside emit(), after the wait."""
    master, driver = start(driver_class)
    master.answer()
    driver.connect()
    _wait(driver.client.handshake_event.is_set, "the session")

    def end_session(_):
        driver.client.noise_transport = None

    driver.client.on_mycroft("recognizer_loop:utterance", end_session)
    error = _failure(driver.emit, _utterance())
    assert set(master.connections[0].cleartext) == {HiveMessageType.HANDSHAKE}
    assert isinstance(error, exceptions.HandshakeNotComplete)


def test_a_message_for_upstream_waits_too(start):
    """hive.send.upstream reaches emit() from a handler on the local bus."""
    master, driver = start(_Sync)
    driver.connect()
    connection = master.wait_for_message_1()
    driver.client._EMIT_HANDSHAKE_TIMEOUT = 0.2
    protocol = driver.client.protocol.internal_protocol
    error = _failure(protocol.handle_send, Message("hive.send.upstream", {
        "msg_type": HiveMessageType.BUS, "payload": _utterance().as_dict}))
    assert set(connection.cleartext) == {HiveMessageType.HANDSHAKE}
    assert isinstance(error, exceptions.HandshakeNotComplete)
