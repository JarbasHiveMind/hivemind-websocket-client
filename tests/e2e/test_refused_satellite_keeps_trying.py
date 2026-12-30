"""A refused satellite keeps trying slowly, against a real server.

The satellites connect to a loopback listener of hivemind-core. The interval
of a refused client is short here; ``test_refused_retry_interval.py`` checks
the real one.
"""
import re
import socket
import threading
import time
from dataclasses import replace
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from hivemind_core.protocol import HandshakeFailureLimiter
from hivemind_websocket_protocol import HiveMindWebsocketProtocol
from hivescope import TopologyBuilder
from json_database import JsonStorage
from ovos_bus_client.message import Message
from ovos_utils.fakebus import FakeBus
from websocket import ABNF

from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.noise import NOISE_PATTERN_KK, NOISE_PATTERN_XX
from hivemind_bus_client.protocol import HiveMindSlaveProtocol
from hivemind_bus_client.scripts import hmclient_cmds

PASSWORD = "right-horse-battery-staple-92"
OTHER_KEY = "09" + "00" * 31
ALLOWED = ["recognizer_loop:utterance", "speak"]


def _wait_for(predicate, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def _pin_client(master, key, noise_key):
    """Set the Noise key that the server pinned for a client, or clear it."""
    metadata = {"noise_pubkey": noise_key} if noise_key else {}
    with master.db as db:
        db.update_item(replace(db.get_client_by_api_key(key), metadata=metadata))


class Satellite:
    """A real client that connects on its own thread and records what it gets."""

    def __init__(self, tmp_path, master, name, password=PASSWORD, url=None):
        host, port = (url or master.network_protocol.url).replace("ws://", "").rstrip("/").split(":")
        identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / f"{name}.json")))
        identity.access_key = f"{name}-key"
        identity.password = password
        identity.default_master = f"ws://{host}"
        identity.default_port = int(port)
        identity.name = name
        identity.noise_key = str(tmp_path / f"{name}.noise")
        self.client = HiveMessageBusClient(identity=identity, useragent=name)
        self.pin_id = f"{host}:{port}"
        self.refusals = []
        self.spoken = []
        self.client.emitter.on("auth_rejected", self.refusals.append)
        self.client.on_mycroft("speak", lambda m: self.spoken.append(m.data["utterance"]))

    def start(self):
        threading.Thread(target=self._connect, daemon=True).start()
        return self

    def _connect(self):
        try:
            self.client.connect(FakeBus())
        except ConnectionRefusedError:
            pass  # the assertions read ``refusals`` and ``connected``

    @property
    def connected(self):
        return self.client.handshake_event.is_set()


@pytest.fixture
def master():
    builder = TopologyBuilder()
    master = builder.add_master("M0", use_loopback=True)
    builder.start_all()
    yield master
    builder.stop_all()


@pytest.fixture
def satellite(tmp_path, master, monkeypatch):
    # 0.2 seconds after a refusal, 0.1 after another failure
    monkeypatch.setattr("hivemind_bus_client.client.REFUSED_RETRY_INTERVAL", 10,
                        raising=False)
    monkeypatch.setattr("hivemind_bus_client.client.random.uniform", lambda *_: 0.02)
    started = []

    def make(name, **kwargs):
        started.append(Satellite(tmp_path, master, name, **kwargs))
        return started[-1]

    yield make
    for one in started:
        one.client.close()


def test_a_key_added_after_three_refusals_connects_the_satellite(master, satellite):
    """The operator starts the satellite first and adds its key later."""
    master.register_satellite("other-key", password=PASSWORD, allowed_types=ALLOWED)
    other = satellite("other").start()
    assert _wait_for(lambda: other.connected)

    late = satellite("late").start()
    assert _wait_for(lambda: len(late.refusals) >= 3), late.refusals
    assert set(late.refusals) == {"invalid api key"}
    assert not late.connected

    master.register_satellite("late-key", password=PASSWORD, allowed_types=ALLOWED)
    assert _wait_for(lambda: late.connected)

    late.client.emit_mycroft(Message("recognizer_loop:utterance",
                                     {"utterances": ["hello"]}))
    assert _wait_for(lambda: master.agent_protocol.last_injected("recognizer_loop:utterance"))
    arrived = master.agent_protocol.last_injected("recognizer_loop:utterance")
    assert arrived.context["source"].startswith("late::")
    master.emit_on_bus(arrived.reply("speak", {"utterance": "only for late"}))
    assert _wait_for(lambda: late.spoken == ["only for late"])
    assert other.spoken == []
    assert other.refusals == []


@pytest.fixture
def tornado_url(master):
    """The address of the websocket listener of hivemind-core on the same server."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    listener = HiveMindWebsocketProtocol(config={"host": "127.0.0.1", "port": port},
                                         hm_protocol=master.hm_protocol)
    thread = threading.Thread(target=listener.run, daemon=True)
    thread.start()

    def listens():
        with socket.socket() as sock:
            return sock.connect_ex(("127.0.0.1", port)) == 0

    assert _wait_for(listens)
    yield f"ws://127.0.0.1:{port}"
    listener.stop()
    thread.join(10)


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#413: the advice does not repair it")
def test_an_invalid_message_refusal_names_the_pinned_key(
        master, satellite, tornado_url, monkeypatch):
    """A reinstalled satellite, and a server that is slow to close.

    The HELLO of the satellite then arrives first. The listener cannot read
    it, and closes with ``invalid message`` in place of the real reason.
    """
    accept = master.hm_protocol.handle_new_client

    def close_late(client):
        disconnect = client.disconnect
        client.disconnect = lambda *args, **kwargs: threading.Timer(
            1, disconnect, args, kwargs).start()
        accept(client)

    monkeypatch.setattr(master.hm_protocol, "handle_new_client", close_late)
    errors = []
    monkeypatch.setattr("hivemind_bus_client.client.LOG.error", errors.append)
    master.register_satellite("moved-key", password=PASSWORD)
    _pin_client(master, "moved-key", OTHER_KEY)

    moved = satellite("moved", url=tornado_url).start()
    assert _wait_for(lambda: "invalid message" in moved.refusals), moved.refusals
    advice = [line for line in errors
              if line.startswith("HiveMind refused this identity: invalid message.")]
    assert "hivemind-core reset-noise-pin <client id>" in advice[0]
    assert "set-identity" not in advice[0]  # the key and the password are correct

    _pin_client(master, "moved-key", None)
    assert _wait_for(lambda: moved.connected)


def test_a_refusal_by_the_limit_ends_and_is_not_a_failed_login(master, satellite):
    """A reinstalled satellite has a Noise key that the server did not pin."""
    limiter = HandshakeFailureLimiter(limit=2, window=5)
    master.hm_protocol._key_failures = limiter
    failures = []
    record = limiter.record
    limiter.record = lambda ident: (failures.append(ident), record(ident))
    master.register_satellite("moved-key", password=PASSWORD)
    _pin_client(master, "moved-key", OTHER_KEY)

    moved = satellite("moved").start()
    assert _wait_for(lambda: moved.refusals.count("too many failed handshakes") >= 3), \
        moved.refusals
    assert moved.refusals[0] == "client Noise static key contradicts the pinned key"
    # the two that reached the limit, and none for the refusals after it
    assert failures == ["moved-key"] * 2

    _pin_client(master, "moved-key", None)
    assert _wait_for(lambda: moved.connected)


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#413: the advice does not repair it")
def test_a_changed_server_key_is_refused_until_the_pinned_key_is_back(master, satellite):
    """The satellite never accepts the other key, and only keeps checking."""
    master.register_satellite("pinned-key", password=PASSWORD)
    one = satellite("pinned").start()
    assert _wait_for(lambda: one.connected)
    identity = one.client.identity
    server_key = identity.get_pinned_noise_key(one.pin_id)
    one.client.close()

    again = satellite("pinned")
    again.client.identity.pin_noise_key(one.pin_id, OTHER_KEY)
    again.start()
    assert _wait_for(lambda: len(again.refusals) >= 3), again.refusals
    # a running client keeps the old pin in memory
    assert all(re.search("stop the satellite, run '.*forget-server', then start it again",
                         reason) for reason in again.refusals)
    assert not again.connected
    assert again.client.identity.get_pinned_noise_key(one.pin_id) == OTHER_KEY

    again.client.identity.pin_noise_key(one.pin_id, server_key)
    assert _wait_for(lambda: again.connected)


def test_a_wrong_password_is_reported_and_can_be_corrected_on_the_server(master, satellite):
    master.register_satellite("typo-key", password="wrong-horse-battery-staple-93")
    typo = satellite("typo").start()
    assert _wait_for(lambda: len(typo.refusals) >= 2), typo.refusals
    assert all(reason.startswith("the password is wrong") for reason in typo.refusals)
    master.update_satellite("typo-key", password=PASSWORD)
    assert _wait_for(lambda: typo.connected)


@pytest.mark.parametrize("server_stops, error", [
    (False, "ConnectionRefusedError: HiveMind refused this identity: invalid api key"),
    (True, "RuntimeError: the client was closed during the handshake")])
def test_close_ends_the_wait_of_a_refused_satellite(master, satellite, server_stops, error):
    refused = satellite("refused")
    errors = []

    def connect():
        try:
            refused.client.connect(FakeBus())
        except (ConnectionRefusedError, RuntimeError) as e:
            errors.append(f"{type(e).__name__}: {e}")

    thread = threading.Thread(target=connect, daemon=True)
    if not server_stops:
        refused.client.emitter.on("auth_rejected", lambda reason: refused.client.close())
    thread.start()
    assert _wait_for(lambda: refused.refusals)
    if server_stops:
        master.network_protocol.stop()
        # the attempt after the outage clears the reason of the refusal
        assert _wait_for(lambda: refused.client._auth_rejected is None)
        time.sleep(1)
        refused.client.close()
    thread.join(10)
    assert not thread.is_alive()
    assert errors == [error]


@pytest.mark.parametrize("closes", ["before the bind", "after the bind", "before the worker"])
def test_a_close_before_the_worker_exists_ends_connect(master, satellite, monkeypatch, closes):
    """``connect()`` prepares its keys for up to seconds before it opens a socket."""
    early = satellite("early")
    bus = FakeBus()
    unused = set(bus.ee.event_names())
    bind = HiveMindSlaveProtocol.bind
    run_in_thread = HiveMessageBusClient.run_in_thread

    def close():
        closer = threading.Thread(target=early.client.close)
        closer.start()
        closer.join()

    def bind_while_another_thread_closes(protocol, bus):
        if closes == "before the bind":
            close()
        bind(protocol, bus)
        if closes == "after the bind":
            close()

    def start_while_another_thread_closes(*args, **kwargs):
        if closes == "before the worker":
            close()
        return run_in_thread(*args, **kwargs)

    monkeypatch.setattr(HiveMindSlaveProtocol, "bind", bind_while_another_thread_closes)
    monkeypatch.setattr(HiveMessageBusClient, "run_in_thread", start_while_another_thread_closes)
    errors = []

    def connect():
        try:
            early.client.connect(bus)
        except (ConnectionRefusedError, RuntimeError) as e:
            errors.append(f"{type(e).__name__}: {e}")

    thread = threading.Thread(target=connect, daemon=True)
    thread.start()
    thread.join(30)  # the RSA key takes seconds, and connect() waits 5
    assert not thread.is_alive()
    assert errors == ["RuntimeError: the client was closed during the handshake"]
    assert early.client.stopping
    assert early.refusals == []
    assert set(bus.ee.event_names()) == unused

    # the next connect() is not closed
    monkeypatch.setattr(HiveMindSlaveProtocol, "bind", bind)
    monkeypatch.setattr(HiveMessageBusClient, "run_in_thread", run_in_thread)
    master.register_satellite("early-key", password=PASSWORD)
    early.start()
    assert _wait_for(lambda: early.connected)


def test_a_protocol_error_of_a_quiet_first_session_is_not_a_refusal(
        master, satellite, monkeypatch):
    """hivemind-core sends no frame by itself after ``XXpsk2``."""
    monkeypatch.setattr("hivemind_bus_client.client.CLIENT_KEY_CHECK_TIME", 0.5,
                        raising=False)
    # a client that takes the slow wait does not return during this test
    monkeypatch.setattr("hivemind_bus_client.client.REFUSED_RETRY_INTERVAL", 1e6)
    master.register_satellite("quiet-key", password=PASSWORD, allowed_types=ALLOWED)
    quiet = satellite("quiet").start()
    assert _wait_for(lambda: quiet.connected)
    first = quiet.client.noise_transport
    assert quiet.client.protocol._noise_pattern == NOISE_PATTERN_XX
    time.sleep(1)
    assert not first.peer_confirmed

    closes = []
    on_close = quiet.client.client.on_close
    quiet.client.client.on_close = lambda *args: (closes.append(args[1]), on_close(*args))
    quiet.client.client.send(b"not a Noise frame", ABNF.OPCODE_BINARY)
    assert _wait_for(lambda: quiet.connected and quiet.client.noise_transport is not first)
    assert closes == [1008]
    assert quiet.refusals == []
    # the last message of KKpsk0 comes from the server, after its check
    assert quiet.client.protocol._noise_pattern == NOISE_PATTERN_KK
    assert quiet.client.noise_transport.peer_confirmed


@pytest.mark.parametrize("command", [
    ["terminal"], ["ping"], *([name, "--msg", "speak", "--payload", "{}"]
                              for name in ("send-mycroft", "escalate", "propagate"))],
    ids=lambda command: command[0])
@pytest.mark.parametrize("refusal", ["invalid api key", "contradicts the pinned key"])
def test_a_command_ends_when_the_server_refuses_it(master, satellite, command, refusal):
    refused = satellite("command")
    if refusal != "invalid api key":
        master.register_satellite("command-key", password=PASSWORD, allowed_types=ALLOWED)
        _pin_client(master, "command-key", OTHER_KEY)
    results = []

    def run():
        results.append(CliRunner().invoke(hmclient_cmds, command, input="hello\n"))

    with patch("hivemind_bus_client.scripts._node_identity",
               return_value=refused.client.identity):
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(30)
    assert not thread.is_alive()
    assert results[0].exit_code == 1
    assert refusal in results[0].output
