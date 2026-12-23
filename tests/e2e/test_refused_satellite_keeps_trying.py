"""A refused satellite keeps trying slowly, against a real server.

The satellites connect to a loopback listener of hivemind-core. The interval
of a refused client is short here; ``test_refused_retry_interval.py`` checks
the real one.
"""
import threading
import time
from dataclasses import replace

import pytest
from hivemind_core.protocol import HandshakeFailureLimiter
from hivescope import TopologyBuilder
from json_database import JsonStorage
from ovos_bus_client.message import Message
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity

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

    def __init__(self, tmp_path, master, name, password=PASSWORD):
        host, port = master.network_protocol.url.replace("ws://", "").rstrip("/").split(":")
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


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#413")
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


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#413")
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
                   reason="hivemind-websocket-client#413")
def test_a_changed_server_key_is_refused_until_the_pinned_key_is_back(master, satellite):
    """The satellite never accepts the other key, and only keeps checking."""
    master.register_satellite("pinned-key", password=PASSWORD)
    one = satellite("pinned").start()
    assert _wait_for(lambda: one.connected)
    identity = one.client.identity
    server_key = identity.get_pinned_noise_key(one.pin_id)
    one.client.close()

    sessions = []
    again = satellite("pinned")
    again.client.identity.pin_noise_key(one.pin_id, OTHER_KEY)
    again.client.emitter.on("close", lambda: sessions.append(again.connected))
    again.start()
    assert _wait_for(lambda: len(again.refusals) >= 3), again.refusals
    assert all("forget-server" in reason for reason in again.refusals)
    assert not again.connected
    assert not any(sessions)
    assert again.client.identity.get_pinned_noise_key(one.pin_id) == OTHER_KEY

    again.client.identity.pin_noise_key(one.pin_id, server_key)
    assert _wait_for(lambda: again.connected)


def test_close_ends_the_wait_of_a_refused_satellite(satellite):
    refused = satellite("refused")
    errors = []

    def connect():
        try:
            refused.client.connect(FakeBus())
        except ConnectionRefusedError as error:
            errors.append(str(error))

    thread = threading.Thread(target=connect, daemon=True)
    thread.start()
    assert _wait_for(lambda: refused.refusals)
    refused.client.close()
    thread.join(10)
    assert not thread.is_alive()
    assert errors == ["HiveMind refused this identity: invalid api key"]
