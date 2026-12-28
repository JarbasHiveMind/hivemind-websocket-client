"""A device that derives its key slowly connects, with the keepalive on."""
import asyncio
import json
import threading
import time
from functools import partialmethod
from types import SimpleNamespace

import pytest
from json_database import JsonStorage
from test_no_cleartext_before_handshake import (
    KEY,
    LIMIT,
    PASSWORD,
    _Async,
    _Http,
    _Sync,
    _wait,
    _WebsocketMaster,
    start,  # noqa: F401 - a fixture
)

from hivemind_bus_client import noise, protocol
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.noise import NoiseHandshakeFailed
from hivemind_bus_client.protocol import HiveMindSlaveProtocol

PING = {"ping_interval": 0.4, "ping_timeout": 0.3}
NODE_ID = "stalling-master"

every_client = pytest.mark.parametrize("driver_class", [_Sync, _Async, _Http])


class _Derivation:
    """Counts the derivations. Each one waits for ``ready``."""

    def __init__(self, monkeypatch):
        self.calls = 0
        self.ready = threading.Event()
        self.real = noise.derive_psk
        monkeypatch.setattr(noise, "derive_psk", self)

    def __call__(self, password, node_id=None):
        self.calls += 1
        assert self.ready.wait(LIMIT)
        return self.real(password, node_id=node_id)


@pytest.fixture
def derivation(monkeypatch):
    noise._derived_psks.clear()
    derivation = _Derivation(monkeypatch)
    yield derivation
    derivation.ready.set()
    noise._derived_psks.clear()


def _has_session(driver, master):
    _wait(driver.client.handshake_event.is_set, "the session")
    _wait(lambda: master.connections[-1].types() == ["hello"], "the encrypted HELLO")


def _assert_no_failed_handshake(master):
    """Only the last connection carried a handshake, and only its own."""
    assert [len(c.wire) for c in master.connections[:-1]] == [0] * (len(master.connections) - 1)
    assert len(master.connections[-1].wire) == 3  # messages 1 and 3, the HELLO


@every_client
def test_the_first_connection_gets_a_session(start, driver_class, derivation, monkeypatch):  # noqa: F811
    monkeypatch.setattr(_WebsocketMaster, "keepalive", PING)
    cls = driver_class.client_class
    # nine waits: enough for the handshake on a busy machine, too few for the
    # derivation
    wait = 0.6
    slow = 12 * wait + 1
    monkeypatch.setattr(cls, "wait_for_handshake",
                        partialmethod(cls.wait_for_handshake, timeout=wait))
    master, driver = start(driver_class)
    master.answering = True
    driver.client.websocket_ping_interval = PING["ping_interval"]
    driver.client.websocket_ping_timeout = PING["ping_timeout"]
    threading.Timer(slow, derivation.ready.set).start()

    began = time.monotonic()
    result = driver.client.connect(site_id="s", handshake_max_retries=9)
    if asyncio.iscoroutine(result):
        driver._run(result).result(LIMIT)

    assert time.monotonic() - began >= slow
    _has_session(driver, master)
    assert len(master.connections) == 1
    _assert_no_failed_handshake(master)
    assert derivation.calls == 1


@every_client
def test_the_next_connection_uses_the_key_of_a_closed_one(start, driver_class, derivation):  # noqa: F811
    master, driver = start(driver_class)
    master.answering = True
    driver.connect()
    _wait(lambda: derivation.calls, "the derivation")

    driver.reconnect(master)
    _wait(lambda: len(master.connections) == 2, "the second connection")
    _wait(lambda: driver.client.protocol.deriving_key, "the second offer")
    derivation.ready.set()

    _has_session(driver, master)
    _assert_no_failed_handshake(master)
    assert derivation.calls == 1


@pytest.mark.parametrize("driver_class", [_Sync, _Async])
@pytest.mark.parametrize("sending", [False, True], ids=["deriving", "sending"])
def test_message_1_never_goes_to_another_connection(
        start, driver_class, sending, derivation, monkeypatch):  # noqa: F811
    """The connection closes while the client derives, or as it sends."""
    master, driver = start(driver_class)
    master.answering = True
    client = driver.client
    client._EMIT_NOT_CONNECTED_GRACE = LIMIT  # emit() waits for a connection
    drops = []

    def drop():
        drops.append(1)
        job = client.protocol._key_job
        client.retry = 0.1
        # it waits for the client, which can wait for this thread
        threading.Thread(target=master.drop, daemon=True).start()
        if sending:  # the worker waits for the lock of the sender
            _wait(lambda: not client.connected_event.is_set(), "the close")
        else:
            _wait(lambda: client.protocol._key_job is not job, "the close")

    if sending:
        real = HiveMindSlaveProtocol._emit

        def emit(slave, message):
            if drops:
                return real(slave, message)
            if driver_class is _Async:
                # the close arrives before the event loop runs the send
                sent = real(slave, message)
                client.connected_event.clear()
                drops.append(1)
                slave.connection_closed()
                asyncio.ensure_future(client.connect(site_id="s"))
                return sent
            drop()
            client._EMIT_NOT_CONNECTED_GRACE = 2
            return real(slave, message)
        monkeypatch.setattr(HiveMindSlaveProtocol, "_emit", emit)

    driver.connect()
    _wait(lambda: derivation.calls, "the derivation")
    if not sending:
        drop()
    derivation.ready.set()
    _wait(lambda: noise.derived_psk(PASSWORD, NODE_ID), "the key")
    if driver_class is _Async and not sending:
        time.sleep(0.2)
        driver.connect()

    _wait(lambda: len(master.connections) == 2, "the second connection")
    _has_session(driver, master)
    _assert_no_failed_handshake(master)
    assert derivation.calls == 1


@every_client
def test_a_repeated_offer_starts_one_handshake(start, driver_class, derivation):  # noqa: F811
    master, driver = start(driver_class)
    driver.connect()
    _wait(lambda: derivation.calls, "the derivation")
    connection = master.connections[0]
    connection.send(json.dumps({"msg_type": "shake", "payload": connection.offer}))
    connection.send(json.dumps({"msg_type": "shake", "payload": {
        "max_protocol_version": 2, "password": True}}))
    driver.client.protocol.start_handshake()  # what wait_for_handshake does
    time.sleep(1.5)  # the HTTP client polls each second
    derivation.ready.set()

    master.wait_for_message_1()
    master.answer()
    _has_session(driver, master)
    assert derivation.calls == 1
    _assert_no_failed_handshake(master)


@pytest.mark.parametrize("driver_class", [_Sync, _Async])
def test_a_closed_client_starts_no_handshake(start, driver_class, derivation):  # noqa: F811
    master, driver = start(driver_class)
    driver.connect()
    _wait(lambda: derivation.calls, "the derivation")
    driver.close()
    assert not driver.client.protocol.deriving_key
    derivation.ready.set()
    _wait(lambda: noise.derived_psk(PASSWORD, NODE_ID), "the key")
    time.sleep(0.2)
    assert driver.client.protocol.noise_handshake is None
    assert master.connections[0].wire == []
    if driver_class is _Async:  # the fixture closes it again
        threading.Thread(target=driver.loop.run_forever, daemon=True).start()


@pytest.mark.parametrize("driver_class", [_Sync, _Async])
def test_closed_connections_do_not_queue_derivations(start, driver_class, derivation):  # noqa: F811
    """Each connection has another node_id, so no key serves the next one."""
    master, driver = start(driver_class)
    master.answering = True
    accept = master.accept

    def accept_with_a_new_node_id(send):
        connection = accept(send)
        connection.hello["node_id"] = f"node-{len(master.connections)}"
        return connection

    master.accept = accept_with_a_new_node_id
    real = derivation.real

    def three_seconds(password, node_id=None):
        time.sleep(3)
        return real(password, node_id=node_id)

    derivation.real = three_seconds
    jobs = []
    for n in range(1, 7):
        if n == 1 or driver_class is _Async:
            driver.connect()
        _wait(lambda: len(master.connections) == n, "the connection")
        _wait(lambda: driver.client.protocol._key_job not in [None, *jobs], "the offer")
        jobs.append(driver.client.protocol._key_job)
        if n < 6 and driver_class is _Sync:
            driver.client.retry = 0.1
            threading.Thread(target=master.drop, daemon=True).start()
    began = time.monotonic()
    derivation.ready.set()

    _has_session(driver, master)
    assert time.monotonic() - began < 15  # six keys take 18 s, two take 6 s
    _assert_no_failed_handshake(master)
    # the one that ran, and the one of the open connection
    assert [node_id for _, node_id in noise._derived_psks] == ["node-1", "node-6"]
    assert derivation.calls == 2


@pytest.mark.parametrize("step", ["store", "message", "failure"])
def test_a_connection_that_closes_as_its_handshake_starts(start, derivation, monkeypatch, step):  # noqa: F811
    """The old handshake must not change the state of the next connection."""
    master, driver = start(_Sync)
    client = driver.client
    client._EMIT_NOT_CONNECTED_GRACE = 0.1
    derivation.ready.set()
    # the first step after the check of the connection, or the second one
    name = "forget_cached_psk" if step == "store" else "start_noise_handshake"
    real, starts = getattr(protocol, name), []

    def close_then_start(*args, **kwargs):
        starts.append(1)
        if len(starts) == 1:
            client.retry = 0.1
            threading.Thread(target=master.drop, daemon=True).start()
            _wait(lambda: not client.connected_event.is_set(), "the close")
            # a next connection in this time would be a defect
            limit = time.monotonic() + 1.5
            while time.monotonic() < limit and len(master.connections) == 1:
                time.sleep(0.01)
            time.sleep(0.3)  # and the offer of that connection
            if step == "failure":
                raise NoiseHandshakeFailed("no handshake")
        return real(*args, **kwargs)

    monkeypatch.setattr(protocol, name, close_then_start)
    driver.connect()
    _wait(lambda: len(master.connections) == 2 and master.connections[1].wire, "message 1")
    time.sleep(0.3)
    assert client.protocol._noise_pattern == noise.NOISE_PATTERN_XX
    master.answer()
    _has_session(driver, master)
    assert len(master.connections) == 2
    _assert_no_failed_handshake(master)


def test_an_http_client_can_close_as_message_1_goes_out(start, derivation, monkeypatch):  # noqa: F811
    """The sender needs the lock of the session, which the closing thread holds."""
    master, driver = start(_Http)
    derivation.ready.set()
    real, closers = HiveMindSlaveProtocol._emit, []

    def emit(slave, message):
        if not closers:
            has_lock = threading.Event()

            def close():
                with driver.client._session_lock():
                    has_lock.set()
                    slave.connection_closed()
            closer = threading.Thread(target=close, daemon=True)
            closer.start()
            closers.append(closer)  # after start(): the test joins it at once
            has_lock.wait(0.5)
        return real(slave, message)

    monkeypatch.setattr(HiveMindSlaveProtocol, "_emit", emit)
    driver.connect()
    _wait(lambda: closers, "message 1")
    closers[0].join(10)
    assert not closers[0].is_alive(), "the two threads wait for each other"
    master.answer()
    _has_session(driver, master)


def _slave_without_a_receive_thread(tmp_path):
    identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / "_identity.json")))
    client = SimpleNamespace(password=PASSWORD, key=KEY, sent=[], max_protocol_version=3)
    client.emit = client.sent.append
    slave = HiveMindSlaveProtocol(hm=client, identity=identity, site_id="s")
    slave.internal_protocol = SimpleNamespace(node_id=NODE_ID)
    return slave, client


def test_the_offer_of_a_closed_connection_starts_no_handshake(derivation, tmp_path):
    """The retry of wait_for_handshake can hold it when the connection closes."""
    derivation.ready.set()
    slave, client = _slave_without_a_receive_thread(tmp_path)
    offer = {"max_protocol_version": 3, "noise": {
        "patterns": noise.NOISE_PATTERNS, "suites": noise.NOISE_SUITES}}
    slave._server_handshake_payload = dict(offer)
    slave._begin_noise_handshake(offer)
    assert client.sent == []
    slave._begin_noise_handshake(slave._server_handshake_payload)
    assert [message.msg_type for message in client.sent] == ["shake"]


def test_a_retry_after_the_close_starts_no_handshake(derivation, tmp_path):
    """unbind() closes the connection for the protocol before the socket ends."""
    derivation.ready.set()
    slave, client = _slave_without_a_receive_thread(tmp_path)
    slave._server_handshake_payload = {"max_protocol_version": 3, "noise": {
        "patterns": noise.NOISE_PATTERNS, "suites": noise.NOISE_SUITES}}
    slave.connection_closed()
    slave.start_handshake()
    assert client.sent == []


def test_a_client_without_a_receive_thread_gets_its_handshake_at_once(derivation, tmp_path):
    derivation.ready.set()
    slave, client = _slave_without_a_receive_thread(tmp_path)
    slave.handle_handshake(HiveMessage(HiveMessageType.HANDSHAKE, {
        "max_protocol_version": 3, "noise": {
            "patterns": noise.NOISE_PATTERNS, "suites": noise.NOISE_SUITES}}))
    assert [message.msg_type for message in client.sent] == ["shake"]
    assert not slave.deriving_key


def test_a_failed_derivation_is_tried_again(start, derivation):  # noqa: F811
    master, driver = start(_Sync)
    master.answering = True
    real, failures = derivation.real, []

    def fail_once(password, node_id=None):
        if not failures:
            failures.append(1)
            driver.client.retry = 0.1
            raise MemoryError
        return real(password, node_id=node_id)

    derivation.real = fail_once
    derivation.ready.set()
    driver.connect()
    _wait(lambda: len(master.connections) == 2, "the second connection")
    _has_session(driver, master)
    assert master.connections[0].wire == []


@pytest.mark.parametrize("name", ["forget_cached_psk", "start_noise_handshake"])
def test_an_error_after_the_derivation_is_tried_again(start, derivation, monkeypatch, name):  # noqa: F811
    monkeypatch.setattr(HiveMessageBusClient, "wait_for_handshake", partialmethod(
        HiveMessageBusClient.wait_for_handshake, timeout=0.1))
    master, driver = start(_Sync)
    master.answering = True
    derivation.ready.set()
    real, failures = getattr(protocol, name), []

    def fail_once(*args, **kwargs):
        if not failures:
            failures.append(1)
            raise ValueError
        return real(*args, **kwargs)

    monkeypatch.setattr(protocol, name, fail_once)
    driver.connect()
    _has_session(driver, master)
    _assert_no_failed_handshake(master)


@pytest.mark.parametrize("stored", [True, False])
def test_only_the_key_of_the_stored_password_is_on_disk(start, derivation, stored):  # noqa: F811
    master, driver = start(_Sync)
    master.answering = True
    derivation.ready.set()
    identity = driver.client.identity
    if stored:
        identity.password = PASSWORD
        identity.save()
    else:
        noise.save_cached_psk(identity.noise_key, NODE_ID, bytes(32), KEY)
    driver.connect()
    _has_session(driver, master)

    on_disk = noise.load_cached_psk(identity.noise_key, NODE_ID, KEY)
    assert on_disk == (derivation.real(PASSWORD, node_id=NODE_ID) if stored else None)


def test_the_keys_in_memory_are_bounded(derivation, monkeypatch):
    derivation.ready.set()
    derivation.real = lambda password, node_id: node_id
    for n in range(noise._MAX_CACHE_ENTRIES + 3):
        noise.derive_psk_once(PASSWORD, f"node-{n}")
    noise.derive_psk_once(PASSWORD, "x" * (noise._MAX_NODE_ID_LENGTH + 1))
    assert [node_id for _, node_id in noise._derived_psks] == [
        f"node-{n}" for n in range(3, noise._MAX_CACHE_ENTRIES + 3)]


@pytest.mark.parametrize("driver_class, error, text", [
    (_Sync, RuntimeError, "timed out waiting for handshake"),
    (_Async, RuntimeError, "timed out waiting for handshake"),
    (_Http, ConnectionRefusedError, "closed the session during the handshake"),
])
def test_a_wait_before_connect_has_its_error(start, driver_class, error, text):  # noqa: F811
    """There is no protocol object before the first connect()."""
    client = start(driver_class)[1]
    assert client.client.protocol is None
    with pytest.raises(error, match=text):
        if driver_class is _Async:
            client._run(client.client.wait_for_handshake(0.1, 0)).result(LIMIT)
        else:
            client.client.wait_for_handshake(0.1, 0)


@every_client
@pytest.mark.parametrize("point", [
    "noise_key", "_password_on_disk", "load_cached_psk", "Thread.start"])
def test_an_error_before_the_derivation_does_not_stop_the_wait(
        start, driver_class, point, derivation, monkeypatch):  # noqa: F811
    cls = driver_class.client_class
    monkeypatch.setattr(cls, "wait_for_handshake",
                        partialmethod(cls.wait_for_handshake, timeout=0.6))
    driver = start(driver_class)[1]
    derivation.ready.set()  # a retry can derive on the thread that waits
    driver.client.identity.password = PASSWORD
    driver.client.identity.save()
    real_start, raised = threading.Thread.start, []

    def fail(*_, **__):
        raised.append(1)
        raise RuntimeError("no more of this")

    if point == "noise_key":
        monkeypatch.setattr(NodeIdentity, point, property(fail))
    elif point == "_password_on_disk":
        monkeypatch.setattr(NodeIdentity, point, fail)
    elif point == "load_cached_psk":
        monkeypatch.setattr(protocol, point, fail)
    else:
        monkeypatch.setattr(threading.Thread, "start", lambda thread: (
            fail if thread.name == "hivemind-noise-key" else real_start)(thread))

    ended = []

    def connect():
        try:
            result = driver.client.connect(site_id="s", handshake_max_retries=2)
            if asyncio.iscoroutine(result):
                driver._run(result).result(LIMIT)
        except Exception as error:  # noqa: BLE001 - each client has its error
            ended.append(error)

    waiter = threading.Thread(target=connect, daemon=True)
    waiter.start()
    waiter.join(30)
    assert raised, "the derivation did not come to this point"
    assert ended, "connect() waits for ever"
    assert not driver.client.protocol.deriving_key


@pytest.mark.parametrize("state", ["_noise_established", "noise_handshake"])
def test_a_retry_that_comes_late_starts_no_second_handshake(
        derivation, tmp_path, monkeypatch, state):
    """The receive thread starts, or completes, the handshake of this offer
    after the first check of the retry."""
    derivation.ready.set()
    slave, client = _slave_without_a_receive_thread(tmp_path)
    slave._server_handshake_payload = {"max_protocol_version": 3, "noise": {
        "patterns": noise.NOISE_PATTERNS, "suites": noise.NOISE_SUITES}}

    def should_use_noise(offer):
        setattr(slave, state, True)
        return True

    monkeypatch.setattr(slave, "_should_use_noise", should_use_noise)
    slave.start_handshake()
    assert client.sent == []


def test_a_direct_start_needs_no_key_job(derivation, tmp_path):
    """It takes the job itself, and a second call starts nothing."""
    derivation.ready.set()
    slave, client = _slave_without_a_receive_thread(tmp_path)
    slave.start_noise_handshake({"max_protocol_version": 3, "noise": {
        "patterns": noise.NOISE_PATTERNS, "suites": noise.NOISE_SUITES}})
    slave.start_noise_handshake({"max_protocol_version": 3, "noise": {
        "patterns": noise.NOISE_PATTERNS, "suites": noise.NOISE_SUITES}})
    assert [message.msg_type for message in client.sent] == ["shake"]
    assert not slave.deriving_key


@pytest.mark.parametrize("first", ["start_noise_handshake", "start_handshake"])
def test_a_direct_start_during_another_start_sends_nothing(
        derivation, tmp_path, monkeypatch, first):
    derivation.ready.set()
    make, made, both = protocol.start_noise_handshake, [], threading.Event()

    def make_and_wait(**kwargs):
        """Hold a start before it sends, until a second one is as far."""
        handshake = make(**kwargs)
        made.append(handshake)
        if len(made) > 1:
            both.set()
        both.wait(2)
        return handshake

    monkeypatch.setattr(protocol, "start_noise_handshake", make_and_wait)
    slave, client = _slave_without_a_receive_thread(tmp_path)
    offer = slave._server_handshake_payload = {"max_protocol_version": 3, "noise": {
        "patterns": noise.NOISE_PATTERNS, "suites": noise.NOISE_SUITES}}
    begin = getattr(slave, first)
    starts = [threading.Thread(target=begin, daemon=True,
                               args=() if first == "start_handshake" else (offer,)),
              threading.Thread(target=slave.start_noise_handshake, daemon=True,
                               args=(offer,))]
    starts[0].start()
    _wait(lambda: made, "the first start")
    starts[1].start()
    for thread in starts:
        thread.join(LIMIT)
        assert not thread.is_alive()
    assert [message.msg_type for message in client.sent] == ["shake"]
    assert not slave.deriving_key


def test_a_direct_start_while_the_key_thread_derives_sends_nothing(start, derivation):  # noqa: F811
    master, driver = start(_Sync)
    master.answering = True
    driver.connect()
    _wait(lambda: derivation.calls, "the derivation")
    slave = driver.client.protocol
    direct = threading.Thread(target=slave.start_noise_handshake, daemon=True,
                              args=(slave._server_handshake_payload,))
    direct.start()
    direct.join(1)
    derivation.ready.set()
    direct.join(LIMIT)
    _has_session(driver, master)
    _assert_no_failed_handshake(master)


def test_a_stale_key_on_disk_is_not_a_wrong_password(start, derivation):  # noqa: F811
    master, driver = start(_Sync)
    master.answering = True
    derivation.ready.set()
    identity = driver.client.identity
    identity.password = PASSWORD
    identity.save()
    noise.save_cached_psk(identity.noise_key, NODE_ID, bytes(32), KEY)
    driver.connect()
    _wait(lambda: len(master.connections) == 2, "the second connection")
    assert driver.client.protocol._noise_auth_failure is None
    _has_session(driver, master)
