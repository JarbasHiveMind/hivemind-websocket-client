"""The clients leave no handler on the bus of the application."""
import threading

import pytest
from ovos_bus_client import Message
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol
from test_no_cleartext_before_handshake import (  # noqa: F401 - start is a fixture
    LIMIT,
    _Async,
    _Http,
    _Sync,
    _wait,
    start,
)

TOPICS = ("message", "hive.send.upstream")
UPSTREAM = Message("hive.send.upstream", {
    "msg_type": "escalate",
    "payload": {"msg_type": "bus", "payload": {"type": "x", "data": {}}}})

every_client = pytest.mark.parametrize("driver_class", [_Sync, _Async, _Http])


class _Bus(FakeBus):
    """Counts the handlers of each topic through on() and remove()."""

    def __init__(self):
        self.handlers = []
        super().__init__()

    def on(self, msg_type, handler):
        self.handlers.append((msg_type, handler))
        super().on(msg_type, handler)

    def remove(self, msg_type, handler):
        self.handlers.remove((msg_type, handler))
        super().remove(msg_type, handler)

    def count(self):
        return [sum(t == topic for t, _ in self.handlers) for topic in TOPICS]


def _connect(driver, bus, protocol=None):
    kwargs = dict(bus=bus, protocol=protocol, site_id="s",
                  handshake_max_retries=LIMIT)
    if isinstance(driver, _Async):
        driver._run(driver.client.connect(**kwargs)).result(LIMIT)
    else:
        driver.client.connect(**kwargs)


def _close(driver):
    if isinstance(driver, _Async):
        driver._run(driver.client.close()).result(LIMIT)
    elif isinstance(driver, _Http):
        driver.client.shutdown()
    else:
        driver.client.close()


def _last_session(master):
    _wait(lambda: master.connections[-1].transport is not None, "the session")
    return master.connections[-1]


@every_client
def test_close_removes_only_the_handlers_of_the_client(start, driver_class):  # noqa: F811
    master, driver = start(driver_class)
    master.answer()
    bus = _Bus()
    seen = []
    for topic in TOPICS:
        bus.on(topic, seen.append)
    _connect(driver, bus)
    assert bus.count() == [2, 2]

    _close(driver)
    assert bus.count() == [1, 1]
    bus.emit(UPSTREAM)
    assert len(seen) == 2


@every_client
def test_close_releases_the_bus_when_the_server_does_not_answer(start, driver_class):  # noqa: F811
    _, driver = start(driver_class)
    bus = _Bus()

    def connect():
        try:
            _connect(driver, bus)
        except Exception:  # noqa: BLE001 - the test closes the client
            pass

    threading.Thread(target=connect, daemon=True).start()
    _wait(lambda: bus.count() == [1, 1], "the handlers of the client")
    _close(driver)
    assert bus.count() == [0, 0]


def test_disconnect_of_the_http_client_releases_the_bus(start):  # noqa: F811
    master, driver = start(_Http)
    master.answer()
    bus = _Bus()
    _connect(driver, bus)
    driver.client.disconnect()
    assert bus.count() == [0, 0]


@pytest.mark.parametrize("reuse_protocol", [False, True], ids=["default", "same"])
@pytest.mark.parametrize("driver_class, close", [
    # the running sync client refuses a second connect(), and shutdown() ends
    # the thread of the HTTP client for good
    (_Async, False), (_Http, False), (_Sync, True), (_Async, True)])
def test_a_second_connect_adds_no_handler(start, driver_class, reuse_protocol, close):  # noqa: F811
    master, driver = start(driver_class)
    master.answer()
    bus = _Bus()
    protocol = HiveMindSlaveProtocol(driver.client) if reuse_protocol else None
    for _ in range(3):
        _connect(driver, bus, protocol)
        assert bus.count() == [1, 1]
        if close:
            _close(driver)
    if close:
        _connect(driver, bus, protocol)
    session = _last_session(master)

    # one copy of a message from the server
    delivered = []
    bus.on("speak", delivered.append)
    _send(session, Message("speak", {"utterance": "x"}))
    last = threading.Event()
    bus.on("last", lambda _: last.set())
    _send(session, Message("last", {}))
    assert last.wait(LIMIT)
    assert len(delivered) == 1

    if driver_class is not _Async:
        bus.emit(UPSTREAM)
        driver.emit(Message("end", {}))
        _wait(lambda: HiveMessageType.BUS in session.types(), "the last message")
        assert session.types().count(HiveMessageType.ESCALATE) == 1


def _send(session, message):
    frame = HiveMessage(HiveMessageType.BUS, message).serialize()
    session.transport.send_message(frame, session.send)


def test_a_refused_second_connect_of_the_sync_client_changes_nothing(start):  # noqa: F811
    master, driver = start(_Sync)
    master.answer()
    bus = _Bus()
    _connect(driver, bus)
    with pytest.raises(RuntimeError, match="already running"):
        _connect(driver, bus)
    assert bus.count() == [1, 1]
    bus.emit(Message("speak", {}, {"destination": "stalling-master"}))
    session = _last_session(master)
    _wait(lambda: HiveMessageType.BUS in session.types(), "the reply")
