"""A poll of the previous session does not disturb a new HTTP connect()."""
import threading
import time
from unittest.mock import MagicMock

import pytest
import requests
from ovos_bus_client.message import Message
from ovos_utils.fakebus import FakeBus
from test_no_cleartext_before_handshake import _Http, start  # noqa: F401 - a fixture

from hivemind_bus_client.message import HiveMessage
from hivemind_bus_client.protocol import HiveMindSlaveProtocol


def _hold_the_next_poll(monkeypatch):
    """Keep one poll in flight until the server made its next offer.

    Returns an event that is set when the poll starts.
    """
    get, post = requests.get, requests.post
    started, offered, answered = (threading.Event() for _ in range(3))

    def slow_get(url, **kwargs):
        if not url.endswith("/get_messages") or started.is_set():
            return get(url, **kwargs)
        started.set()
        offered.wait(2)  # no offer comes when connect() waits for this poll
        response = get(url, **kwargs)
        answered.set()
        return response

    def slow_post(url, **kwargs):
        response = post(url, **kwargs)
        if url.endswith("/connect"):
            offered.set()  # HELLO and HANDSHAKE are in the queue
            answered.wait(5)
            threading.Event().wait(0.3)
        return response

    monkeypatch.setattr(requests, "get", slow_get)
    monkeypatch.setattr(requests, "post", slow_post)
    return started


@pytest.fixture
def connected(start):  # noqa: F811
    """A connected client, a function that connects it again, and the server."""
    master, driver = start(_Http)
    master.answer()
    client = driver.client
    protocol = HiveMindSlaveProtocol(client)

    def connect(bus=None):
        client.connect(bus=bus or FakeBus(), protocol=protocol, site_id="s",
                       handshake_max_retries=2)

    connect()
    return client, connect, master


def _send(master, topic):
    """The server sends a bus message on the live session."""
    connection = master.connections[-1]
    connection.transport.send_message(
        HiveMessage("bus", Message(topic)).serialize(), connection.send)


@pytest.mark.parametrize("disconnect", [False, True], ids=["live", "disconnected"])
@pytest.mark.parametrize("poll_in_flight", [False, True], ids=["idle", "in-flight"])
def test_a_second_connect_receives_the_offer(connected, monkeypatch, poll_in_flight, disconnect):
    client, connect, _ = connected
    if poll_in_flight:
        assert _hold_the_next_poll(monkeypatch).wait(5)
    if disconnect:
        client.disconnect()
    connect()
    assert client.handshake_event.is_set()


def test_an_error_of_the_previous_session_does_not_end_the_new_one(connected, monkeypatch):
    client, connect, _ = connected
    get, wait_for_handshake = requests.get, client.wait_for_handshake
    started, reconnected = threading.Event(), threading.Event()

    def late_error(url, **kwargs):
        if started.is_set():
            return get(url, **kwargs)
        started.set()
        reconnected.wait(2)  # not set when connect() waits for this poll
        return MagicMock(json=lambda: {"error": "Client is not connected"})

    def wait(**kwargs):
        reconnected.set()
        wait_for_handshake(**kwargs)

    monkeypatch.setattr(requests, "get", late_error)
    monkeypatch.setattr(client, "wait_for_handshake", wait)
    assert started.wait(5)
    connect()
    assert client.connected.is_set()
    assert client.handshake_event.is_set()


def test_a_message_of_the_previous_session_does_not_reach_the_new_one(connected, monkeypatch):
    client, connect, master = connected
    on_message, wait_for_handshake = client.on_message, client.wait_for_handshake
    dispatching, reconnected = threading.Event(), threading.Event()

    def slow_dispatch(frame):
        if isinstance(frame, bytes) and not dispatching.is_set():
            dispatching.set()
            reconnected.wait(2)  # not set when connect() waits for this poll
        on_message(frame)

    def wait(**kwargs):
        reconnected.set()
        wait_for_handshake(**kwargs)

    monkeypatch.setattr(client, "on_message", slow_dispatch)
    monkeypatch.setattr(client, "wait_for_handshake", wait)
    _send(master, "old.answer")
    assert dispatching.wait(5)
    connect()
    assert client.connected.is_set()
    assert client.handshake_event.is_set()


def test_the_end_of_the_previous_session_does_not_release_the_new_bus(connected, monkeypatch):
    client, connect, _ = connected
    get, post, bind = requests.get, requests.post, client.protocol.bind
    failed, disconnecting, bound = (threading.Event() for _ in range(3))

    def one_error(url, **kwargs):
        if failed.is_set():
            return get(url, **kwargs)
        failed.set()
        return MagicMock(json=lambda: {"error": "Client is not connected"})

    def slow_disconnect(url, **kwargs):
        if url.endswith("/disconnect") and not disconnecting.is_set():
            disconnecting.set()
            bound.wait(1)  # not set when connect() waits for this poll
        return post(url, **kwargs)

    def record_bind(bus):
        bind(bus)
        bound.set()

    monkeypatch.setattr(requests, "get", one_error)
    monkeypatch.setattr(requests, "post", slow_disconnect)
    monkeypatch.setattr(client.protocol, "bind", record_bind)
    assert disconnecting.wait(5)
    bus = FakeBus()
    connect(bus)
    assert client.handshake_event.is_set()
    assert bus.ee.listeners("hive.send.upstream"), "the application bus lost its handlers"


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="hivemind-websocket-client#394")
def test_connect_does_not_wait_for_a_message_of_the_previous_session(connected, monkeypatch):
    """The application holds a lock in connect(), and its handler takes that lock."""
    client, connect, master = connected
    get = requests.get
    application_lock, polled, result = threading.Lock(), threading.Event(), []

    def handler(_):
        with application_lock:
            pass

    def slow_get(url, **kwargs):
        response = get(url, **kwargs)
        if not polled.is_set() and response.json().get("b64_messages"):
            polled.set()
            deadline = time.monotonic() + 2
            while client.connected.is_set() and time.monotonic() < deadline:
                time.sleep(0.01)  # until connect() ends the previous session
        return response

    def reconnect():
        try:
            connect()
            result.append("connected")
        except Exception as e:
            result.append(e)

    client.on_mycroft("speak", handler)
    monkeypatch.setattr(requests, "get", slow_get)
    _send(master, "speak")
    assert polled.wait(5)
    application = threading.Thread(target=reconnect, daemon=True)
    with application_lock:
        application.start()
        application.join(20)
        assert result == ["connected"], "connect() waits for the handler"
