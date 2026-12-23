"""A poll of the previous session does not disturb a new HTTP connect()."""
import threading
from unittest.mock import MagicMock

import pytest
import requests
from ovos_utils.fakebus import FakeBus
from test_no_cleartext_before_handshake import _Http, start  # noqa: F401 - a fixture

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
    """A connected client, and a function that connects it again."""
    master, driver = start(_Http)
    master.answer()
    client = driver.client
    protocol = HiveMindSlaveProtocol(client)

    def connect():
        client.connect(bus=FakeBus(), protocol=protocol, site_id="s",
                       handshake_max_retries=2)

    connect()
    return client, connect


@pytest.mark.parametrize("disconnect", [False, True], ids=["live", "disconnected"])
@pytest.mark.parametrize("poll_in_flight", [False, pytest.param(True, marks=pytest.mark.xfail(
    strict=True, raises=ConnectionRefusedError,
    reason="hivemind-websocket-client#394"))], ids=["idle", "in-flight"])
def test_a_second_connect_receives_the_offer(connected, monkeypatch, poll_in_flight, disconnect):
    client, connect = connected
    if poll_in_flight:
        assert _hold_the_next_poll(monkeypatch).wait(5)
    if disconnect:
        client.disconnect()
    connect()
    assert client.handshake_event.is_set()


@pytest.mark.xfail(strict=True, raises=ConnectionRefusedError,
                   reason="hivemind-websocket-client#394")
def test_an_error_of_the_previous_session_does_not_end_the_new_one(connected, monkeypatch):
    client, connect = connected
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
