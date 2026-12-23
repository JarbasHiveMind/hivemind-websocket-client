"""A CASCADE request of one client, on the bus of another client."""
from threading import Event

import pytest
from hivescope import TopologyBuilder
from ovos_bus_client.message import Message
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client.message import HiveMessage, HiveMessageType

from .test_multi_client import PASSWORD_A, PASSWORD_B, _make_client


@pytest.fixture
def asker_and_satellite():
    b = TopologyBuilder()
    m = b.add_master("M0", use_loopback=True)
    m.register_satellite("key-a", password=PASSWORD_A)
    m.register_satellite("key-b", password=PASSWORD_B)
    clients = []
    satellite_bus = FakeBus()
    try:
        b.start_all()
        for key, password, name, bus in (("key-a", PASSWORD_A, "asker", FakeBus()),
                                         ("key-b", PASSWORD_B, "satellite", satellite_bus)):
            client = _make_client(m.network_protocol.url, key, password, name)
            clients.append(client)
            client.connect(bus=bus, site_id=name)
            client.wait_for_handshake(timeout=10)
        yield (*clients, satellite_bus)
    finally:
        for client in clients:
            client.close()
        b.stop_all()


def _send_request(asker, satellite, satellite_bus):
    """Send the request. Return the events "a CASCADE handler ran" and
    "the message is on the bus of the satellite"."""
    handler_ran, on_bus = Event(), Event()
    satellite.protocol.cascade_timeout = 0.1
    satellite.on(HiveMessageType.CASCADE, lambda message: handler_ran.set())
    satellite_bus.on("any.message", lambda message: on_bus.set())
    asker.emit(HiveMessage(HiveMessageType.CASCADE,
                           HiveMessage(HiveMessageType.BUS, Message("any.message", {}))))
    return handler_ran, on_bus


def test_a_cascade_handler_of_the_application_gets_the_request(asker_and_satellite):
    handler_ran, _ = _send_request(*asker_and_satellite)
    assert handler_ran.wait(5)


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="hivemind-websocket-client#406")
def test_a_cascade_request_does_not_reach_the_bus_of_a_satellite(asker_and_satellite):
    handler_ran, on_bus = _send_request(*asker_and_satellite)
    if not handler_ran.wait(5):
        pytest.fail("the request did not arrive")
    assert not on_bus.wait(1)
