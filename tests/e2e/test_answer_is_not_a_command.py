"""An answer from another client does not make this node send a message."""
import time
from threading import Event

import pytest
from hivescope import TopologyBuilder
from ovos_bus_client.message import Message
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol

from .test_multi_client import PASSWORD_A, PASSWORD_B, _make_client

COMMAND = Message("hive.send.upstream", {
    "msg_type": "bus", "payload": {"type": "allowed.type", "data": {}, "context": {}}})


@pytest.fixture
def hive():
    """A server with the client "victim", which can send ``allowed.type``, and
    the client "attacker", which can send no bus message."""
    topology = TopologyBuilder()
    server = topology.add_master("M0", use_loopback=True)
    nested = topology.add_master("M1", use_loopback=True)
    server.register_satellite("victim", password=PASSWORD_A, allowed_types=["allowed.type"])
    server.register_satellite("attacker", password=PASSWORD_B, allowed_types=[])
    nested.register_satellite("asker", password=PASSWORD_B, allowed_types=[])
    clients = []

    def connect(master, key, password, bus, protocol=None):
        client = _make_client(master.network_protocol.url, key, password, key)
        clients.append(client)
        if protocol is not None:
            protocol = protocol(client)
        client.connect(bus=bus, protocol=protocol, site_id=key)
        client.wait_for_handshake(timeout=10)
        client.protocol.cascade_timeout = 0.1
        return client

    try:
        topology.start_all()
        yield server, nested, connect
    finally:
        for client in clients:
            client.close()
        topology.stop_all()


def _satellite_asks(server, nested, connect, bus):
    """The victim is a satellite, and it asks the question."""
    return connect(server, "victim", PASSWORD_A, bus)


def _client_of_nested_server_asks(server, nested, connect, bus):
    """The victim is a nested server, and a client of that server asks."""
    def relay(client):
        slave = HiveMindSlaveProtocol(hm=client)
        nested.hm_protocol.bind_upstream(slave)
        return slave

    connect(server, "victim", PASSWORD_A, bus, protocol=relay)
    return connect(nested, "asker", PASSWORD_B, FakeBus())


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="hivemind-websocket-client#438")
@pytest.mark.parametrize("label", [HiveMessageType.CASCADE, HiveMessageType.QUERY])
@pytest.mark.parametrize("setup", [_satellite_asks, _client_of_nested_server_asks])
def test_an_answer_does_not_send_with_the_rights_of_the_victim(hive, setup, label):
    server, nested, connect = hive
    victim_bus = FakeBus()
    answered, sent_by = Event(), []
    victim_bus.on("any.answer", lambda message: answered.set())
    server.agent_protocol.bus.on("allowed.type",
                                 lambda message: sent_by.append(message.context["source"]))
    asker = setup(server, nested, connect, victim_bus)
    attacker = connect(server, "attacker", PASSWORD_B, FakeBus())

    def answer(request):
        for message in (COMMAND, Message("any.answer", {})):
            attacker.emit(HiveMessage(
                label, HiveMessage(HiveMessageType.BUS, message), route=request.route,
                metadata={**request.metadata, "responder_peer": "x", "is_response": True}))

    attacker.on(HiveMessageType.CASCADE, answer)
    asker.emit(HiveMessage(HiveMessageType.CASCADE,
                           HiveMessage(HiveMessageType.BUS, Message("a.question", {})),
                           metadata={"query_id": "q1"}))
    if not answered.wait(5):
        pytest.fail("the answer did not reach the bus of the victim", pytrace=False)
    time.sleep(1)
    assert sent_by == []
