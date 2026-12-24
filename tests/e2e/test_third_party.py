"""Two satellites and a server exchange ``3rdparty`` messages of an application."""
import pytest

from hivescope import Link, TopologyBuilder

from hivemind_bus_client.decorators import on_propagate
from hivemind_bus_client.message import HiveMessage

PAYLOAD = {"app": "chess", "move": "e4"}


@pytest.fixture
def hive():
    topology = TopologyBuilder()
    master = topology.add_master("M0")
    first = topology.add_satellite("S0", master, link=Link())
    second = topology.add_satellite("S1", master, link=Link())
    topology.start_all()
    yield master, first, second
    topology.stop_all()


@pytest.mark.xfail(strict=True, raises=ImportError,
                   reason="hivemind-websocket-client#431")
def test_the_server_sends_a_third_party_message_to_one_satellite(hive):
    from hivemind_bus_client.decorators import on_third_party
    master, first, second = hive
    got_first, got_second = [], []

    @on_third_party(bus=first.shim)
    def handle_first(message):
        got_first.append(message.payload)

    @on_third_party(bus=second.shim)
    def handle_second(message):
        got_second.append(message.payload)

    master.send_to_satellite(first.peer, HiveMessage("3rdparty", PAYLOAD))
    master.send_to_satellite(first.peer, HiveMessage("3rdparty", PAYLOAD))

    assert got_first == [PAYLOAD, PAYLOAD]
    assert got_second == []


@pytest.mark.xfail(strict=True, raises=ValueError,
                   reason="hivemind-websocket-client#431")
def test_a_propagated_third_party_message_reaches_the_other_satellite(hive):
    master, first, second = hive
    got_first, got_second = [], []

    @on_propagate("3rdparty", bus=first.shim)
    def handle_first(message):
        got_first.append(message.payload)

    @on_propagate("3rdparty", bus=second.shim)
    def handle_second(message):
        got_second.append(message.payload)

    first.send(HiveMessage("propagate", HiveMessage("3rdparty", PAYLOAD)))

    assert got_second == [PAYLOAD]
    assert got_first == []
