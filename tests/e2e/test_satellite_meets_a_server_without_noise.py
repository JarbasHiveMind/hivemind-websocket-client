"""A satellite that pinned its server meets a machine that offers no Noise.

HIVEMIND-CRYPTO-1 §3.5: the server must show the pinned key on every later
handshake, and the legacy handshake shows no key.
"""
import pytest
from hivescope import Link, RawServer, TopologyBuilder
from hivescope.assertions import assert_destination_routed
from hivescope.node import SatelliteNode
from ovos_bus_client.message import Message
from ovos_bus_client.session import Session

from hivemind_bus_client.message import HiveMessageType

ALLOWED = ["recognizer_loop:utterance", "speak"]


@pytest.fixture
def hive():
    b = TopologyBuilder()
    master = b.add_master("M0")
    satellites = [b.add_satellite(name, master, link=Link(), allowed_types=ALLOWED)
                  for name in ("S0", "S1")]
    b.start_all()
    server = RawServer()
    try:
        yield master, *satellites, server
    finally:
        server.cleanup()
        b.stop_all()


def _ask(master, satellite, session_id):
    """The request of this satellite, as it is on the OVOS bus."""
    master.agent_protocol.clear()
    satellite.send(Message("recognizer_loop:utterance", {"utterances": ["hello"]},
                           {"session": Session(session_id, lang="pt-PT").serialize()}))
    arrived = master.agent_protocol.last_injected("recognizer_loop:utterance")
    assert arrived is not None
    assert arrived.context["source"] == satellite.peer
    assert arrived.context["session"]["lang"] == "pt-PT"
    return arrived


def _offer_protocol_2(satellite, server):
    satellite.disconnect()
    satellite.connect(server, link=satellite.link)
    server.send_hello()
    server.send_offer(max_protocol_version=2, noise=None, handshake=True, password=True)


def test_the_pinned_satellite_sends_nothing_and_keeps_its_pin(hive):
    master, first, second, server = hive
    pins = dict(first.identity.pinned_noise_keys)
    assert list(pins) == [first.slave_protocol._noise_pin_id]

    _offer_protocol_2(first, server)

    assert list(server.frames) == []
    assert server.closed is not None
    assert "forget-server" in first.shim._auth_rejected
    assert first.identity.pinned_noise_keys == pins

    # the other satellite is not affected, and the first one works with the
    # real server after a restart
    _ask(master, second, "of-second")
    restarted = SatelliteNode.create("S0", identity=first.identity)
    restarted.connect(master, link=Link(), register=False)
    request = _ask(master, restarted, "of-first")
    master.emit_on_bus(request.reply("speak", {"utterance": "only for S0"}))
    assert_destination_routed(master, restarted, other_satellites=[second],
                              msg_type=HiveMessageType.BUS.value)


def test_a_satellite_that_forgot_the_pin_starts_the_legacy_handshake(hive):
    _, first, _, server = hive
    first.identity.forget_noise_key(first.slave_protocol._noise_pin_id)

    _offer_protocol_2(first, server)

    assert "envelope" in server.read().payload
