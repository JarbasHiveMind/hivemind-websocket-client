"""The HELLO declares a pipeline only when somebody configured one.

The server decides if it uses the declared pipeline. On a server that does, a
pipeline that only comes from the ``mycroft.conf`` that ``ovos-config`` ships
would replace the pipeline that the operator of the server configured.
"""
import json

import pytest
from hivescope import Link, RawServer, SatelliteNode, TopologyBuilder
from ovos_config.config import Configuration
from ovos_config.locations import DEFAULT_CONFIG
from ovos_config.models import LocalConf
from poorman_handshake import PasswordHandShake

from hivemind_bus_client.encryption import decrypt_from_json
from hivemind_bus_client.message import HiveMessage, HiveMessageType

SHIPPED_PIPELINE = LocalConf(DEFAULT_CONFIG)["intents"]["pipeline"]
OWN_PIPELINE = ["ovos-padatious-pipeline-plugin-high",
                "ovos-fallback-pipeline-plugin-low"]


@pytest.fixture
def configure(tmp_path, monkeypatch):
    """Write the ``intents`` section of the user's ``mycroft.conf``."""
    # the layers of the host can hold a pipeline too
    for layer in ("distribution", "system", "remote", "assistant"):
        monkeypatch.setattr(Configuration, layer, LocalConf(None), raising=False)

    def write(intents):
        path = tmp_path / "mycroft.conf"
        path.write_text(json.dumps({"intents": intents}))
        # the merge writes the user's values into the default layer, so each
        # configuration needs a default layer of its own
        monkeypatch.setattr(Configuration, "default", LocalConf(DEFAULT_CONFIG))
        monkeypatch.setattr(Configuration, "xdg_configs", [LocalConf(str(path))])
    return write


def _noise_hello():
    """The session in the HELLO that a server gets after a Noise handshake."""
    topology = TopologyBuilder()
    master = topology.add_master("M0")
    topology.add_satellite("S0", master, link=Link())
    try:
        topology.start_all()
        return master.recorder.received("hello", direction="in")[-1].payload["session"]
    finally:
        topology.stop_all()


def _legacy_hello():
    """The session in the HELLO that a server without Noise gets."""
    server = RawServer()
    satellite = SatelliteNode.create("S0")
    try:
        satellite.connect(server, link=Link())
        server.send_hello()
        server.send_offer(max_protocol_version=1, noise=None, password=True)
        handshake = PasswordHandShake(server.identity.password)
        answer = handshake.generate_handshake()
        handshake.receive_handshake(server.read().payload["envelope"])
        server.send(HiveMessage(HiveMessageType.HANDSHAKE, {
            "envelope": answer, "encoding": "JSON-HEX", "cipher": "AES-GCM"}))
        hello = json.loads(decrypt_from_json(
            handshake.secret, server.frames.popleft(), encoding="JSON-HEX"))
        assert hello["msg_type"] == HiveMessageType.HELLO
        return hello["payload"]["session"]
    finally:
        satellite.disconnect()
        satellite.cleanup()
        server.cleanup()


@pytest.fixture(params=[_noise_hello, _legacy_hello], ids=["noise", "legacy"])
def hello(request):
    return request.param


@pytest.mark.parametrize("pipeline", [OWN_PIPELINE, SHIPPED_PIPELINE[::-1]],
                         ids=["own", "shipped-reordered"])
def test_a_configured_pipeline_is_declared(configure, hello, pipeline):
    configure({"pipeline": pipeline})
    assert hello()["pipeline"] == pipeline


@pytest.mark.parametrize("intents", [{}, {"pipeline": SHIPPED_PIPELINE}, {"pipeline": []}],
                         ids=["not-configured", "shipped", "empty"])
def test_the_shipped_pipeline_is_not_declared(configure, hello, intents):
    configure(intents)
    session = hello()
    assert session["location"]
    assert "pipeline" not in session


def test_two_satellites_declare_only_their_own(configure):
    topology = TopologyBuilder()
    master = topology.add_master("M0")
    first = topology.add_satellite("S0", master, link=Link())
    try:
        configure({"pipeline": OWN_PIPELINE})
        topology.start_all()
        configure({})
        second = topology.add_satellite("S1", master, link=Link())
        topology.start_all()
        sessions = {record.payload["session"]["session_id"]: record.payload["session"]
                    for record in master.recorder.received("hello", direction="in")}
    finally:
        topology.stop_all()
    assert sessions[first.shim.session_id]["pipeline"] == OWN_PIPELINE
    assert "pipeline" not in sessions[second.shim.session_id]
