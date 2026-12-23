"""The HELLO declares a pipeline only when somebody configured one.

The server keeps the session of the HELLO for each message of the connection.
A pipeline that only comes from the ``mycroft.conf`` that ``ovos-config`` ships
would replace the pipeline that the operator of the server configured.
"""
import pytest
from hivescope import Link, TopologyBuilder
from ovos_config.config import Configuration

OWN_PIPELINE = ["ovos-padatious-pipeline-plugin-high",
                "ovos-fallback-pipeline-plugin-low"]


def _configure_pipeline(pipeline):
    configuration = Configuration()
    configuration["intents"] = {**configuration["intents"], "pipeline": pipeline}


@pytest.fixture
def sessions():
    """The session in the HELLO of a satellite with a pipeline of its own, and
    of a satellite that has only the shipped configuration."""
    shipped = Configuration.default["intents"]["pipeline"]
    topology = TopologyBuilder()
    master = topology.add_master("M0")
    first = topology.add_satellite("S0", master, link=Link())
    try:
        _configure_pipeline(OWN_PIPELINE)
        topology.start_all()
        _configure_pipeline(shipped)
        second = topology.add_satellite("S1", master, link=Link())
        topology.start_all()
        yield [hello.payload["session"] for hello in
               master.recorder.received("hello", direction="in")], first, second
    finally:
        _configure_pipeline(shipped)
        topology.stop_all()


def test_a_configured_pipeline_is_declared(sessions):
    (declared, _), first, _ = sessions
    assert declared["session_id"] == first.shim.session_id
    assert declared["pipeline"] == OWN_PIPELINE


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#420")
def test_the_shipped_pipeline_is_not_declared(sessions):
    (_, declared), _, second = sessions
    assert declared["session_id"] == second.shim.session_id
    assert declared["location"]
    assert "pipeline" not in declared
