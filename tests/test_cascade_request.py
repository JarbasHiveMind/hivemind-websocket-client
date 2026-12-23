"""A satellite ignores a CASCADE request.

HIVEMIND-MSG-1 §5.2: ``is_response`` is the key a node reads first. It is true
on an answer, and absent or false on a request.
"""
import time
from unittest.mock import MagicMock

import pytest
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol
from ovos_bus_client.message import Message


def _bus_messages_after_cascade(metadata):
    slave = HiveMindSlaveProtocol(hm=MagicMock(session_id="s"),
                                  identity=MagicMock(spec=NodeIdentity),
                                  site_id="kitchen", cascade_timeout=0.05)
    slave.internal_protocol = MagicMock()
    inner = HiveMessage(HiveMessageType.BUS, Message("any.message", {}))
    slave.handle_cascade(HiveMessage(HiveMessageType.CASCADE, inner, metadata=metadata))
    time.sleep(0.3)
    return [c.args[0].msg_type for c in slave.internal_protocol.bus.emit.call_args_list]


def test_control_a_cascade_answer_reaches_the_bus():
    assert _bus_messages_after_cascade({"query_id": "q", "is_response": True}) == ["any.message"]


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="hivemind-websocket-client#406")
@pytest.mark.parametrize("metadata", [None, {"query_id": "q"},
                                      {"query_id": "q", "is_response": False}],
                         ids=["no-metadata", "no-key", "false"])
def test_a_cascade_request_does_not_reach_the_bus(metadata):
    assert _bus_messages_after_cascade(metadata) == []
