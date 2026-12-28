"""An answer never puts a ``hive.send.*`` message on the bus of this node."""
import time
from unittest.mock import MagicMock

import pytest
from ovos_bus_client.message import Message

from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol


@pytest.mark.parametrize("label", [HiveMessageType.CASCADE, HiveMessageType.QUERY])
@pytest.mark.parametrize("topic", ["hive.send.upstream", "hive.send.downstream"])
def test_only_the_other_parts_of_the_answer_reach_the_bus(label, topic):
    slave = HiveMindSlaveProtocol(hm=MagicMock(session_id="s"),
                                  identity=MagicMock(spec=NodeIdentity),
                                  site_id="kitchen", cascade_timeout=0.05)
    slave.internal_protocol = MagicMock()
    handler = {HiveMessageType.CASCADE: slave.handle_cascade,
               HiveMessageType.QUERY: slave.handle_query}[label]
    for msg_type in ("speak", topic, "speak"):
        handler(HiveMessage(label, HiveMessage(HiveMessageType.BUS, Message(msg_type, {})),
                            metadata={"query_id": "q", "responder_peer": "x",
                                      "is_response": True}))
    time.sleep(0.3)
    on_bus = [c.args[0].msg_type for c in slave.internal_protocol.bus.emit.call_args_list]
    assert on_bus == ["speak", "speak"]


def test_the_selection_callback_does_not_get_a_send_request():
    offered = []
    slave = HiveMindSlaveProtocol(hm=MagicMock(session_id="s"),
                                  identity=MagicMock(spec=NodeIdentity),
                                  site_id="kitchen", cascade_timeout=0.05,
                                  cascade_select_callback=offered.extend)
    slave.internal_protocol = MagicMock()
    for msg_type in ("hive.send.upstream", "speak"):
        slave.handle_cascade(HiveMessage(
            HiveMessageType.CASCADE,
            HiveMessage(HiveMessageType.BUS, Message(msg_type, {})),
            metadata={"query_id": "q", "responder_peer": "x", "is_response": True}))
    time.sleep(0.3)
    assert [m.payload.payload.msg_type for m in offered] == ["speak"]
