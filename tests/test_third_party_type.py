"""The ``3rdparty`` message type: a message of an application that uses the hive.

HiveMind gives the payload no meaning. No HiveMind package sends the type, so
only these tests show that an application can.
"""
import pytest

from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.serialization import decode_bitstring, get_bitstring

PAYLOAD = {"app": "chess", "move": "e4"}


@pytest.mark.xfail(strict=True, raises=ValueError,
                   reason="hivemind-websocket-client#431")
def test_a_third_party_message_is_built_and_read_back():
    message = HiveMessage("3rdparty", PAYLOAD)

    read = HiveMessage.from_wire(message.serialize())

    assert read.msg_type == HiveMessageType.THIRDPRTY
    assert read.payload == PAYLOAD


@pytest.mark.xfail(strict=True, raises=ValueError,
                   reason="hivemind-websocket-client#431")
def test_a_binary_frame_carries_the_type_as_code_11():
    frame = get_bitstring("3rdparty", PAYLOAD, compressed=False)

    # start marker, versioned flag, then the 5-bit type code
    bits = frame.bin[frame.bin.index("1"):]
    assert int(bits[2:7], 2) == 11
    read = decode_bitstring(frame.tobytes())
    assert read.msg_type == HiveMessageType.THIRDPRTY
    assert read.payload == PAYLOAD


@pytest.mark.xfail(strict=True, raises=ValueError,
                   reason="hivemind-websocket-client#431")
def test_a_third_party_frame_without_a_payload_is_refused():
    assert HiveMessage.from_wire({"msg_type": "3rdparty", "payload": {}}).payload == {}

    with pytest.raises(ValueError, match="carries no payload"):
        HiveMessage.from_wire({"msg_type": "3rdparty"})
