"""No log above DEBUG carries the content of a message."""
import asyncio
from unittest.mock import MagicMock, patch

import pytest
from ovos_bus_client.message import Message

from hivemind_bus_client import client as sync_client
from hivemind_bus_client import protocol
from hivemind_bus_client.message import HiveMessage, HiveMessageType

from test_async_client import _ac, _bare_client

TEXT = "my private words"


@pytest.mark.asyncio
async def test_a_send_that_fails_logs_the_type_and_not_the_message():
    client = _bare_client()  # never connected
    client.loop = asyncio.get_running_loop()
    internal = protocol.HiveMindSlaveInternalProtocol.__new__(
        protocol.HiveMindSlaveInternalProtocol)
    internal.hm_bus = client

    async def no_wait(awaitable, timeout):
        awaitable.close()
        raise asyncio.TimeoutError

    logged = asyncio.Event()
    with patch.object(_ac.asyncio, "wait_for", no_wait), \
            patch.object(protocol.LOG, "error",
                         side_effect=lambda *a: logged.set()) as error:
        internal._emit(HiveMessage(HiveMessageType.BUS, Message(
            "recognizer_loop:utterance", {"utterances": [TEXT]})))
        # asyncio.wait_for is patched here, so wait without it
        for _ in range(100):
            if logged.is_set():
                break
            await asyncio.sleep(0.02)

    line = str(error.call_args)
    assert "bus" in line.lower()  # an enum prints differently per Python
    assert TEXT not in line


def _inner():
    return HiveMessage(HiveMessageType.BUS,
                       Message("speak", {"utterance": TEXT}))


@pytest.mark.parametrize("handler, message", [
    ("handle_illegal_msg", _inner()),
    ("handle_hello", HiveMessage(HiveMessageType.HELLO, {"note": TEXT})),
    ("handle_broadcast", HiveMessage(HiveMessageType.BROADCAST, _inner())),
    ("handle_propagate", HiveMessage(HiveMessageType.PROPAGATE, _inner())),
    ("handle_query", HiveMessage(HiveMessageType.QUERY, _inner())),
    ("handle_cascade", HiveMessage(HiveMessageType.CASCADE, _inner())),
    ("handle_intercom", HiveMessage(HiveMessageType.INTERCOM, {"note": TEXT})),
])
def test_a_received_message_is_not_logged_above_debug(handler, message):
    with patch.object(protocol, "LOG") as log:
        try:
            getattr(protocol.HiveMindSlaveProtocol, handler)(MagicMock(), message)
        except Exception:
            pass  # the stand-in protocol cannot act on the message

    lines = [str(call) for level in (log.info, log.warning, log.error)
             for call in level.call_args_list]
    assert lines
    assert TEXT not in " ".join(lines)


@pytest.mark.parametrize("parse, frame", [
    (HiveMessage.from_wire, {"note": TEXT}),
    (HiveMessage.deserialize, {"note": TEXT}),
])
def test_a_refused_frame_is_not_in_the_error(parse, frame):
    with pytest.raises(ValueError) as error:
        parse(frame)

    assert TEXT not in str(error.value)


@pytest.mark.parametrize("module", [_ac, sync_client])
def test_unused_binary_data_is_logged_without_its_text(module):
    with patch.object(module, "LOG") as log:
        module.BinaryDataCallbacks().handle_receive_tts(
            b"audio", TEXT, "en-US", "a.wav")
        module.BinaryDataCallbacks().handle_receive_file(b"data", TEXT)

    assert len(log.warning.call_args_list) == 2
    assert TEXT not in str(log.warning.call_args_list)
