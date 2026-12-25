"""The async client acts on a handshake message that it could not send.

The protocol sends its messages in tasks, so no caller sees their errors.
"""
import asyncio
import gc
from types import SimpleNamespace

import pytest
from test_no_cleartext_before_handshake import (  # noqa: F401
    LIMIT,
    _Async,
    _utterance,
    _wait,
    start,
)

from hivemind_bus_client import protocol
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol


@pytest.fixture
def errors(monkeypatch):
    lines = []
    monkeypatch.setattr(protocol.LOG, "error", lines.append)
    return lines


@pytest.mark.parametrize("nth, msg_type", [
    (0, HiveMessageType.HANDSHAKE),
    (1, HiveMessageType.HANDSHAKE),
    (2, HiveMessageType.HELLO),
], ids=["message 1", "message 3", "HELLO"])
def test_a_failed_send_ends_the_connection(start, errors, nth, msg_type):  # noqa: F811
    master, driver = start(_Async)
    master.answering = True
    client = driver.client
    emit, closed, sent = client.emit, [], []

    async def failing_emit(message, *args, **kwargs):
        sent.append(message.msg_type)
        if len(sent) == nth + 1:
            raise OSError("no route")
        await emit(message, *args, **kwargs)

    client.emit = failing_emit
    client.emitter.on("close", lambda *_: closed.append(True))
    driver.connect()
    _wait(lambda: closed, "the close")
    assert sent[nth] == msg_type
    assert not client.connected_event.is_set()
    assert errors == [f"could not send {msg_type} to HiveMind: OSError('no route')"]

    driver.connect()  # the connection that follows works
    _wait(lambda: len(master.connections) == 2
          and master.connections[1].types() == [HiveMessageType.HELLO], "the session")
    assert client.connected_event.is_set()
    assert len(closed) == 1


def _protocol(emit):
    closes = []

    async def close_connection():
        closes.append(True)

    client = SimpleNamespace(emit=emit, close_connection=close_connection)
    return HiveMindSlaveProtocol(client), closes


async def test_a_send_of_a_closed_connection_does_not_end_the_next_one(errors):
    async def emit(_):
        await asyncio.sleep(0.05)
        raise OSError("old socket")

    slave, closes = _protocol(emit)
    send = slave._emit(HiveMessage(HiveMessageType.HANDSHAKE, {}))
    await asyncio.sleep(0)
    slave.connection_closed()
    await asyncio.wait({send}, timeout=LIMIT)
    await asyncio.sleep(0)
    assert send.cancelled()
    assert (closes, errors) == ([], [])


async def test_another_failed_message_keeps_the_connection(errors):
    async def emit(_):
        raise OSError("no")

    slave, closes = _protocol(emit)
    slave._emit(HiveMessage(HiveMessageType.BUS, _utterance()))
    await asyncio.sleep(0.01)
    assert closes == []
    assert errors == [
        f"could not send {HiveMessageType.BUS} to HiveMind: OSError('no')"]


async def test_a_waiting_send_is_not_collected():
    ended = []

    async def emit(_):
        try:
            await asyncio.get_running_loop().create_future()
        finally:
            ended.append(True)

    slave, _ = _protocol(emit)
    slave._emit(HiveMessage(HiveMessageType.HANDSHAKE, {}))
    await asyncio.sleep(0)
    gc.collect()
    assert ended == []
    slave.connection_closed()
    await asyncio.sleep(0.01)
    assert ended == [True]
