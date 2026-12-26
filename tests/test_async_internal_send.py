"""The clients send what the local bus asks them to send upstream."""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from json_database import JsonStorage
from ovos_bus_client import Message
from ovos_utils.fakebus import FakeBus
from websockets.asyncio.server import serve

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.protocol import HiveMindSlaveProtocol
from test_client import _make_client

LIMIT = 30  # seconds: only a hang or a defect reaches it

UPSTREAM = Message("hive.send.upstream", {
    "msg_type": "escalate",
    "payload": {"msg_type": "bus", "payload": {"type": "x", "data": {}}}})
REPLY = Message("speak", {"utterance": "x"}, {"destination": "server"})
OTHER = Message("some.event", {"a": 1})

SURFACES = pytest.mark.parametrize("same_bus, message, surfaces", [
    (False, REPLY, True), (True, OTHER, True), (True, REPLY, False),
], ids=["own-bus", "not-for-the-server", "for-the-server"])


@pytest.fixture
async def link(tmp_path):
    """A connected client on a session, its local bus and the sent frames."""
    frames = asyncio.Queue()

    async def handler(ws):
        async for frame in ws:
            await frames.put(frame)

    identity = NodeIdentity(identity_file=JsonStorage(
        str(tmp_path / "_identity.json"), disable_lock=True))
    identity.private_key = str(tmp_path / "key.pem")
    identity.create_keys()
    bus = FakeBus()
    async with serve(handler, "127.0.0.1", 0) as server:
        client = AsyncHiveMessageBusClient(
            key="k", password="correct-horse-battery-staple-92",
            host="ws://127.0.0.1", identity=identity,
            port=server.sockets[0].getsockname()[1])
        client.wait_for_handshake = _no_wait
        await client.connect(bus, site_id="s")
        client.noise_transport = SimpleNamespace(
            encrypt_frame=lambda frame: frame)
        client.handshake_event.set()
        client.protocol.internal_protocol.node_id = "server"
        yield client, bus, frames
        await client.close()


async def _no_wait(**_):
    """The session is set by hand."""


@pytest.mark.parametrize("message, msg_type, share_bus", [
    (UPSTREAM, "escalate", False), (REPLY, "bus", False), (OTHER, "shared_bus", True),
], ids=["upstream", "reply", "shared-bus"])
@pytest.mark.parametrize("in_thread", [False, True], ids=["loop", "thread"])
async def test_a_local_message_reaches_the_server(link, message, msg_type,
                                                  share_bus, in_thread):
    client, bus, frames = link
    client.protocol.internal_protocol.share_bus = share_bus
    if in_thread:
        await asyncio.to_thread(bus.emit, message)
    else:
        bus.emit(message)
    frame = json.loads(await asyncio.wait_for(frames.get(), LIMIT))
    assert frame["msg_type"] == msg_type


async def _types_until(frames, msg_type, count):
    """The types of the received frames, up to ``count`` of ``msg_type``."""
    received = []
    while received.count(msg_type) < count:
        frame = json.loads(await asyncio.wait_for(frames.get(), LIMIT))
        received.append(frame["msg_type"])
    return received


async def test_a_reply_is_sent_once_when_both_buses_are_the_same(link):
    client, bus, frames = link
    client.internal_bus = bus
    bus.emit(REPLY)
    bus.emit(UPSTREAM)
    received = await _types_until(frames, "escalate", 1)
    # a copy of the reply leaves after the first escalate, before the second
    bus.emit(UPSTREAM)
    received += await _types_until(frames, "escalate", 1)
    assert received == ["bus", "escalate", "escalate"]


@SURFACES
async def test_emit_surfaces_a_message_that_is_not_sent_again(
        link, same_bus, message, surfaces):
    client, bus, frames = link
    if same_bus:
        client.internal_bus = bus
    seen = []
    client.on_mycroft(message.msg_type, seen.append)
    await client.emit(Message(message.msg_type, message.data, dict(message.context)))
    assert len(seen) == surfaces


async def test_a_message_after_the_loop_ended_does_not_stop_the_bus(link):
    client, bus, _ = link
    closed = asyncio.new_event_loop()
    closed.close()
    client.loop = closed
    seen = []
    bus.on(UPSTREAM.msg_type, seen.append)  # after the handler of the client
    with patch("hivemind_bus_client.protocol.LOG.error") as error:
        bus.emit(UPSTREAM)
    assert len(seen) == 1
    error.assert_called_once()


async def test_a_cancelled_send_is_silent(link, caplog):
    client, bus, _ = link
    client.handshake_event.clear()  # the send waits for the session
    before = asyncio.all_tasks()
    with patch("hivemind_bus_client.protocol.LOG.error") as error:
        bus.emit(REPLY)
        while not (tasks := asyncio.all_tasks() - before):
            await asyncio.sleep(0)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.sleep(0)
    error.assert_not_called()
    assert not [r for r in caplog.records if r.name == "concurrent.futures"]


@pytest.fixture
def sync_link():
    """A sync client on a session, and its local bus."""
    client = _make_client()
    client.client = MagicMock()
    client.connected_event.set()
    client.handshake_event.set()
    client.noise_transport = MagicMock()
    bus = FakeBus()
    HiveMindSlaveProtocol(client, identity=client.identity).bind(bus)
    client.protocol.internal_protocol.node_id = "server"
    return client, bus


def test_the_sync_client_sends_a_reply_once_when_both_buses_are_the_same(sync_link):
    client, bus = sync_link
    client.internal_bus = bus
    seen = []
    bus.on(REPLY.msg_type, seen.append)
    bus.emit(REPLY)
    assert client.noise_transport.send_message.call_count == 1
    assert len(seen) == 1


@SURFACES
def test_the_sync_emit_surfaces_a_message_that_is_not_sent_again(
        sync_link, same_bus, message, surfaces):
    client, bus = sync_link
    if same_bus:
        client.internal_bus = bus
    seen = []
    client.on_mycroft(message.msg_type, seen.append)
    client.emit(Message(message.msg_type, message.data, dict(message.context)))
    assert len(seen) == surfaces


async def test_a_failed_send_is_logged(link):
    client, bus, _ = link
    logged = asyncio.Event()

    def fail(_):
        raise ValueError("no")

    client.noise_transport.encrypt_frame = fail
    with patch("hivemind_bus_client.protocol.LOG.error",
               side_effect=lambda _: logged.set()):
        bus.emit(REPLY)
        await asyncio.wait_for(logged.wait(), LIMIT)
