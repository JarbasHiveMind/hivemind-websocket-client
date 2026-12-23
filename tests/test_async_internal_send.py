"""The async client sends what the local bus asks it to send upstream."""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from json_database import JsonStorage
from ovos_bus_client import Message
from ovos_utils.fakebus import FakeBus
from websockets.asyncio.server import serve

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity

LIMIT = 30  # seconds: only a hang or a defect reaches it

UPSTREAM = Message("hive.send.upstream", {
    "msg_type": "escalate",
    "payload": {"msg_type": "bus", "payload": {"type": "x", "data": {}}}})
REPLY = Message("speak", {"utterance": "x"}, {"destination": "server"})
OTHER = Message("some.event", {"a": 1})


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


async def test_a_reply_is_sent_once_when_both_buses_are_the_same(link):
    client, bus, frames = link
    client.internal_bus = bus
    bus.emit(REPLY)
    bus.emit(UPSTREAM)  # it arrives after every copy of the reply
    received = []
    while "escalate" not in received:
        frame = json.loads(await asyncio.wait_for(frames.get(), LIMIT))
        received.append(frame["msg_type"])
    assert received == ["bus", "escalate"]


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
