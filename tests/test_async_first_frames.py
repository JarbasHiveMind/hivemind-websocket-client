"""The async client sends its last handshake frames before any other message.

The protocol sends them in tasks. The tests start ``emit()`` just before the
client reads the answer of the server, so the event loop runs it first.
"""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

from poorman_handshake import PasswordHandShake
from test_no_cleartext_before_handshake import (  # noqa: F401
    LIMIT,
    PASSWORD,
    _Async,
    _utterance,
    _wait,
    start,
)

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.encryption import decrypt_from_json
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol


def test_a_queued_message_does_not_pass_the_noise_handshake(start):  # noqa: F811
    master, driver = start(_Async)
    client = driver.client
    queued = []
    read = client.on_message

    def on_message(raw):
        if client.protocol.noise_handshake is not None and not queued:
            queued.append(asyncio.ensure_future(client.emit(_utterance())))
        read(raw)

    client.on_message = on_message
    master.answer()
    driver.connect()
    _wait(lambda: queued and queued[0].done(), "the utterance")
    assert queued[0].exception() is None

    connection = master.connections[0]
    _wait(lambda: len(connection.wire) > 1, "Noise message 3")
    assert isinstance(connection.wire[1], str), "an encrypted frame came first"
    _wait(lambda: len(connection.messages) == 2, "the session")
    assert connection.types() == [HiveMessageType.HELLO, HiveMessageType.BUS]


async def test_a_queued_message_does_not_pass_the_hello_of_protocol_2(monkeypatch):
    monkeypatch.setenv("HIVEMIND_DISABLE_PASSWORD_STRENGTH_CHECK", "1")
    sent = []

    async def send(frame):
        sent.append(frame)

    client = AsyncHiveMessageBusClient(
        key="k", password=PASSWORD, host="ws://127.0.0.1", port=1,
        identity=MagicMock(public_key="PUB", site_id="s"))
    client._ws = SimpleNamespace(send=send)
    client.connected_event.set()
    protocol = client.protocol = HiveMindSlaveProtocol(
        client, identity=client.identity, site_id="s")
    protocol.pswd_handshake = PasswordHandShake(PASSWORD)
    offer = protocol.pswd_handshake.generate_handshake()
    server = PasswordHandShake(PASSWORD)
    envelope = server.generate_handshake()
    server.receive_handshake(offer)

    queued = asyncio.ensure_future(client.emit(_utterance()))
    assert protocol.receive_handshake(envelope)
    await asyncio.wait_for(queued, LIMIT)

    messages = [json.loads(decrypt_from_json(
        server.secret, frame, cipher=client.cipher,
        encoding=client.json_encoding)) for frame in sent]
    assert [m["msg_type"] for m in messages] == [
        HiveMessageType.HELLO, HiveMessageType.BUS]


async def test_an_emit_continues_when_the_send_of_the_hello_fails():
    async def fail():
        raise OSError("no")

    sent = []

    async def send(frame):
        sent.append(frame)

    client = AsyncHiveMessageBusClient(
        key="k", password=PASSWORD, host="ws://127.0.0.1", port=1,
        identity=MagicMock(site_id="s"))
    client._ws = SimpleNamespace(send=send)
    client.connected_event.set()
    client.handshake_event.set()
    client.noise_transport = SimpleNamespace(encrypt_frame=lambda data: data)
    hello = asyncio.ensure_future(fail())
    client.protocol = SimpleNamespace(_hello=hello, binarize=False,
                                      internal_protocol=None)
    await asyncio.wait_for(
        client.emit(HiveMessage(HiveMessageType.BUS, _utterance())), LIMIT)
    assert len(sent) == 1
    assert isinstance(hello.exception(), OSError)
