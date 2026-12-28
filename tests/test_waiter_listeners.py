"""A request leaves no listener behind, whatever its result."""
import asyncio
import inspect

import pytest
from json_database import JsonStorage
from ovos_bus_client.message import Message

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.exceptions import HandshakeNotComplete
from hivemind_bus_client.fakebus import AsyncFakeHiveMessageBus
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType

BUS, QUERY = HiveMessageType.BUS, HiveMessageType.QUERY
ASK = Message("ask")
QUESTION = HiveMessage(QUERY, HiveMessage(BUS, ASK))
REQUESTS = {
    "response-bus": lambda c: c.wait_for_response(ASK, "answer", timeout=0.01),
    "response-hive": lambda c: c.wait_for_response(QUESTION, timeout=0.01),
    "response-mycroft-type": lambda c: c.wait_for_response(QUESTION, "answer", timeout=0.01),
}
WAITS = {
    "message": lambda c: c.wait_for_message(BUS, timeout=0.01),
    "payload": lambda c: c.wait_for_payload("answer", timeout=0.01),
    "mycroft": lambda c: c.wait_for_mycroft("answer", timeout=0.01),
}


@pytest.fixture(params=[HiveMessageBusClient, AsyncHiveMessageBusClient,
                        AsyncFakeHiveMessageBus])
def client(request, tmp_path):
    if request.param is AsyncFakeHiveMessageBus:
        return AsyncFakeHiveMessageBus()
    identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / "id.json")))
    client = request.param(key="k", password="correct-horse-battery-staple-92",
                           host="ws://127.0.0.1", identity=identity)
    # a link that is up, with a handshake that does not complete
    client.connected_event.set()
    client._EMIT_HANDSHAKE_TIMEOUT = 0
    return client


def _listeners(client):
    """Each listener of the client, by its event."""
    return {(name, event): list(emitter.listeners(event))
            for name, emitter in (("hive", client.emitter),
                                  ("mycroft", client.internal_bus.ee))
            for event in emitter.event_names()
            if emitter.listeners(event)}


def _fail_to_send(client, error, monkeypatch):
    if isinstance(client, HiveMessageBusClient):
        def emit(message):
            raise error
    else:
        async def emit(message):
            raise error
    monkeypatch.setattr(client, "emit", emit)


def _cancellation(client):
    """What stops a send from outside. It is not an ``Exception``."""
    return (KeyboardInterrupt if isinstance(client, HiveMessageBusClient)
            else asyncio.CancelledError)


async def _call(function, client):
    result = function(client)
    return await result if inspect.isawaitable(result) else result


@pytest.mark.parametrize("error", [HandshakeNotComplete, asyncio.TimeoutError])
@pytest.mark.parametrize("request_", REQUESTS.values(), ids=REQUESTS)
async def test_the_error_of_the_send_reaches_the_caller(client, request_, error, monkeypatch):
    _fail_to_send(client, error, monkeypatch)
    before = _listeners(client)
    with pytest.raises(error):
        await _call(request_, client)
    assert _listeners(client) == before


@pytest.mark.parametrize("request_", REQUESTS.values(), ids=REQUESTS)
async def test_a_request_that_is_not_sent(client, request_, monkeypatch):
    if isinstance(client, AsyncFakeHiveMessageBus):
        _fail_to_send(client, HandshakeNotComplete, monkeypatch)
    before = _listeners(client)
    for _ in range(2):
        with pytest.raises(HandshakeNotComplete):
            await _call(request_, client)
    assert _listeners(client) == before


@pytest.mark.parametrize(
    "client", [HiveMessageBusClient, AsyncHiveMessageBusClient], indirect=True)
@pytest.mark.parametrize("cancelled", [False, True], ids=["refused", "cancelled"])
async def test_a_payload_request_that_is_not_sent(client, cancelled, monkeypatch):
    error = HandshakeNotComplete
    if cancelled:
        error = _cancellation(client)
        _fail_to_send(client, error, monkeypatch)
    before = _listeners(client)
    with pytest.raises(error):
        await _call(lambda c: c.wait_for_payload_response(ASK, "answer"), client)
    assert _listeners(client) == before


async def test_a_request_that_is_cancelled_while_it_is_sent(client, monkeypatch):
    error = _cancellation(client)
    _fail_to_send(client, error, monkeypatch)
    before = _listeners(client)
    with pytest.raises(error):
        await _call(REQUESTS["response-bus"], client)
    assert _listeners(client) == before


@pytest.mark.parametrize("wait", WAITS.values(), ids=WAITS)
async def test_a_wait_without_an_answer(client, wait):
    before = _listeners(client)
    assert await _call(wait, client) is None
    assert _listeners(client) == before


async def test_a_request_with_an_answer(client, monkeypatch):
    answer = HiveMessage(BUS, Message("answer"))
    if isinstance(client, HiveMessageBusClient):
        def emit(message):
            client.emitter.emit(BUS, answer)
    else:
        async def emit(message):
            client.emitter.emit(BUS, answer)
    monkeypatch.setattr(client, "emit", emit)
    before = _listeners(client)
    assert await _call(REQUESTS["response-bus"], client) is answer
    assert _listeners(client) == before
