"""A satellite keeps the persona that a skill summoned, on each client class.

ovos-core stores nothing for a named session (OVOS-SESSION-2 §2.2): the active
persona is ``persona_id`` of the session, and the client brings it back with
its next message.
"""
import asyncio
import threading
import time

import pytest
from hivescope import TopologyBuilder
from json_database import JsonStorage
from ovos_bus_client.message import Message

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity

from .test_pins_of_two_clients import Server

PASSWORD = "persona-horse-battery-staple-92"
UTTERANCE = "recognizer_loop:utterance"


def _wait_for(predicate, timeout=15):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "timeout"
        time.sleep(0.02)


class Satellite:
    """One client of the server, with the answers that it received."""

    def __init__(self, kind, name, master, http, tmp_path):
        self.kind, self.master = kind, master
        self.heard = []
        identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / f"{name}.json")))
        identity.name = name
        identity.access_key = f"key-{name}"
        identity.password = PASSWORD
        identity.default_master = "ws://127.0.0.1"
        identity.default_port = int(master.network_protocol.url.rstrip("/").rsplit(":", 1)[1])
        identity.noise_key = str(tmp_path / f"{name}.noise")
        if kind == "async":
            self.loop = asyncio.new_event_loop()
            self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
            self.thread.start()
            self._run(self._connect_async(identity, name))
        elif kind == "http":
            self.client = HiveMindHTTPClient(identity=identity, host="http://127.0.0.1",
                                             port=http.http_port, useragent=name)
            self.client.connect(site_id=name)
        else:
            self.client = HiveMessageBusClient(identity=identity, useragent=name)
            self.client.connect(site_id=name)
        self.client.on_mycroft("speak", lambda m: self.heard.append(m.data["utterance"]))

    async def _connect_async(self, identity, name):
        self.client = AsyncHiveMessageBusClient(identity=identity, useragent=name)
        await self.client.connect(site_id=name)

    def _run(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(timeout=30)

    def say(self, text, **context):
        """Send an utterance and return the message on the OVOS bus."""
        message = Message(UTTERANCE, {"utterances": [text]}, context)
        if self.kind == "async":
            self._run(self.client.emit(message))
        else:
            self.client.emit(message)

        def arrived():
            last = self.master.agent_protocol.last_injected(UTTERANCE)
            return last if last and last.data["utterances"] == [text] else None

        _wait_for(arrived)
        return arrived()

    def reconnect(self, site_id):
        """Close the connection and connect again with another site."""
        if self.kind == "async":
            self._run(self.client.close())
            self._run(self.client.connect(site_id=site_id))
        else:
            self.client.disconnect() if self.kind == "http" else self.client.close()
            self.client.connect(site_id=site_id)

    def close(self):
        if self.kind == "async":
            self._run(self.client.close())
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(timeout=10)
        elif self.kind == "http":
            self.client.disconnect()
            self.client.shutdown()
        else:
            self.client.close()


@pytest.fixture
def satellites(request, tmp_path):
    builder = TopologyBuilder()
    master = builder.add_master("M0", use_loopback=True)
    for name in ("kitchen", "bedroom"):
        master.register_satellite(f"key-{name}", password=PASSWORD,
                                  allowed_types=[UTTERANCE, "speak"])
    builder.start_all()
    http = Server(master, tmp_path) if request.param == "http" else None
    opened = []
    try:
        for name in ("kitchen", "bedroom"):
            opened.append(Satellite(request.param, name, master, http, tmp_path))
        yield opened
    finally:
        for satellite in opened:
            satellite.close()
        if http:
            http.stop()
        builder.stop_all()


def _answer(satellite, question, text, **state):
    """The skill answers ``question`` and leaves only ``state`` in the session."""
    reply = question.reply("speak", {"utterance": text})
    session = reply.context["session"]
    for field in ("persona_id", "response_mode"):
        session.pop(field, None)
    session.update(state)
    satellite.master.emit_on_bus(reply)
    _wait_for(lambda: text in satellite.heard)


@pytest.mark.parametrize("satellites", ["sync", "async", "http"], indirect=True)
def test_the_answer_to_a_question_reaches_the_skill_that_asked(satellites):
    kitchen, bedroom = satellites
    waiting = {"skill_id": "ask.skill", "expires_at": time.time() + 300}
    _answer(kitchen, kitchen.say("ask me"), "what is your name", response_mode=waiting)

    answer = kitchen.say("Miro")
    assert answer.context["session"].get("response_mode") == waiting
    assert "response_mode" not in bedroom.say("Ana").context["session"]

    _answer(kitchen, answer, "hello Miro")
    assert "response_mode" not in kitchen.say("what now").context["session"]


def _persona(message):
    return message.context["session"].get("persona_id")


@pytest.mark.parametrize("satellites", ["sync", "async", "http"], indirect=True)
def test_a_summoned_persona_stays_until_the_release(satellites):
    kitchen, bedroom = satellites
    _answer(kitchen, kitchen.say("summon Alice"), "Alice is here", persona_id="Alice")

    question = kitchen.say("who are you")
    assert _persona(question) == "Alice"
    assert _persona(bedroom.say("who are you too")) is None
    assert bedroom.heard == []

    _answer(kitchen, question, "I am Alice", persona_id="Alice")
    _answer(kitchen, kitchen.say("goodbye Alice"), "Alice is gone")
    assert _persona(kitchen.say("is anybody there")) is None


@pytest.mark.parametrize("satellites", ["sync"], indirect=True)
def test_a_satellite_that_returns_keeps_its_persona(satellites):
    kitchen, _ = satellites
    _answer(kitchen, kitchen.say("summon Alice"), "Alice is here", persona_id="Alice")

    client, old_transport = kitchen.client, kitchen.client.noise_transport
    client.retry = 0.01
    for connection in list(kitchen.master.network_protocol.clients.values()):
        connection.disconnect()
    _wait_for(lambda: client.handshake_event.is_set()
              and client.noise_transport not in (None, old_transport))

    assert _persona(kitchen.say("who are you")) == "Alice"


@pytest.mark.parametrize("empty", [{}, None], ids=["empty", "null"])
@pytest.mark.parametrize("satellites", ["sync", "async", "http"], indirect=True)
def test_an_empty_session_gets_the_stored_state(satellites, empty):
    kitchen, _ = satellites
    _answer(kitchen, kitchen.say("summon Alice"), "Alice is here", persona_id="Alice")

    assert _persona(kitchen.say("who are you", session=empty)) == "Alice"


@pytest.mark.parametrize("satellites", ["sync", "async", "http"], indirect=True)
def test_a_new_site_is_sent_and_the_persona_stays(satellites):
    kitchen, _ = satellites
    _answer(kitchen, kitchen.say("summon Alice"), "Alice is here", persona_id="Alice")

    kitchen.client.site_id = "garage"

    question = kitchen.say("who are you")
    assert question.context["session"]["site_id"] == "garage"
    assert _persona(question) == "Alice"


@pytest.mark.parametrize("satellites", ["sync", "async", "http"], indirect=True)
def test_a_connection_with_a_new_site_keeps_the_persona(satellites):
    kitchen, _ = satellites
    _answer(kitchen, kitchen.say("summon Alice"), "Alice is here", persona_id="Alice")

    kitchen.reconnect("garage")

    question = kitchen.say("who are you")
    assert question.context["session"]["site_id"] == "garage"
    assert _persona(question) == "Alice"


@pytest.mark.parametrize("satellites", ["sync", "async", "http"], indirect=True)
def test_a_new_session_starts_without_the_old_persona(satellites):
    kitchen, _ = satellites
    first = kitchen.say("summon Alice")
    _answer(kitchen, first, "Alice is here", persona_id="Alice")

    kitchen.client.session_id = "conversation-2"

    question = kitchen.say("who are you")
    assert question.context["session"]["session_id"] != first.context["session"]["session_id"]
    assert _persona(question) is None

    _answer(kitchen, question, "Bob is here", persona_id="Bob")
    assert _persona(kitchen.say("and now")) == "Bob"
