"""An HTTP satellite that returns while a poll of its old session is in flight.

Two satellites use one real server with a real HTTP listener.
"""
import threading
import time

import pytest
import requests
from hivescope import TopologyBuilder
from json_database import JsonStorage
from ovos_bus_client.message import Message
from ovos_bus_client.session import Session
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity

from .test_pins_of_two_clients import Server

UTTERANCE = "recognizer_loop:utterance"
PASSWORDS = {"kitchen": "pinned-horse-battery-staple-92",
             "bedroom": "other-zebra-magnet-copper-71"}
LANGS = {"kitchen": "pt-PT", "bedroom": "de-DE"}


class Satellite:
    def __init__(self, name, port, tmp_path):
        identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / f"{name}.json")))
        identity.name = name
        identity.noise_key = str(tmp_path / f"{name}.noise")
        identity.private_key = str(tmp_path / f"{name}.pem")
        identity.create_keys()
        self.name = name
        self.heard = []
        self.client = HiveMindHTTPClient(
            key=f"{name}-key", password=PASSWORDS[name], identity=identity,
            host="http://127.0.0.1", port=port, useragent=name)
        self.client.on_mycroft("speak", lambda m: self.heard.append(m.data["utterance"]))

    def connect(self):
        self.client.connect(site_id=self.name, bus=FakeBus(), handshake_max_retries=2)

    def ask(self, text):
        """Send an utterance and wait for one more answer."""
        answers = len(self.heard) + 1
        session = Session(f"{self.name}-session", lang=LANGS[self.name])
        self.client.emit(Message(UTTERANCE, {"utterances": [text]},
                                 {"session": session.serialize()}))
        deadline = time.monotonic() + 10
        while len(self.heard) < answers and time.monotonic() < deadline:
            time.sleep(0.05)


@pytest.fixture
def hive(tmp_path):
    """The utterances on the OVOS bus of the server, and two satellites."""
    builder = TopologyBuilder()
    master = builder.add_master("M0", use_loopback=True)
    for name, password in PASSWORDS.items():
        master.register_satellite(f"{name}-key", password=password,
                                  allowed_types=[UTTERANCE])
    builder.start_all()
    server = Server(master, tmp_path)
    bus, asked = master.agent_protocol.bus, []

    def answer(message):
        asked.append(message)
        bus.emit(message.reply("speak", {
            "utterance": f"answer to {message.data['utterances'][0]}"}))

    bus.on(UTTERANCE, answer)
    satellites = [Satellite(name, server.http_port, tmp_path) for name in PASSWORDS]
    try:
        yield asked, *satellites
    finally:
        for satellite in satellites:
            satellite.client.shutdown()
            satellite.client.join(20)
        server.stop()
        builder.stop_all()


def _hold_the_next_poll(monkeypatch, client):
    """Keep one poll of this client in flight until its next /connect.

    Returns an event that is set when the poll starts.
    """
    get, post, auth = requests.get, requests.post, client.auth
    started, opened, answered = (threading.Event() for _ in range(3))

    def slow_get(url, **kwargs):
        if (started.is_set() or not url.endswith("/get_messages")
                or kwargs["params"]["authorization"] != auth):
            return get(url, **kwargs)
        started.set()
        opened.wait(3)  # no /connect comes when connect() waits for this poll
        response = get(url, **kwargs)
        answered.set()
        return response

    def slow_post(url, **kwargs):
        response = post(url, **kwargs)
        if url.endswith("/connect") and kwargs["params"]["authorization"] == auth:
            opened.set()
            answered.wait(5)
            time.sleep(0.3)
        return response

    monkeypatch.setattr(requests, "get", slow_get)
    monkeypatch.setattr(requests, "post", slow_post)
    return started


def test_a_satellite_returns_while_a_poll_is_in_flight(hive, monkeypatch):
    asked, kitchen, bedroom = hive
    kitchen.connect()
    bedroom.connect()
    kitchen.ask("k1")
    bedroom.ask("b1")

    assert _hold_the_next_poll(monkeypatch, kitchen.client).wait(5)
    kitchen.client.disconnect()
    kitchen.connect()
    kitchen.ask("k2")
    bedroom.ask("b2")

    assert kitchen.heard == ["answer to k1", "answer to k2"]
    assert bedroom.heard == ["answer to b1", "answer to b2"]
    k1, b1, k2, b2 = asked
    assert k1.context["source"] == k2.context["source"]
    assert b1.context["source"] == b2.context["source"]
    assert k1.context["source"] != b1.context["source"]
    assert [m.context["session"]["lang"] for m in asked] == ["pt-PT", "de-DE"] * 2
