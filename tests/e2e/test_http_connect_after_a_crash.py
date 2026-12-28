"""An HTTP satellite returns after a crash, while another satellite is connected."""
import threading

import pytest
import requests
from hivescope import TopologyBuilder
from json_database import JsonStorage
from ovos_bus_client.message import Message
from ovos_bus_client.session import Session

from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity

from .test_pins_of_two_clients import Server

PASSWORD = "crashed-horse-battery-staple-92"
UTTERANCE = "recognizer_loop:utterance"


@pytest.fixture
def server(tmp_path):
    builder = TopologyBuilder()
    master = builder.add_master("M0", use_loopback=True)
    for name in ("kitchen", "bedroom"):
        master.register_satellite(f"{name}-key", password=PASSWORD,
                                  allowed_types=[UTTERANCE])
    builder.start_all()
    server = Server(master, tmp_path)
    try:
        yield server
    finally:
        server.stop()
        builder.stop_all()


@pytest.fixture
def satellite(tmp_path, server):
    clients = []

    def make(name):
        identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / f"{name}.json")))
        identity.name = name
        identity.noise_key = str(tmp_path / f"{name}.noise")
        client = HiveMindHTTPClient(key=f"{name}-key", password=PASSWORD,
                                    host="http://127.0.0.1", port=server.http_port,
                                    useragent=name, identity=identity)
        client.heard = []
        client.answered = threading.Event()
        client.on_mycroft("speak", lambda m: (client.heard.append(m.data["utterance"]),
                                              client.answered.set()))
        clients.append(client)
        return client

    yield make
    for client in clients:
        client.shutdown()
        client.join(timeout=10)


def _crash_after_connect(client):
    """The requests of a process that connects, reads its offer and ends."""
    for method, path in (("POST", "/connect"), ("GET", "/get_messages")):
        answer = requests.request(method, client.base_url + path, timeout=5,
                                  params={"authorization": client.auth})
        assert "error" not in answer.json()


def _ask(server, client, text):
    client.emit(Message(UTTERANCE, {"utterances": [text]},
                        {"session": Session("abc", lang="pt-PT").serialize()}))
    arrived = server.master.agent_protocol.last_injected(UTTERANCE)
    assert arrived.data["utterances"] == [text]
    assert arrived.context["session"]["lang"] == "pt-PT"
    client.answered.clear()
    server.master.emit_on_bus(arrived.reply("speak", {"utterance": f"answer to {text}"}))
    assert client.answered.wait(10)


def test_a_satellite_that_crashed_connects_again(server, satellite):
    bedroom = satellite("bedroom")
    bedroom.connect()
    kitchen = satellite("kitchen")
    _crash_after_connect(kitchen)

    # the server keeps the session of the crashed process and sends no offer
    with pytest.raises(ConnectionRefusedError, match="timed out"):
        kitchen.connect(handshake_max_retries=0)
    kitchen.connect(handshake_max_retries=0)

    _ask(server, kitchen, "kitchen question")
    _ask(server, bedroom, "bedroom question")
    assert kitchen.heard == ["answer to kitchen question"]
    assert bedroom.heard == ["answer to bedroom question"]
