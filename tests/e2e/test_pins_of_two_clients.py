"""One identity, a WebSocket client and an HTTP client, one real server.

The WebSocket clients pin the server Noise key under ``host:port``. The HTTP
client pins it under the ``node_id`` of the server. Only the operator removes
a pin (HIVEMIND-CRYPTO-1 §3.5), and ``forget-server`` must then let every
client of the identity trust the new key.
"""
import asyncio
import re
import socket
import threading
import time
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from hivemind_http_protocol import HiveMindHttpProtocol
from hivescope import TopologyBuilder
from json_database import JsonStorage
from tornado.ioloop import IOLoop

from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.scripts import forget_server

PASSWORD = "pinned-horse-battery-staple-92"
KEY = "two-clients-key"
#: The async client reports a failed KKpsk0 as a handshake timeout.
NOT_CONNECTED = (ConnectionRefusedError, RuntimeError)
OTHER_SERVER = {"other.example:5678": "ee" * 32, "other-node-id": "ee" * 32}


class Server:
    """A hivemind-core with a WebSocket listener and an HTTP listener."""

    def __init__(self, master, tmp_path):
        self.master = master
        self.tmp_path = tmp_path
        self.ws_port = int(master.network_protocol.url.rstrip("/").rsplit(":", 1)[1])
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.http_port = sock.getsockname()[1]
        self._loop = None
        self._thread = threading.Thread(target=self._run_http, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.http_port), 1).close()
                return
            except OSError:
                assert time.monotonic() < deadline, "the HTTP listener did not start"
                time.sleep(0.05)

    def _run_http(self):
        asyncio.set_event_loop(asyncio.new_event_loop())
        self._loop = IOLoop.current()
        HiveMindHttpProtocol(
            config={"host": "127.0.0.1", "port": self.http_port},
            hm_protocol=self.master.hm_protocol).run()

    def stop(self):
        self._loop.add_callback(self._loop.stop)
        self._thread.join(timeout=10)

    def change_noise_key(self):
        """The Noise key file is lost. The RSA key, so the node_id, stays."""
        self.master.identity.noise_key = str(self.tmp_path / "replaced.noise")

    def reinstall(self):
        """The Noise key changes and the server knows no client key."""
        self.change_noise_key()
        db = self.master.db
        client = db.get_client_by_api_key(KEY)
        client.metadata.pop("noise_pubkey")
        db.update_item(client)

    @property
    def ws_pin(self):
        return f"127.0.0.1:{self.ws_port}"


@pytest.fixture
def server(tmp_path):
    builder = TopologyBuilder()
    master = builder.add_master("M0", use_loopback=True)
    master.register_satellite(KEY, password=PASSWORD)
    builder.start_all()
    server = Server(master, tmp_path)
    try:
        yield server
    finally:
        server.stop()
        builder.stop_all()


@pytest.fixture
def identity(tmp_path, server):
    identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / "sat.json")))
    identity.name = "sat"
    identity.access_key = KEY
    identity.password = PASSWORD
    identity.default_master = "ws://127.0.0.1"
    identity.default_port = server.ws_port
    identity.noise_key = str(tmp_path / "sat.noise")
    for pin_id, key in OTHER_SERVER.items():
        identity.pin_noise_key(pin_id, key)
    return identity


def _connect_sync(identity, server):
    client = HiveMessageBusClient(identity=identity, useragent="sync")
    try:
        client.connect(site_id="s", handshake_max_retries=3)
        return client.protocol._noise_pattern
    finally:
        client.close()


def _connect_async(identity, server):
    async def run():
        client = AsyncHiveMessageBusClient(identity=identity, useragent="async")
        try:
            await client.connect(site_id="s", handshake_max_retries=0)
            return client.protocol._noise_pattern
        finally:
            await client.close()
    return asyncio.run(run())


def _connect_http(identity, server):
    client = HiveMindHTTPClient(identity=identity, host="http://127.0.0.1",
                                port=server.http_port, useragent="http")
    try:
        client.connect(site_id="s")
        return client.protocol._noise_pattern
    finally:
        # else the thread ends the session later, and the next client has the
        # same key, so the server ends the session of that client
        client.disconnect()
        client.shutdown()
        # The poll thread sends /disconnect after shutdown() returns. A late
        # one ends the session of the next client with this access key (#353).
        client.join(20)
        assert not client.is_alive(), "the HTTP client did not stop"


def _forget_server(identity, *args):
    with patch("hivemind_bus_client.scripts.NodeIdentity", return_value=identity):
        result = CliRunner().invoke(forget_server, args)
    assert result.exit_code == 0, result.output
    return result.output


def _pins(identity):
    """The pins of the server under test."""
    pins = identity.pinned_noise_keys
    assert OTHER_SERVER.items() <= pins.items(), "a pin of another server is gone"
    return {k: v for k, v in pins.items() if k not in OTHER_SERVER}


WEBSOCKET_CLIENTS = pytest.mark.parametrize(
    "connect_ws", [_connect_sync, _connect_async], ids=["sync", "async"])


@WEBSOCKET_CLIENTS
def test_forget_server_repairs_both_clients_of_an_identity(server, identity, connect_ws):
    connect_ws(identity, server)
    _connect_http(identity, server)
    node_id = server.master.identity.public_key
    old = _pins(identity)
    assert set(old) == {server.ws_pin, node_id}

    server.change_noise_key()
    for connect in (connect_ws, _connect_http):
        with pytest.raises(NOT_CONNECTED):
            connect(identity, server)
    assert _pins(identity) == old

    _forget_server(identity)
    connect_ws(identity, server)
    _connect_http(identity, server)
    new = _pins(identity)
    assert set(new) == {server.ws_pin, node_id}
    assert set(new.values()).isdisjoint(old.values())


@WEBSOCKET_CLIENTS
def test_a_websocket_connection_keeps_the_pin_of_the_http_client(server, identity, connect_ws):
    assert _connect_http(identity, server) == "XXpsk2"
    http_pin = _pins(identity)

    connect_ws(identity, server)
    assert http_pin.items() <= _pins(identity).items()
    assert _connect_http(identity, server) == "KKpsk0"

    pins = _pins(identity)
    server.change_noise_key()
    with pytest.raises(ConnectionRefusedError):
        _connect_http(identity, server)
    assert _pins(identity) == pins


def test_a_stale_http_pin_does_not_refuse_the_sync_client(server, identity):
    identity.pin_noise_key(server.master.identity.public_key, "cd" * 32)

    _connect_sync(identity, server)

    assert _pins(identity)[server.master.identity.public_key] == "cd" * 32


def test_the_command_in_the_refusal_repairs_a_pin_under_the_node_id(server, identity):
    """The state of an older async client whose server changed its key."""
    _connect_http(identity, server)
    server.reinstall()
    with pytest.raises(ConnectionRefusedError) as refusal:
        _connect_async(identity, server)

    pins = _pins(identity)
    output = _forget_server(identity)
    assert f"no pinned key for {server.ws_pin}" in output
    assert _pins(identity) == pins, "forget-server guessed which pin to remove"

    command = re.search(r"--pinned-key ([0-9a-f]{64})", str(refusal.value))
    assert command and command.group(0) in output
    _forget_server(identity, "--pinned-key", command.group(1))
    assert _pins(identity) == {}
    _connect_async(identity, server)
    assert set(_pins(identity)) == {server.ws_pin}


@WEBSOCKET_CLIENTS
def test_forget_server_after_the_http_client_is_repaired(server, identity, connect_ws):
    """The pin that the HTTP client made after its repair is valid."""
    connect_ws(identity, server)
    _connect_http(identity, server)
    node_id = server.master.identity.public_key
    old_key = _pins(identity)[node_id]
    server.change_noise_key()
    _forget_server(identity, "--pinned-key", old_key)
    _connect_http(identity, server)
    new_key = _pins(identity)[node_id]
    assert new_key != old_key
    with pytest.raises(NOT_CONNECTED):
        connect_ws(identity, server)

    output = _forget_server(identity)

    assert f"--pinned-key {new_key}" in output
    assert ("If a pin below belongs to this server, the async client and the "
            "HTTP client accept only its key") in output
    connect_ws(identity, server)
    assert _connect_http(identity, server) == "KKpsk0"
    assert _pins(identity) == {server.ws_pin: new_key, node_id: new_key}
