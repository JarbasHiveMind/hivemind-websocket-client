"""How long a refused client waits, and what its log says.

hivemind-core blocks an access key after 5 failed handshakes in 60 seconds,
and an IP address after 20.
"""
import threading
from unittest.mock import MagicMock, patch

import pytest

from hivemind_bus_client import client as client_module
from hivemind_bus_client.client import HiveMessageBusClient

SERVER_WINDOW = 60  # handshake_failure_window of hivemind-core


class _Socket:
    """A WebSocketApp whose connection ends in the way that ``end`` says."""

    keep_running = False
    sock = None

    def __init__(self, end):
        self.end = end

    def run_forever(self, **_):
        self.end(self)

    def close(self):
        pass


def _waits(end, attempts=4, jitter=min):
    """The seconds that a client waits after each connection."""
    client = HiveMessageBusClient(key="k", password="p", identity=MagicMock())
    client.protocol = MagicMock(_noise_auth_failure=None)
    client.protocol.kk_attempt_failed.return_value = False
    client.websocket_connect_timeout = None

    def run(socket):
        client.on_open(socket)
        end(client, socket)

    client.client = _Socket(run)
    client.create_client = lambda: _Socket(run)
    waits = []

    def wait(seconds):
        waits.append(seconds)
        return len(waits) >= attempts

    client._stop_event = MagicMock(spec=threading.Event)
    client._stop_event.is_set.side_effect = lambda: len(waits) >= attempts
    client._stop_event.wait.side_effect = wait
    with patch.object(client_module.random, "uniform", lambda *ends: jitter(ends)):
        client._run_forever()
    return waits


def _server_refuses(client, socket):
    client.on_close(socket, 1008, "client Noise static key contradicts the pinned key")


def _client_refuses_the_server_key(client, socket):
    client.latch_refusal("the server Noise static key does not match the pinned key")
    client.on_close(socket, None, None)


def _the_password_is_wrong(client, socket):
    client.protocol._noise_auth_failure = "the password is wrong"
    client.on_close(socket, None, None)


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#413")
@pytest.mark.parametrize("end", [
    _server_refuses, _client_refuses_the_server_key, _the_password_is_wrong])
def test_a_refused_client_makes_one_attempt_in_each_window_of_the_server(end):
    waits = _waits(end)
    assert len(waits) == 4
    assert min(waits) >= SERVER_WINDOW


def test_a_lost_connection_keeps_the_short_wait():
    assert max(_waits(lambda c, s: c.on_close(s, 1006, ""), jitter=max)) < SERVER_WINDOW


def test_an_old_wrong_password_does_not_slow_down_an_outage():
    ends = iter([_the_password_is_wrong] + 3 * [lambda c, s: c.on_close(s, 1006, "")])
    waits = _waits(lambda client, socket: next(ends)(client, socket), jitter=max)
    assert max(waits[1:]) < SERVER_WINDOW


@pytest.mark.parametrize("reason, repair", [
    ("invalid api key", "hivemind-core list-clients"),
    ("invalid authorization", "access key"),
    ("password below strength policy", "stronger password"),
    ("client Noise static key contradicts the pinned key", "reset-noise-pin"),
    ("too many failed handshakes", "Check the password"),
    ("this node requires protocol v3 (the Noise handshake)", "Set a password"),
    ("this node requires the v3 Noise handshake", "max_protocol_version"),
    ("handshake failure: InvalidTag", "password"),
    ("a reason of a later release", "access key and the password"),
])
@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#413")
def test_each_reason_has_one_line_that_names_the_repair(reason, repair):
    with patch.object(client_module.LOG, "error") as log:
        _waits(lambda c, s: c.on_close(s, 1008, reason), attempts=1)
    log.assert_called_once()
    line = log.call_args.args[0]
    assert reason in line and repair in line
    assert "keeps trying" in line
