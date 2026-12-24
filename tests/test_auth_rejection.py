"""A refused identity must say why, and the client keeps trying slowly.

The server closes with RFC6455 code 1008 when it rejects the credentials.
websocket-client delivers that CLOSE to ``on_error`` as an ``ABNF`` control
frame, not to ``on_close`` and not as an exception, so the client used to
classify it as a transport blip and reconnect forever. The operator saw a
repeating raw close frame and a command that never returned.

The operator can register the key later, so a refusal does not stop the client.
``test_refused_retry_interval.py`` checks how long it waits.
"""
from unittest.mock import MagicMock

import threading

import pytest
from websocket import ABNF

from hivemind_bus_client.client import HiveMessageBusClient


def _close_frame(code: int, reason: bytes = b"") -> ABNF:
    payload = bytes([code >> 8, code & 0xFF]) + reason
    return ABNF(opcode=ABNF.OPCODE_CLOSE, data=payload)


@pytest.fixture
def client():
    node = object.__new__(HiveMessageBusClient)
    # Left UNSET on purpose: every case here is a refusal at connect time,
    # before a session exists, which is the one that must be reported. A
    # 1008 on an established session is a different thing and is covered in
    # test_1008_on_an_established_session.py.
    node.handshake_event = threading.Event()
    node._auth_rejected = None
    node.emitter = MagicMock()
    node._clear_connection_state = MagicMock()
    node.close = MagicMock()
    return node


class TestRefusedIdentityIsReported:
    def test_a_1008_close_reports_the_refusal_and_keeps_the_client(self, client):
        client.on_error(None, _close_frame(1008, b"invalid api key"))

        assert client._auth_rejected == "invalid api key", \
            "the reason from the server must reach the operator verbatim"
        client.emitter.emit.assert_called_once_with("auth_rejected", "invalid api key")
        client.close.assert_not_called()

    def test_one_close_reported_twice_is_one_refusal(self, client):
        client.protocol = None
        client.on_error(None, _close_frame(1008, b"invalid api key"))
        client.on_close(None, 1008, "invalid api key")
        names = [call.args[0] for call in client.emitter.emit.call_args_list]
        assert names == ["auth_rejected", "close"]

    def test_the_reason_is_optional(self, client):
        client.on_error(None, _close_frame(1008))
        assert client._auth_rejected == "credentials refused"

    def test_a_non_utf8_reason_does_not_crash_the_error_handler(self, client):
        client.on_error(None, _close_frame(1008, b"\xff\xfe"))
        assert client._auth_rejected == "credentials refused"


class TestOrdinaryDisconnectsStillReconnect:
    """The fix must not turn a network blip into a permanent failure."""

    @pytest.mark.parametrize("code", [1000, 1001, 1006, 1011])
    def test_any_other_close_code_leaves_the_client_reconnecting(self, client, code):
        client.on_error(None, _close_frame(code, b"bye"))

        assert client._auth_rejected is None, f"close {code} is not an auth refusal"
        client.close.assert_not_called()

    def test_a_truncated_close_frame_is_not_read_as_a_refusal(self, client):
        client.on_error(None, ABNF(opcode=ABNF.OPCODE_CLOSE, data=b"\x03"))
        assert client._auth_rejected is None

    def test_a_non_close_control_frame_is_ignored(self, client):
        client.on_error(None, ABNF(opcode=ABNF.OPCODE_PING, data=b"\x03\xf0"))
        assert client._auth_rejected is None
        client.close.assert_not_called()


class TestAFailedKKIsRetriedOnceWithXX:
    """A KKpsk0 attempt the server cannot complete is not a refused identity.

    HIVEMIND-CRYPTO-1 §3.3 makes the failure fatal to that handshake and that
    connection. The client keeps the pinned server key and makes one XXpsk2
    attempt, which must present the same key (§3.5). Only a refusal of that
    attempt is reported.
    """

    def test_a_1008_ending_a_failed_kk_does_not_stop_the_client(self, client):
        client.protocol = MagicMock()
        client.protocol.kk_attempt_failed.return_value = True

        client.on_error(None, _close_frame(1008, b"handshake failure: "))
        client.on_close(None, 1008, "handshake failure: ")

        assert client._auth_rejected is None
        client.close.assert_not_called()

    def test_a_1008_after_the_xx_retry_is_a_refusal(self, client):
        client.protocol = MagicMock()
        client.protocol.kk_attempt_failed.return_value = False

        reason = "client Noise static key contradicts the pinned key"
        client.on_close(None, 1008, reason)

        assert client._auth_rejected == reason
        client.close.assert_not_called()
