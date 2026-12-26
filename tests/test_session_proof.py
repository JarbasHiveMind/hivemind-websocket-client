"""Session proof of the HTTP client (HIVEMIND-TRANSPORT-1 §4.1)."""
import hashlib
import hmac
import threading
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.noise import (
    NOISE_PATTERN_XX,
    NOISE_SUITES,
    NOISE_SUITE_CHACHA,
    NoiseTransport,
    build_prologue,
    start_noise_handshake,
)
from hivemind_bus_client.session_proof import SessionProof


def _transport_pair(suite=NOISE_SUITE_CHACHA):
    prologue = build_prologue({"node_id": "n", "handshake": True}, NOISE_PATTERN_XX, suite)
    node, server = (start_noise_handshake(
        initiator=initiator, pattern=NOISE_PATTERN_XX, suite=suite,
        password="correct-horse-battery-staple-9$", node_id="n", prologue=prologue)
        for initiator in (True, False))
    server.read_message(node.write_message())
    node.read_message(server.write_message())
    server.read_message(node.write_message())
    return NoiseTransport(node), NoiseTransport(server)


def _client(transport):
    c = HiveMindHTTPClient.__new__(HiveMindHTTPClient)
    c.noise_transport = transport
    c.crypto_key = None
    c.protocol = MagicMock(binarize=False)
    c.binarize = c.compress = False
    c.connected = threading.Event()
    c.connected.set()
    c.handshake_event = threading.Event()
    c.stopped = threading.Event()
    c._host, c._port = "http://127.0.0.1", 5679
    c._name, c._access_key, c._site_id = "ua", "k", "site"
    c.session_id = "sess"
    c.http_timeout = 5
    return c


@pytest.fixture
def wire():
    """The requests as they leave, after requests encoded them."""
    sent = []

    def send(session, request, **kwargs):
        sent.append(request)
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"status": "ok", "messages": [], "b64_messages": []}'
        return response

    with patch.object(requests.Session, "send", send):
        yield sent


def _proof_of(request):
    return parse_qs(urlsplit(request.url).query)["proof"][0]


def _body_of(request):
    return (request.body or "").encode("utf-8")


@pytest.mark.parametrize("suite", NOISE_SUITES)
def test_both_ends_derive_the_key_of_the_specification(suite):
    node, server = _transport_pair(suite)
    expected = HKDF(algorithm=hashes.SHA256(), length=32, salt=node.handshake_hash,
                    info=b"HIVEMIND-HTTP-SESSION-PROOF-1").derive(node._hs.split()[0].k)
    assert node.session_proof.key == server.session_proof.key == expected


def test_the_vector_of_the_specification():
    """HIVEMIND-TRANSPORT-1 §4.1, made with openssl and not with this package."""
    state = MagicMock(k=bytes(range(32)))
    transport = NoiseTransport(MagicMock(
        initiator=True, handshake_hash=bytes(range(32, 64)), remote_pubkey=None,
        split=lambda: (state, None)))
    assert transport.session_proof.key.hex() == (
        "22f34b005c5e22120028520d280a90c468827d02ba2ac551997a81bcca63cb9f")
    assert transport.session_proof.verify(
        "send_message", b"message=aGk%3D&binary=1",
        "7.f40015d6633d63a728d29a4909153dbce0fea33fd87ace95a75aa1df2cc41f16") == 7


def test_a_proof_has_the_format_of_the_specification():
    key = bytes(range(32))
    text = b"send_message\n1\n" + hashlib.sha256(b"message=x").hexdigest().encode()
    assert SessionProof(key).sign("send_message", b"message=x") == \
        "1." + hmac.new(key, text, "sha256").hexdigest()


def test_the_proof_does_not_use_a_noise_counter():
    node, server = _transport_pair()
    for _ in range(3):
        node.session_proof.sign("get_messages")
    assert server.decrypt_frame(node.encrypt_frame("hello")) == "hello"


def test_each_request_carries_a_proof_of_the_bytes_it_sends(wire):
    node, server = _transport_pair()
    c = _client(node)
    c.emit(HiveMessage(HiveMessageType.HELLO, {"text": "é & = + ☃" * 20}))
    c.get_messages()
    c.get_binary_messages()
    c.disconnect()

    operations = [urlsplit(r.url).path[1:] for r in wire]
    assert operations == ["send_message", "get_messages", "get_binary_messages", "disconnect"]
    counters = [server.session_proof.verify(op, _body_of(r), _proof_of(r))
                for op, r in zip(operations, wire)]
    assert counters == [1, 2, 3, 4]


def test_disconnect_carries_a_proof_after_a_failed_send(wire):
    node, server = _transport_pair()
    c = _client(node)
    c.get_messages()
    c._invalidate_local_session()
    assert c.noise_transport is None
    c.disconnect()
    assert server.session_proof.verify("disconnect", b"", _proof_of(wire[-1])) == 2


def test_no_proof_without_a_noise_session(wire):
    _client(None).get_messages()
    assert "proof" not in parse_qs(urlsplit(wire[0].url).query)


def test_verify_refuses_every_other_request():
    node, server = _transport_pair()
    good = node.session_proof.sign("send_message", b"message=x")
    check = server.session_proof.verify
    assert check("send_message", b"message=x", good) == 1
    assert check("disconnect", b"message=x", good) is None
    assert check("send_message", b"message=y", good) is None
    mac = good.split(".")[1]
    for bad in ("", mac, f"2.{mac}", f"01.{mac}", f"+1.{mac}", f"١.{mac}",
                good.upper(), good + "\n", f"1.{'é' * 64}", f"{'9' * 5000}.{mac}"):
        assert check("send_message", b"message=x", bad) is None, bad[:20]
    other, _ = _transport_pair()
    assert check("send_message", b"message=x",
                 other.session_proof.sign("send_message", b"message=x")) is None
