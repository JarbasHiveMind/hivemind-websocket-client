"""A message with a payload of a wrong type is dropped; the session stays.

HIVEMIND-MSG-1 §3: a node forwards or ignores a payload that it does not
understand, and does not reject the connection over it.
"""
import json
import sys
from unittest.mock import MagicMock, patch

import pytest
from json_database import JsonStorage
from ovos_utils.fakebus import FakeBus
from poorman_handshake.asymmetric.utils import load_RSA_key

from hivemind_bus_client import async_client, client as sync_client, http_client, protocol
from hivemind_bus_client.encryption import hybrid_encrypt
from hivemind_bus_client.hive_map import HiveMapper
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType, HiveMindBinaryPayloadType
from hivemind_bus_client.serialization import get_bitstring

BUS = {"msg_type": "bus", "payload": {"type": "speak", "data": {}, "context": {}}}
PLAIN = {"type": "speak", "data": {}, "context": {}}
CLIENTS = {
    "sync": (sync_client, sync_client.HiveMessageBusClient),
    "async": (async_client, async_client.AsyncHiveMessageBusClient),
    "http": (http_client, http_client.HiveMindHTTPClient),
}


def wrapped(msg_type, payload, **envelope):
    return {"msg_type": msg_type, "payload": payload, "target_site_id": "s", **envelope}


BAD = {
    # not a HiveMessage inside a routing type
    "broadcast-bus-message": wrapped("broadcast", PLAIN),
    "propagate-bus-message": wrapped("propagate", PLAIN),
    "query-bus-message": wrapped("query", PLAIN),
    "cascade-bus-message": wrapped("cascade", PLAIN),
    "two-levels-down": wrapped("propagate", wrapped("broadcast", PLAIN)),
    "unknown-inner-type": wrapped("cascade", {"msg_type": "nonsense", "payload": {}}),
    # a HiveMessage of a type that the receiver does not take
    "cascade-ping": wrapped("cascade", {"msg_type": "ping", "payload": {"x": 1}},
                            metadata={"is_response": True}),
    "cascade-broadcast": wrapped("cascade", wrapped("broadcast", BUS),
                                 metadata={"is_response": True}),
    "query-ping": wrapped("query", {"msg_type": "ping", "payload": {"x": 1}}),
    "query-intercom": wrapped("query", {"msg_type": "intercom", "payload": {"x": 1}}),
    # a bus message with fields of a wrong type
    "bus-without-type": {"msg_type": "bus", "payload": {"data": {}}},
    "bus-context-list": {"msg_type": "bus", "payload": {"type": "speak", "context": [1]}},
    "bus-context-empty-list": {"msg_type": "bus", "payload": {"type": "speak", "context": []}},
    "bus-data-string": wrapped("broadcast", {"msg_type": "bus",
                                             "payload": {"type": "speak", "data": "x"}}),
    # envelope fields
    "route-string": {"msg_type": "ping", "payload": {}, "route": "abc"},
    "route-object": {**BUS, "route": {"source": "x"}},
    "route-number": {**BUS, "route": 7},
    "inner-route-number": wrapped("propagate", {**BUS, "route": 7}),
    "metadata-list": wrapped("query", BUS, metadata=[1]),
    "source-peer-list": wrapped("propagate", BUS, source_peer=[1]),
    "hop-source-list": wrapped("propagate", BUS, route=[{"source": [1]}]),
    "flood-id-list": wrapped("propagate", {"msg_type": "ping", "payload": {"flood_id": [1]}}),
}


@pytest.fixture(scope="module")
def identity(tmp_path_factory):
    path = tmp_path_factory.mktemp("identity")
    identity = NodeIdentity(identity_file=JsonStorage(str(path / "_identity.json"),
                                                      disable_lock=True))
    identity.private_key = str(path / "key.pem")
    identity.create_keys()
    return identity


@pytest.fixture(params=CLIENTS, ids=str)
def session(request, identity):
    """A real client with its protocol, after the handshake."""
    module, client_class = CLIENTS[request.param]
    args = dict(key="k", password="correct-horse-battery-staple-92", port=1,
                identity=identity)
    if request.param == "http":
        # no poll thread: the test hands the client its frames
        with patch.object(client_class, "start"):
            client = client_class(host="http://127.0.0.1", **args)
        client.connected.set()
    else:
        client = client_class(host="ws://127.0.0.1", internal_bus=FakeBus(), **args)
    bus = FakeBus()
    heard = []
    bus.on("speak", heard.append)
    client.protocol = protocol.HiveMindSlaveProtocol(client, identity=identity, site_id="s")
    client.protocol.bind(bus)
    client.noise_transport = MagicMock()
    # as after a first PING: the trust check looks a source up in the node map
    client.protocol.hive_mapper = HiveMapper()
    client.handshake_event.set()
    with patch.object(module, "LOG") as log, patch.object(protocol, "LOG") as protocol_log:
        # reports of a dropped message only: the log is shared with the threads
        # that other tests of the suite leave running
        yield client, heard, lambda: [c for m in (log, protocol_log)
                                      for c in m.method_calls
                                      if c[0] in ("warning", "error", "exception")
                                      and "dropping" in str(c).lower()]


def receive(client, frame):
    """Hand the client one frame, as its Noise session decrypts it."""
    receive_text(client, frame if isinstance(frame, bytes) else json.dumps(frame))


def receive_text(client, text):
    client.noise_transport.decrypt_frame.return_value = text
    client.on_message(b"ciphertext")


def check_kept(client, heard, warnings):
    """One report, the session as it was, and the next message arrives."""
    assert len(warnings()) == 1, warnings()
    assert client.handshake_event.is_set()
    assert client.noise_transport is not None
    heard.clear()
    receive(client, BUS)
    assert len(heard) == 1


@pytest.mark.parametrize("name", BAD)
def test_a_wrong_payload_drops_the_message_only(session, name):
    client, heard, warnings = session

    # an exception here ends the connection of the websocket clients
    receive(client, BAD[name])

    assert heard == []
    check_kept(client, heard, warnings)


@pytest.mark.parametrize("depth", [1, 2])
@pytest.mark.parametrize("inner", ["ping", "intercom", "hello", "shake"])
@pytest.mark.parametrize("wrapper", ["broadcast", "propagate", "query", "cascade", "escalate"])
def test_an_inner_payload_that_is_not_an_object_drops_the_message(session, wrapper, inner, depth):
    client, heard, warnings = session
    frame = {"msg_type": inner, "payload": [1]}
    for _ in range(depth):
        frame = wrapped(wrapper, frame)

    receive(client, frame)

    assert heard == []
    check_kept(client, heard, warnings)


@pytest.mark.parametrize("frame", [[1], 7, None, True], ids=str)
def test_a_frame_that_is_not_an_object_is_dropped(session, frame):
    client, heard, warnings = session

    receive(client, frame)

    assert heard == []
    check_kept(client, heard, warnings)


DEEP = "[" * 200000 + "]" * 200000


@pytest.mark.parametrize("text", [DEEP, json.dumps(DEEP)], ids=["frame", "frame-in-a-string"])
def test_a_frame_too_deep_to_decode_is_dropped(session, text):
    client, heard, warnings = session

    receive_text(client, text)

    assert heard == []
    check_kept(client, heard, warnings)


def test_a_frame_too_deep_to_decode_is_dropped_on_a_keyed_session(session):
    client, heard, warnings = session
    transport, client.noise_transport = client.noise_transport, None
    client.crypto_key = "k" * 16

    client.on_message(DEEP)

    client.noise_transport, client.crypto_key = transport, None
    assert heard == []
    check_kept(client, heard, warnings)


# a depth that the decoder of this Python reads, and that delivery cannot copy
TOO_DEEP_TO_DELIVER = 700 if sys.version_info < (3, 12) else 2000


@pytest.mark.parametrize("session", ["sync", "async"], indirect=True)
def test_a_message_too_deep_to_deliver_is_dropped(session):
    client, heard, warnings = session
    deep = "[" * TOO_DEEP_TO_DELIVER + "]" * TOO_DEEP_TO_DELIVER

    receive_text(client, '{"msg_type": "bus", "payload": '
                         '{"type": "speak", "data": {"a": %s}}}' % deep)

    assert heard == []
    assert "to deliver" in str(warnings())
    check_kept(client, heard, warnings)


@pytest.mark.parametrize("session", ["http"], indirect=True)
def test_no_depth_near_the_decoder_limit_ends_the_http_session(session):
    client, heard, _ = session

    # Python 3.11 reads a few depths here that the HTTP client cannot deliver;
    # which ones depends on the stack under the call
    for depth in range(850, 1000):
        deep = "[" * depth + "]" * depth
        receive_text(client, '{"msg_type": "bus", "payload": '
                             '{"type": "speak", "data": {"a": %s}}}' % deep)
        receive_text(client, '{"msg_type": "bus", "payload": {"type": "speak"}, '
                             '"metadata": {"a": %s}}' % deep)

    heard.clear()
    receive(client, BUS)
    assert len(heard) == 1


@pytest.mark.parametrize("msg_type", ["broadcast", "propagate", "cascade", "ping", "bus"])
def test_the_application_does_not_get_a_message_it_cannot_read(session, msg_type):
    client, heard, warnings = session
    got = []
    client.on(HiveMessageType(msg_type), got.append)
    frame = {"bus": {"msg_type": "bus", "payload": {"data": {}}},
             "ping": {"msg_type": "ping", "payload": {"flood_id": [1]}}}.get(
                 msg_type, wrapped(msg_type, PLAIN))

    receive(client, frame)

    assert got == []
    check_kept(client, heard, warnings)


def test_binary_data_with_metadata_of_a_wrong_type_is_dropped(session):
    client, heard, warnings = session
    frame = get_bitstring(HiveMessageType.BINARY, b"data", compressed=False,
                          binary_type=HiveMindBinaryPayloadType.TTS_AUDIO,
                          hivemeta='["x"]').bytes

    receive(client, frame)

    check_kept(client, heard, warnings)


def sealed(identity, inner):
    """An INTERCOM for this node, encrypted and signed with its own keys."""
    envelope = hybrid_encrypt(identity.public_key, json.dumps(inner),
                              sign_key=load_RSA_key(identity.private_key))
    return {"msg_type": "intercom", "payload": envelope,
            "target_pubkey": identity.public_key}


def test_an_intercom_answer_to_a_query_is_delivered(session, identity):
    client, heard, _ = session
    with patch.object(client.protocol, "_verified_origin", return_value=identity.public_key):
        receive(client, wrapped("query", sealed(identity, BUS)))

    assert len(heard) == 1


def test_a_decrypted_message_of_a_wrong_shape_is_dropped(session, identity):
    client, heard, warnings = session
    inner = {"msg_type": "bus", "payload": {"type": "speak", "context": [1]}}
    with patch.object(client.protocol, "_verified_origin", return_value=identity.public_key):
        receive(client, wrapped("propagate", sealed(identity, inner)))

    assert heard == []
    check_kept(client, heard, warnings)


@pytest.mark.parametrize("route", ["abc", {"source": "x"}, 7])
def test_a_message_with_a_route_that_is_not_a_list_cannot_be_built(route):
    with pytest.raises(ValueError, match="route must be a list"):
        HiveMessage(HiveMessageType.PING, {}, route=route)
