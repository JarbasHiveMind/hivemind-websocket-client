"""A hub BUS message whose session carrier has no usable id leaves the default session alone.
A carrier that is not an object drops the message (OVOS-SESSION-1 section 2.5).

OVOS-SESSION-1 section 3.1 makes such a carrier the default session, and an
observed message never writes the default session. The cases run with
``Session.from_message`` as installed and with the rule that gives ``default``
to an id-less carrier.
"""
import copy
from unittest.mock import MagicMock

import pytest
from ovos_bus_client.message import Message
from ovos_bus_client.session import Session, SessionManager
from ovos_utils.fakebus import FakeBus

import hivemind_bus_client.protocol as protocol_module
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol


@pytest.fixture(params=["installed", "default_for_idless"])
def mode(request, monkeypatch):
    if request.param == "default_for_idless":
        real = Session.from_message

        def from_message(message):
            sess = real(message)
            carrier = (message.context or {}).get("session")
            sid = carrier.get("session_id") if isinstance(carrier, dict) else None
            if not (isinstance(sid, str) and sid):
                sess.session_id = "default"
            return sess

        monkeypatch.setattr(protocol_module.Session, "from_message",
                            staticmethod(from_message))
    return request.param


@pytest.fixture
def default_session():
    saved = SessionManager.default_session, SessionManager.sessions
    sess = Session(session_id="default", lang="en-US", site_id="kitchen",
                   pipeline=["stop_high"])
    SessionManager.default_session = sess
    SessionManager.sessions = {"default": sess}
    yield sess
    SessionManager.default_session, SessionManager.sessions = saved


@pytest.fixture
def proto():
    client = HiveMessageBusClient(key="k", password="p", host="127.0.0.1",
                                  port=1, useragent="t", self_signed=True)
    client.site_id = "kitchen"
    protocol = HiveMindSlaveProtocol(client, shared_bus=False, site_id="kitchen")
    protocol.bind(FakeBus())
    protocol.internal_protocol.bus.emit = MagicMock()
    return protocol


def _hub_bus(proto, carrier, has_session=True):
    context = {"session": carrier} if has_session else {}
    proto.handle_bus(HiveMessage(HiveMessageType.BUS,
                                 Message("speak", {"utterance": "ola"}, context)))
    return proto.internal_protocol.bus.emit.call_args[0][0]


def _default_unchanged(sess):
    default = SessionManager.get_default_session()
    assert (default.lang, default.site_id, default.pipeline) == \
        ("en-US", "kitchen", ["stop_high"])
    assert default is sess


IDLESS = [
    {},
    {"lang": "pt-PT"},
    {"session_id": None, "lang": "pt-PT"},
    {"session_id": "", "lang": "pt-PT"},
    {"session_id": 5, "lang": "pt-PT"},
]


@pytest.mark.parametrize("carrier", IDLESS)
def test_idless_carrier_keeps_the_default_session(mode, default_session, proto, carrier):
    sent = copy.deepcopy(carrier)
    emitted = _hub_bus(proto, carrier)
    _default_unchanged(default_session)
    assert emitted.context["session"] == sent


def test_missing_carrier_keeps_the_default_session(mode, default_session, proto):
    emitted = _hub_bus(proto, None, has_session=False)
    _default_unchanged(default_session)
    assert "session" not in emitted.context


@pytest.mark.parametrize("carrier", ["text", ["a"], 5, 0, "", False])
def test_carrier_that_is_not_an_object_drops_the_message(mode, default_session, proto, carrier):
    proto.handle_bus(HiveMessage(HiveMessageType.BUS,
                                 Message("speak", {"utterance": "ola"}, {"session": carrier})))
    proto.internal_protocol.bus.emit.assert_not_called()
    _default_unchanged(default_session)


def test_null_carrier_is_a_missing_carrier(mode, default_session, proto):
    emitted = _hub_bus(proto, None)
    _default_unchanged(default_session)
    assert emitted.msg_type == "speak"


def test_own_session_id_keeps_the_client_site_id(mode, default_session, proto, monkeypatch):
    seen = []
    real = SessionManager.update
    monkeypatch.setattr(SessionManager, "update",
                        lambda sess, *a, **k: (seen.append(sess), real(sess, *a, **k))[1])
    own = proto.hm.session_id
    _hub_bus(proto, {"session_id": own, "lang": "pt-PT", "site_id": "hub-side"})
    assert [(x.session_id, x.lang, x.site_id) for x in seen] == [(own, "pt-PT", "kitchen")]
    _default_unchanged(default_session)


def test_other_named_id_keeps_the_default_session(mode, default_session, proto):
    _hub_bus(proto, {"session_id": "other", "lang": "pt-PT"})
    _default_unchanged(default_session)


def test_explicit_default_id_updates_the_default_session(mode, default_session, proto):
    _hub_bus(proto, {"session_id": "default", "lang": "pt-PT", "site_id": "hub-side"})
    default = SessionManager.get_default_session()
    assert (default.lang, default.site_id) == ("pt-PT", "hub-side")
