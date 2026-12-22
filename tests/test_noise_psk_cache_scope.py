"""The PSK file holds only keys of the password that the identity holds.

A derived PSK is as good as the password for one server. ``_identity.json``
already holds a provisioned password in clear, so its PSK beside it exposes
nothing more. A password that the caller passes is on no disk, and its PSK
must not be either.
"""
from unittest.mock import MagicMock

import pytest
from json_database import JsonStorage

import hivemind_bus_client.noise as noise_module
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.protocol import HiveMindSlaveProtocol

NODE_ID = "server-node-id"


def _protocol(tmp_path, stored, passed):
    """A slave protocol whose identity stores ``stored`` and uses ``passed``."""
    identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / "_identity.json")))
    if stored:
        identity.password = stored
        identity.save()
    hm = MagicMock()
    hm.password = passed
    hm.key = "the-access-key"
    proto = HiveMindSlaveProtocol(hm=hm, identity=identity, site_id="kitchen")
    proto.internal_protocol = MagicMock()
    proto.internal_protocol.node_id = NODE_ID
    proto._emit = MagicMock()
    return proto


def _start(proto):
    proto.start_noise_handshake({"noise": {
        "patterns": noise_module.NOISE_PATTERNS,
        "suites": noise_module.NOISE_SUITES}})
    assert proto.noise_handshake is not None


def _psk_files(tmp_path):
    return [p.name for p in tmp_path.rglob("*_psks.json")]


@pytest.mark.parametrize("stored", [None, "the-stored-password"])
def test_a_passed_password_leaves_no_psk_on_disk(tmp_path, stored):
    _start(_protocol(tmp_path, stored=stored, passed="a-passed-password"))
    assert _psk_files(tmp_path) == []


def test_a_passed_password_removes_the_psk_an_older_client_stored(tmp_path):
    proto = _protocol(tmp_path, stored=None, passed="a-passed-password")
    key_path = proto.identity.noise_key
    noise_module.save_cached_psk(key_path, NODE_ID, bytes(32), scope=proto.hm.key)

    _start(proto)

    assert noise_module.load_cached_psk(key_path, NODE_ID, proto.hm.key) is None


def test_the_stored_password_keeps_its_psk_on_disk(tmp_path):
    proto = _protocol(tmp_path, stored="the-stored-password", passed="the-stored-password")
    _start(proto)
    assert noise_module.load_cached_psk(
        proto.identity.noise_key, NODE_ID, proto.hm.key
    ) == noise_module.derive_psk("the-stored-password", node_id=NODE_ID)


def _count_derivations(monkeypatch):
    calls = []
    real = noise_module.derive_psk

    def counted(password, node_id=None):
        calls.append(password)
        return real(password, node_id=node_id)

    monkeypatch.setattr(noise_module, "derive_psk", counted)
    noise_module._derive_psk_once.cache_clear()
    return calls


def test_a_passed_password_is_derived_once_per_process(tmp_path, monkeypatch):
    calls = _count_derivations(monkeypatch)
    proto = _protocol(tmp_path, stored=None, passed="a-passed-password")
    _start(proto)
    _start(proto)
    assert calls == ["a-passed-password"]


def test_a_passed_password_is_used_when_a_psk_is_stored(tmp_path, monkeypatch):
    """A wrong password must not connect with the key of the stored one."""
    _start(_protocol(tmp_path, stored="the-stored-password", passed="the-stored-password"))
    calls = _count_derivations(monkeypatch)
    _start(_protocol(tmp_path, stored="the-stored-password", passed="a-wrong-password"))
    assert calls == ["a-wrong-password"]


def test_an_oversized_node_id_is_not_kept_in_memory(tmp_path):
    noise_module._derive_psk_once.cache_clear()
    proto = _protocol(tmp_path, stored=None, passed="a-passed-password")
    proto.internal_protocol.node_id = "x" * (noise_module._MAX_NODE_ID_LENGTH + 1)
    _start(proto)
    assert noise_module._derive_psk_once.cache_info().currsize == 0
