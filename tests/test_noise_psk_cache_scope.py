"""The PSK file holds only keys of the password that the identity holds.

A derived PSK is as good as the password for one server. ``_identity.json``
already holds a provisioned password in clear, so its PSK beside it exposes
nothing more. A password that the caller passes is on no disk, and its PSK
must not be either.
"""
import json
import os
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


def _cache_with_other_entries(proto):
    """A cache file with the entry for this server and one for another."""
    key_path = proto.identity.noise_key
    noise_module.save_cached_psk(key_path, NODE_ID, bytes(32), scope=proto.hm.key)
    noise_module.save_cached_psk(key_path, "other-server", bytes(32), scope=proto.hm.key)
    return noise_module._psk_cache_path(key_path)


def _loosen(path):
    os.chmod(path, 0o640)


def _oversize(path):
    with open(path) as handle:
        cache = json.load(handle)
    cache["padding"] = "x" * noise_module._MAX_CACHE_BYTES
    with open(path, "w") as handle:
        json.dump(cache, handle)


def _truncate(path):
    os.truncate(path, os.path.getsize(path) - 3)


def _not_an_object(path):
    with open(path) as handle:
        cache = json.load(handle)
    with open(path, "w") as handle:
        json.dump(list(cache.items()), handle)


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="hivemind-websocket-client#322")
@pytest.mark.parametrize("spoil", [
    pytest.param(_loosen, marks=pytest.mark.skipif(
        os.name != "posix", reason="POSIX file modes")),
    _oversize, _truncate, _not_an_object])
def test_a_passed_password_deletes_a_cache_file_the_client_refuses(tmp_path, spoil):
    """The client cannot take one entry out of a file that it does not read."""
    proto = _protocol(tmp_path, stored=None, passed="a-passed-password")
    spoil(_cache_with_other_entries(proto))

    _start(proto)

    assert _psk_files(tmp_path) == []


def test_a_passed_password_keeps_the_other_entries_of_a_usable_cache(tmp_path):
    proto = _protocol(tmp_path, stored=None, passed="a-passed-password")
    _cache_with_other_entries(proto)

    _start(proto)

    key_path = proto.identity.noise_key
    assert noise_module.load_cached_psk(key_path, NODE_ID, proto.hm.key) is None
    assert noise_module.load_cached_psk(key_path, "other-server", proto.hm.key) == bytes(32)


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="hivemind-websocket-client#322")
def test_an_unsaved_identity_password_leaves_no_psk_on_disk(tmp_path):
    """Only the identity file decides whether the password is on disk."""
    proto = _protocol(tmp_path, stored=None, passed="an-unsaved-password")
    proto.identity.password = "an-unsaved-password"

    _start(proto)

    assert _psk_files(tmp_path) == []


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
