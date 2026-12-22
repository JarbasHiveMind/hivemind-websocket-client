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


@pytest.mark.xfail(strict=True, reason="hivemind-websocket-client#322")
@pytest.mark.parametrize("stored", [None, "the-stored-password"])
def test_a_passed_password_leaves_no_psk_on_disk(tmp_path, stored):
    _start(_protocol(tmp_path, stored=stored, passed="a-passed-password"))
    assert _psk_files(tmp_path) == []
