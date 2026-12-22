"""``hivemind-client test-identity`` names the credential that is wrong.

Each case runs the command against a real hub. A wrong password used to read
as an unreachable hub, and a changed hub key used to come with advice about
the access key.
"""
import json
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from json_database import JsonStorage

from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.scripts import hmclient_cmds
from hivescope import TopologyBuilder

KEY = "advice-key"
PASSWORD = "right-horse-battery-staple-92"
WRONG_PASSWORD = "wrong-horse-battery-staple-93"
# the X25519 base point: a valid public key that no hub in these tests holds
OTHER_HUB_KEY = "09" + "00" * 31
KEY_ADVICE = "Check the access key and password"


@pytest.fixture
def master():
    b = TopologyBuilder()
    m = b.add_master("M0", use_loopback=True)
    m.register_satellite(KEY, password=PASSWORD)
    b.start_all()
    try:
        yield m
    finally:
        b.stop_all()


@pytest.fixture
def identity(tmp_path, master):
    host, port = master.network_protocol.url.replace("ws://", "").rstrip("/").split(":")
    identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / "node.json")))
    identity.access_key = KEY
    identity.password = PASSWORD
    identity.default_master = f"ws://{host}"
    identity.default_port = int(port)
    identity.name = "advice-node"
    identity.noise_key = str(tmp_path / "node.key")
    return identity


def _run_test_identity(identity, timeout=10):
    with patch("hivemind_bus_client.scripts._node_identity", return_value=identity):
        return CliRunner().invoke(hmclient_cmds,
                                  ["test-identity", "--timeout", str(timeout)])


def _pin_id(identity):
    host = identity.default_master.replace("ws://", "")
    return f"{host}:{identity.default_port}"


def _assert_names_the_password(result):
    assert result.exit_code == 1
    assert "password is wrong" in result.output
    assert "could not reach HiveMind" not in result.output
    assert "Traceback" not in result.output


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#326")
def test_a_wrong_password_is_named(identity):
    identity.password = WRONG_PASSWORD
    _assert_names_the_password(_run_test_identity(identity))


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#326")
def test_a_wrong_password_is_named_with_the_default_timeout(identity):
    """The hub refuses a node after a few failed handshakes, with a reason
    that does not mention the password. The command stops before that."""
    identity.password = WRONG_PASSWORD
    result = _run_test_identity(identity, timeout=30)
    _assert_names_the_password(result)
    assert "too many failed handshakes" not in result.output


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#326")
def test_a_wrong_password_is_named_when_the_hub_key_is_pinned(tmp_path, identity):
    """With a pinned key the first attempt is KKpsk0, which the hub closes."""
    assert _run_test_identity(identity).exit_code == 0
    assert identity.get_pinned_noise_key(_pin_id(identity))
    identity.password = WRONG_PASSWORD
    (tmp_path / "node_psks.json").unlink()
    _assert_names_the_password(_run_test_identity(identity))


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#326")
def test_a_changed_hub_key_gets_only_the_forget_server_advice(identity):
    identity.pin_noise_key(_pin_id(identity), OTHER_HUB_KEY)
    result = _run_test_identity(identity)
    assert result.exit_code == 1
    assert "hivemind-client forget-server" in result.output
    assert KEY_ADVICE not in result.output


def test_a_refused_access_key_keeps_the_key_advice(identity):
    identity.access_key = "unknown-key"
    result = _run_test_identity(identity)
    assert result.exit_code == 1
    assert "invalid api key" in result.output
    assert KEY_ADVICE in result.output


def test_a_stale_cached_psk_is_not_reported_as_a_wrong_password(tmp_path, identity):
    """A cached PSK of an earlier password fails one handshake. The next one
    derives the PSK from the stored password, and that one counts."""
    assert _run_test_identity(identity).exit_code == 0
    identity.forget_noise_key(_pin_id(identity))
    cache_file = tmp_path / "node_psks.json"
    good_cache = json.loads(cache_file.read_text())
    cache_file.write_text(json.dumps({entry: "01" * 32 for entry in good_cache}))

    result = _run_test_identity(identity)

    assert result.exit_code == 0, result.output
    assert "successfully connected" in result.output
    assert json.loads(cache_file.read_text()) == good_cache
