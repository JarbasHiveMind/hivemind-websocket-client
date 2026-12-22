"""A client built without ``identity=`` presents a provisioned shared identity, and says so.

HIVEMIND-CRYPTO-1 §2: two applications of one user MUST NOT present the same
identifier or the same static key pair. The sync client, the async client,
the HTTP client and the slave protocol each fell back to ``NodeIdentity()``,
the shared ``~/.config/hivemind/_identity.json``, silently. Where that file
exists the fallback stays, and every site logs one WARNING that names §2 and
``identity=NodeIdentity(app_name=...)``. Where it does not exist the client
gets the identity of its program: see ``test_unnamed_client_identity.py``.
A client that is given an identity logs nothing.
"""
from unittest.mock import MagicMock, patch

import pytest

from hivemind_bus_client.identity import NodeIdentity

CREDS = {"key": "sat-key", "password": "correct-horse-battery-staple-92",
         "host": "ws://hub", "port": 5678}


@pytest.fixture
def shared_file(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    (tmp_path / "hivemind").mkdir()
    (tmp_path / "hivemind" / "_identity.json").write_text('{"name": "shared"}')


def _own_identity():
    identity = MagicMock(spec=NodeIdentity)
    identity.password = CREDS["password"]
    identity.access_key = CREDS["key"]
    identity.default_master = CREDS["host"]
    identity.default_port = CREDS["port"]
    identity.site_id = "site"
    return identity


def test_the_helper_warns_with_the_clause_and_the_fix_and_returns_the_shared_identity(shared_file):
    from hivemind_bus_client.identity import shared_identity_for
    with patch("hivemind_bus_client.identity.LOG.warning") as warning, \
         patch("hivemind_bus_client.identity.NodeIdentity") as ctor:
        result = shared_identity_for("HiveMessageBusClient")
    assert result is ctor.return_value
    ctor.assert_called_once_with()
    message = warning.call_args.args[0]
    assert "HiveMessageBusClient" in message
    assert "HIVEMIND-CRYPTO-1 §2" in message
    assert 'identity=NodeIdentity(app_name="<your-app>")' in message


def _sync(identity=None):
    from hivemind_bus_client.client import HiveMessageBusClient
    with patch.object(HiveMessageBusClient, "connect", return_value=None):
        return HiveMessageBusClient(identity=identity, **CREDS)


def _async(identity=None):
    from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
    return AsyncHiveMessageBusClient(identity=identity, **CREDS)


def _http(identity=None):
    from hivemind_bus_client.http_client import HiveMindHTTPClient
    return HiveMindHTTPClient(identity=identity, **CREDS)


def _protocol(identity=None):
    from hivemind_bus_client.protocol import HiveMindSlaveProtocol
    hm = MagicMock()
    hm.identity = identity
    protocol = HiveMindSlaveProtocol(hm=hm)
    with patch("hivemind_bus_client.protocol.HandShake"):
        protocol.bind(bus=MagicMock())
    return protocol


@pytest.mark.parametrize("build", [_sync, _async, _http, _protocol],
                         ids=["sync", "async", "http", "protocol"])
def test_without_an_identity_each_client_warns_once_and_uses_the_shared_one(build, shared_file):
    shared = _own_identity()
    with patch("hivemind_bus_client.identity.LOG.warning") as warning, \
         patch("hivemind_bus_client.identity.NodeIdentity", return_value=shared):
        client = build()
    assert client.identity is shared
    assert warning.call_count == 1
    assert "HIVEMIND-CRYPTO-1 §2" in warning.call_args.args[0]


@pytest.mark.parametrize("build", [_sync, _async, _http, _protocol],
                         ids=["sync", "async", "http", "protocol"])
def test_with_an_identity_each_client_keeps_it_and_logs_nothing(build):
    own = _own_identity()
    with patch("hivemind_bus_client.identity.LOG.warning") as warning, \
         patch("hivemind_bus_client.identity.NodeIdentity") as ctor:
        client = build(own)
    assert client.identity is own
    ctor.assert_not_called()
    warning.assert_not_called()


def test_send_mycroft_with_app_hands_the_application_identity_to_the_client_and_warns_nothing():
    """send-mycroft was the one CLI command that built the client without
    identity=: with --app the credentials came from the named identity and
    the keys from the shared one, and the fallback warning fired."""
    from click.testing import CliRunner
    from hivemind_bus_client import scripts
    own = _own_identity()
    with patch.object(scripts, "NodeIdentity", return_value=own) as ctor, \
         patch.object(scripts, "HiveMessageBusClient") as client, \
         patch("hivemind_bus_client.identity.LOG.warning") as warning:
        client.return_value.connected_event.wait.return_value = True
        result = CliRunner().invoke(scripts.hmclient_cmds,
                                    ["--app", "foo", "send-mycroft",
                                     "--msg", "speak", "--payload", "{}"])
    assert result.exit_code == 0, result.output
    ctor.assert_called_once_with(app_name="foo", shared_fallback=True)
    assert client.call_args.kwargs.get("identity") is own
    warning.assert_not_called()
