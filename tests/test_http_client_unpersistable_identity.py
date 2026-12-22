"""The HTTP client refuses an identity that cannot persist, at connect.

A bare ``NodeIdentity()`` with no app_name and no shared file refuses to
create the shared identity file. The first Noise contact must pin the server
key, and that pin needs a write. The websocket clients refuse such an
identity at the start of ``connect()`` (#295). The HTTP client must do the
same, before it sends ``/connect`` to the server, with the error that names
``--app`` and ``--shared``, and before the protocol bind writes an RSA key
into the shared directory.
"""
from unittest.mock import patch

import pytest

from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity


class ServerReached(Exception):
    """The client sent a request to the server."""


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def _client(identity):
    return HiveMindHTTPClient(key="k", password="p", host="http://127.0.0.1",
                              port=5678, identity=identity)


def test_connect_refuses_an_unpersistable_identity(home):
    identity = NodeIdentity()
    assert identity.refuses_to_create_shared
    client = _client(identity)
    with patch("hivemind_bus_client.http_client.requests.post",
               side_effect=ServerReached) as post:
        with pytest.raises(ValueError, match="--app <your-app>") as refusal:
            client.connect(handshake_max_retries=1)
    assert "--shared set-identity" in str(refusal.value)
    post.assert_not_called()
    # the protocol bind generates an RSA key in the shared directory
    assert [p for p in home.rglob("*") if p.is_file()] == []


def test_connect_with_an_app_identity_reaches_the_server(home):
    client = _client(NodeIdentity(app_name="http-test-app"))
    with patch("hivemind_bus_client.http_client.requests.post",
               side_effect=ServerReached) as post:
        with pytest.raises(ServerReached):
            client.connect(handshake_max_retries=1)
    post.assert_called_once()
