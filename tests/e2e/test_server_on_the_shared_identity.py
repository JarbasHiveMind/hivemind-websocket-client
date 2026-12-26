"""hivemind-core makes a missing RSA pair at its start.

When its identity comes from the shared file, that file must stay as it is.
The server must also keep its Noise key, because its clients have it pinned.
"""
from hivemind_core.service import _ensure_node_identity
from json_database import JsonConfigXDG
from poorman_handshake.asymmetric.utils import load_RSA_key

from hivemind_bus_client.identity import NodeIdentity

NOISE_KEY = bytes(range(32))


def test_a_server_without_a_public_key_leaves_the_shared_file(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    # conftest.py gives NodeIdentity one folder for the whole suite
    monkeypatch.setattr("hivemind_bus_client.identity.JsonConfigXDG", JsonConfigXDG)
    folder = tmp_path / "config" / "hivemind"
    folder.mkdir(parents=True)
    (folder / "_identity.json").write_text('{"name": "box"}')
    (folder / "box_noise.key").write_bytes(NOISE_KEY)

    _ensure_node_identity(NodeIdentity(app_name="hivemind-core"))

    assert (folder / "_identity.json").read_text() == '{"name": "box"}'
    assert sorted(path.name for path in folder.iterdir()) == [
        "_identity.json", "box_noise.key", "hivemind-core"]
    server = NodeIdentity(app_name="hivemind-core")
    assert not server.uses_shared_fallback
    with open(server.noise_key, "rb") as key:
        assert key.read() == NOISE_KEY
    pair = load_RSA_key(server.private_key)
    assert server.public_key == pair.public_key().export_key().decode()
