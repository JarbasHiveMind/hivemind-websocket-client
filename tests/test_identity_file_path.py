"""An explicit identity path uses the same storage as a supplied JsonStorage."""
import pytest
from json_database import JsonStorage

from hivemind_bus_client.exceptions import IdentityFileCorrupted
from hivemind_bus_client.identity import NodeIdentity


def test_identity_path_round_trip(tmp_path):
    path = str(tmp_path / "node.json")
    identity = NodeIdentity(identity_file=path)
    identity.name = "kitchen"
    identity.save()

    assert NodeIdentity(identity_file=path).name == "kitchen"
    store = JsonStorage(path)
    assert NodeIdentity(identity_file=store).IDENTITY_FILE is store
    assert store["name"] == "kitchen"


def test_corrupt_identity_path(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    path = tmp_path / "node.json"
    path.write_text('{"name":', encoding="utf-8")

    with pytest.raises(IdentityFileCorrupted):
        NodeIdentity(identity_file="~/node.json")
    assert path.read_text(encoding="utf-8") == '{"name":'
