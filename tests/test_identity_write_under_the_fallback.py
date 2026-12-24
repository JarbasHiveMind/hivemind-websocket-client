"""A named application that reads the shared identity never changes it."""
import os
from os.path import dirname, isfile, join

import pytest
from json_database import JsonConfigXDG
from ovos_utils.xdg_utils import xdg_config_home
from poorman_handshake.asymmetric.utils import load_RSA_key

from hivemind_bus_client.identity import NodeIdentity

NOISE_KEY = bytes(range(32))


@pytest.fixture
def shared(tmp_path, monkeypatch):
    """The shared identity after its first connection."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HIVEMIND_DISABLE_PASSWORD_STRENGTH_CHECK", "1")
    identity = NodeIdentity(identity_file=JsonConfigXDG(
        "_identity", subfolder="hivemind", xdg_folder=str(xdg_config_home())))
    identity.access_key = "shared-key"
    identity.password = "shared-password"
    identity.default_master = "ws://server.local"
    identity.create_keys()
    identity.save()
    with open(identity.noise_key, "wb") as key:
        key.write(NOISE_KEY)
    return identity


def _files(identity):
    """Every file of the shared identity, not those of the applications."""
    base = dirname(identity.IDENTITY_FILE.path)
    paths = [join(base, name) for name in os.listdir(base)]
    return {path: open(path, "rb").read() for path in paths if isfile(path)}


def _public_half(identity):
    return load_RSA_key(identity.private_key).public_key().export_key().decode()


def _noise_key(identity):
    with open(identity.noise_key, "rb") as key:
        return key.read()


def test_new_keys_leave_the_shared_identity_as_it_is(shared):
    before = _files(shared)
    app = NodeIdentity(app_name="sat")
    app.create_keys()
    app.save()
    assert _files(shared) == before

    app = NodeIdentity(app_name="sat")
    assert app.uses_shared_fallback is False
    assert app.public_key != shared.public_key
    assert _public_half(app) == app.public_key
    assert (app.access_key, app.password, app.default_master) == (
        "shared-key", "shared-password", "ws://server.local")
    assert _noise_key(app) == NOISE_KEY


def test_a_save_writes_only_to_the_file_of_the_application(shared):
    before = _files(shared)
    app = NodeIdentity(app_name="sat")
    app.site_id = "kitchen"
    app.save()
    assert _files(shared) == before

    app = NodeIdentity(app_name="sat")
    assert (app.site_id, app.access_key) == ("kitchen", "shared-key")
    assert app.public_key == shared.public_key
    assert _noise_key(app) == NOISE_KEY

    shared.create_keys()  # its new pair does not replace that of the application
    assert _public_half(app) == app.public_key


def test_another_access_key_gets_another_noise_key(shared):
    app = NodeIdentity(app_name="sat")
    app.access_key = "own-key"
    app.save()
    assert dirname(NodeIdentity(app_name="sat").noise_key) == dirname(
        app.IDENTITY_FILE.path) != dirname(shared.noise_key)


def test_a_shared_identity_that_never_connected_shares_its_first_noise_key(shared):
    os.remove(shared.noise_key)
    app = NodeIdentity(app_name="sat")
    app.create_keys()
    app.save()
    assert NodeIdentity(app_name="sat").noise_key == shared.noise_key


def test_a_pin_takes_no_other_change_to_the_shared_file(shared):
    app = NodeIdentity(app_name="sat")
    app.site_id = "kitchen"
    app.pin_noise_key("server.local:5678", "aa" * 32)
    shared.reload()
    assert shared.pinned_noise_keys == {"server.local:5678": "aa" * 32}
    assert shared.site_id is None
    assert app.site_id == "kitchen"
    assert app.forget_noise_key("server.local:5678")
    shared.reload()
    assert shared.pinned_noise_keys == {}
