"""A named application that reads the shared identity never changes it."""
import os
import shutil
from os.path import dirname, isabs, isfile, join
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from json_database import JsonConfigXDG
from ovos_utils.xdg_utils import xdg_config_home
from poorman_handshake.asymmetric.utils import load_RSA_key

from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.scripts import hmclient_cmds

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


@pytest.mark.parametrize("change", ["command", "same object", "older object"])
def test_a_later_access_key_gets_another_noise_key(shared, change):
    older = NodeIdentity(app_name="sat")
    app = NodeIdentity(app_name="sat")
    app.save()
    assert app.noise_key == shared.noise_key
    if change == "command":
        _set_identity("--app", "sat", "set-identity", "--key", "own-key")
    else:
        writer = app if change == "same object" else older
        writer.access_key = "own-key"
        writer.save()
    now = NodeIdentity(app_name="sat")
    assert now.access_key == "own-key"
    assert dirname(now.noise_key) == dirname(now.IDENTITY_FILE.path)
    assert _noise_key(shared) == NOISE_KEY


def test_the_same_access_key_keeps_the_shared_noise_key(shared):
    NodeIdentity(app_name="sat").save()
    _set_identity("--app", "sat", "set-identity", "--key", "shared-key", "--siteid", "attic")
    assert NodeIdentity(app_name="sat").noise_key == shared.noise_key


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


def _set_identity(*args):
    result = CliRunner().invoke(hmclient_cmds, args)
    assert result.exit_code == 0, result.output


def test_a_save_keeps_a_newer_file_of_the_application(shared):
    app = NodeIdentity(app_name="sat")  # it runs since before the command
    _set_identity("--app", "sat", "set-identity", "--key", "own-key",
                  "--password", "own-password", "--host", "own.local")
    written = NodeIdentity(app_name="sat")
    app.site_id = "kitchen"
    app.save()

    now = NodeIdentity(app_name="sat")
    assert (now.access_key, now.password, now.default_master, now.site_id) == (
        "own-key", "own-password", "ws://own.local", "kitchen")
    assert now.public_key == written.public_key == _public_half(now)
    assert now.noise_key == written.noise_key != shared.noise_key
    assert app.access_key == "own-key"


def test_a_save_keeps_the_new_keys_of_another_process(shared):
    first, second = NodeIdentity(app_name="sat"), NodeIdentity(app_name="sat")
    first.create_keys()
    first.save()
    second.site_id = "kitchen"
    second.save()
    now = NodeIdentity(app_name="sat")
    assert now.public_key == first.public_key == _public_half(now)
    assert now.public_key != shared.public_key
    assert now.site_id == "kitchen"


def test_a_removed_field_stays_removed_in_a_newer_file(shared):
    app = NodeIdentity(app_name="sat")
    NodeIdentity(app_name="sat").save()
    del app.IDENTITY_FILE["default_master"]
    app.save()
    assert NodeIdentity(app_name="sat").default_master is None


def test_a_new_shared_access_key_does_not_take_the_noise_key_away(shared):
    """The server knows the old access key with the shared Noise key."""
    app = NodeIdentity(app_name="sat")
    _set_identity("--shared", "set-identity", "--key", "new-shared-key")
    app.save()
    now = NodeIdentity(app_name="sat")
    assert now.access_key == "shared-key"
    assert _noise_key(now) == NOISE_KEY


def test_a_new_name_does_not_take_the_noise_key_away(shared):
    app = NodeIdentity(app_name="sat")
    app.name = "kitchen"  # the default file name of the key has this name
    app.save()
    assert _noise_key(NodeIdentity(app_name="sat")) == NOISE_KEY


def test_a_copy_in_another_home_has_the_same_keys(shared, tmp_path, monkeypatch):
    app = NodeIdentity(app_name="sat")
    app.save()
    assert not isabs(app.IDENTITY_FILE["noise_key"])
    shutil.move(tmp_path / "config", tmp_path / "other")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "other"))
    moved = NodeIdentity(app_name="sat")
    assert moved.noise_key.startswith(str(tmp_path / "other"))
    assert _noise_key(moved) == NOISE_KEY
    assert _public_half(moved) == shared.public_key


def test_a_noise_key_in_another_folder_keeps_its_absolute_path(shared, tmp_path):
    key = tmp_path / "keys" / "noise.key"
    key.parent.mkdir()
    key.write_bytes(NOISE_KEY)
    shared.noise_key = str(key)
    shared.save()
    app = NodeIdentity(app_name="sat")
    app.save()
    assert NodeIdentity(app_name="sat").IDENTITY_FILE["noise_key"] == str(key)
    assert NodeIdentity(app_name="sat").noise_key == str(key)


def test_the_first_own_save_tells_the_user_once(shared):
    app = NodeIdentity(app_name="sat")
    with patch("hivemind_bus_client.identity.LOG.warning") as warning:
        app.save()
        app.save()
    warning.assert_called_once()
    message = warning.call_args.args[0]
    assert app.IDENTITY_FILE.path in message
    assert "hivemind-client --app sat set-identity" in message
