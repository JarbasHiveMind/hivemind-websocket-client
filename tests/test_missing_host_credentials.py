"""Regression tests for connecting commands with an incomplete identity."""
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from json_database import JsonStorage

from hivemind_bus_client import scripts
from hivemind_bus_client.identity import NodeIdentity


@pytest.mark.parametrize("command, extra", [
    ("terminal", []),
    ("escalate", ["--msg", "speak", "--payload", "{}"]),
    ("propagate", ["--msg", "speak", "--payload", "{}"]),
])
def test_missing_host_reports_identity_error(tmp_path, command, extra):
    """Credentials without a host must not crash during host normalisation."""
    identity = NodeIdentity(identity_file=JsonStorage(
        str(tmp_path / "identity.json"), disable_lock=True))
    identity.access_key = "key"
    identity.password = "password"
    identity.save()

    with patch.object(scripts, "_node_identity", return_value=identity), \
         patch.object(scripts, "HiveMessageBusClient") as client:
        result = CliRunner().invoke(
            scripts.hmclient_cmds, ["--app", "test-app", command] + extra)

    assert isinstance(result.exception, RuntimeError), repr(result.exception)
    assert "NodeIdentity not set" in str(result.exception)
    client.assert_not_called()
