"""A new ``connect()`` starts with no refusal of the last one."""
import time
from unittest.mock import patch

import pytest
from hivescope import TopologyBuilder
from json_database import JsonStorage
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client import noise
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity

PASSWORD = "right-horse-battery-staple-92"


@pytest.mark.xfail(strict=True, raises=ConnectionRefusedError,
                   reason="hivemind-websocket-client#399")
def test_a_second_connect_forgets_the_old_refusal(tmp_path):
    """The first handshake of a slow computer takes longer than one wait."""
    builder = TopologyBuilder()
    master = builder.add_master("M0", use_loopback=True)
    builder.start_all()
    host, port = master.network_protocol.url.replace("ws://", "").rstrip("/").split(":")
    identity = NodeIdentity(identity_file=JsonStorage(str(tmp_path / "node.json")))
    identity.access_key = "late-key"
    identity.password = PASSWORD
    identity.default_master = f"ws://{host}"
    identity.default_port = int(port)
    identity.name = "late-node"
    identity.noise_key = str(tmp_path / "node.key")
    client = HiveMessageBusClient(identity=identity)
    derive_psk = noise.derive_psk

    def slow_derive(*args, **kwargs):
        time.sleep(7)
        return derive_psk(*args, **kwargs)

    try:
        with pytest.raises(ConnectionRefusedError, match="invalid api key"):
            client.connect(FakeBus(), handshake_max_retries=4)
        client.close()
        master.register_satellite("late-key", password=PASSWORD)
        with patch.object(noise, "derive_psk", slow_derive):
            client.connect(FakeBus(), handshake_max_retries=4)
        assert client.handshake_event.is_set()
    finally:
        client.close()
        builder.stop_all()
