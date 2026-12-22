"""A program that names no identity connects, and is the same node next time.

The program is a real process with an empty HOME, and the server is a real
hivemind-core. The first connect makes the keys. The second start must use
them: the server and the client each pinned the key of the other, so the
handshake that needs both pins, KKpsk0, is the proof.
"""
import stat
import sys
from pathlib import Path

import pytest
from hivescope import TopologyBuilder

sys.path.insert(0, str(Path(__file__).parent.parent))
from unnamed_client_program import run, write  # noqa: E402


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_the_second_start_connects_with_the_pinned_key(tmp_path, kind):
    home = tmp_path / "home"
    script = write(tmp_path / "main.py")
    b = TopologyBuilder()
    m = b.add_master("M0", use_loopback=True)
    m.register_satellite("k", password="correct-horse-battery-staple-92")
    b.start_all()
    try:
        host, port = m.network_protocol.url.rstrip("/").rsplit(":", 1)
        first, _ = run(home, [sys.executable, script], kind, host, port)
        folder = Path(first["path"]).parent
        key = folder / "unnamed-node_noise.key"
        made = key.read_bytes()
        second, _ = run(home, [sys.executable, script], kind, host, port)
    finally:
        b.stop_all()
    assert first["before_connect"] == []
    assert (first["error"], first["pattern"]) == (None, "XXpsk2")
    assert (second["error"], second["pattern"]) == (None, "KKpsk0")
    assert second["path"] == first["path"]
    assert second["pins"] == first["pins"] and first["pins"]
    assert key.read_bytes() == made
    for private in (key, folder / "unnamed-node.pem"):
        assert stat.S_IMODE(private.stat().st_mode) == 0o600
