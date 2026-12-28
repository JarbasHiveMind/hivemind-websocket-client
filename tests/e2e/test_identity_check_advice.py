"""``hivemind-client test-identity`` names the credential that is wrong.

Each case runs the command against a real hub. A wrong password used to read
as an unreachable hub, and a changed hub key used to come with advice about
the access key.

The last cases use the client itself: a bounded ``connect()`` blames the
password only when the password is wrong.
"""
import asyncio
import json
import threading
import time
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from json_database import JsonStorage
from ovos_utils.fakebus import FakeBus

from hivemind_bus_client import noise
from hivemind_bus_client.async_client import AsyncHiveMessageBusClient
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.protocol import HiveMindSlaveProtocol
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
    # only the PSK of a saved password goes to the PSK cache file
    identity.save()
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


def test_a_wrong_password_is_named(identity):
    identity.password = WRONG_PASSWORD
    _assert_names_the_password(_run_test_identity(identity))


def test_a_wrong_password_is_named_with_the_default_timeout(identity):
    """The hub refuses a node after a few failed handshakes, with a reason
    that does not mention the password. The command stops before that."""
    identity.password = WRONG_PASSWORD
    result = _run_test_identity(identity, timeout=30)
    _assert_names_the_password(result)
    assert "too many failed handshakes" not in result.output


def test_a_wrong_password_is_named_when_the_hub_key_is_pinned(tmp_path, identity):
    """With a pinned key the first attempt is KKpsk0, which the hub closes."""
    assert _run_test_identity(identity).exit_code == 0
    assert identity.get_pinned_noise_key(_pin_id(identity))
    identity.password = WRONG_PASSWORD
    identity.save()
    (tmp_path / "node_psks.json").unlink()
    _assert_names_the_password(_run_test_identity(identity))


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


def test_a_stale_cached_psk_is_not_reported_as_a_wrong_password(
        tmp_path, identity, monkeypatch):
    """A cached PSK of an earlier password fails one handshake. The next one
    derives the PSK from the stored password, and that one counts."""
    assert _run_test_identity(identity).exit_code == 0
    identity.forget_noise_key(_pin_id(identity))
    cache_file = tmp_path / "node_psks.json"
    good_cache = json.loads(cache_file.read_text())
    cache_file.write_text(json.dumps({entry: "01" * 32 for entry in good_cache}))
    monkeypatch.setattr(noise, "_derived_psks", {})  # as in a new process

    result = _run_test_identity(identity)

    assert result.exit_code == 0, result.output
    assert "successfully connected" in result.output
    assert json.loads(cache_file.read_text()) == good_cache


def test_a_retry_during_a_slow_derivation_keeps_the_first_handshake(identity):
    """argon2id can take longer than the 5 s retry of ``wait_for_handshake``.
    A second handshake started then cannot read the reply to the first one,
    and a right password looks wrong.

    The events fix the order: derivation 1 starts, the retry runs, message 1
    goes out, and the reply to it is read before a message of the retry.
    """
    first_derivation = threading.Event()
    second_derivation = threading.Event()
    first_message_sent = threading.Event()
    retry_settled = threading.Event()
    reply_read = threading.Event()
    retry_threads = set()
    derive_psk = noise.derive_psk
    start_handshake = HiveMindSlaveProtocol.start_handshake
    start_noise = HiveMindSlaveProtocol.start_noise_handshake
    receive_noise = HiveMindSlaveProtocol.receive_noise_handshake
    emit = HiveMindSlaveProtocol._emit

    def slow_derive(*args, **kwargs):
        if not first_derivation.is_set():
            first_derivation.set()
            # the wait for the handshake does not retry during a derivation,
            # but an application can
            threading.Thread(target=lambda: client.protocol.start_handshake(),
                             daemon=True).start()
            limit = time.monotonic() + 20
            while (time.monotonic() < limit and not second_derivation.is_set()
                   and not retry_settled.wait(0.05)):
                pass
        else:
            second_derivation.set()
            first_message_sent.wait(20)
        return derive_psk(*args, **kwargs)

    def retry(self):
        if not first_derivation.is_set():
            return start_handshake(self)
        retry_threads.add(threading.get_ident())
        try:
            start_handshake(self)
        finally:
            retry_settled.set()

    def start(self, payload, *args, **kwargs):
        start_noise(self, payload, *args, **kwargs)
        first_message_sent.set()

    def hold_the_retry_message(self, message):
        if threading.get_ident() in retry_threads:
            retry_settled.set()
            reply_read.wait(20)
        emit(self, message)

    def receive(self, payload):
        retry_settled.wait(20)
        receive_noise(self, payload)
        reply_read.set()

    client = HiveMessageBusClient(identity=identity)
    with patch.object(noise, "derive_psk", slow_derive), \
            patch.object(HiveMindSlaveProtocol, "start_handshake", retry), \
            patch.object(HiveMindSlaveProtocol, "start_noise_handshake", start), \
            patch.object(HiveMindSlaveProtocol, "_emit", hold_the_retry_message), \
            patch.object(HiveMindSlaveProtocol, "receive_noise_handshake", receive):
        try:
            client.connect(FakeBus(), handshake_max_retries=4)
        except ConnectionRefusedError as error:
            raise AssertionError(f"a right password was refused: {error}") from error
        else:
            # a quick reconnect can hide the failure, so count the starts too
            assert retry_threads, "the retry did not run during the derivation"
            assert not second_derivation.is_set()
        finally:
            client.close()


def test_an_outage_after_a_recovery_is_not_a_wrong_password(master, identity, monkeypatch):
    """The client recovers from a wrong password when the password is
    corrected. A later outage is an outage, not a wrong password."""
    # longer than the wait of connect(), so no attempt uses the old password
    monkeypatch.setattr("hivemind_bus_client.client.REFUSED_RETRY_INTERVAL", 8)
    identity.password = WRONG_PASSWORD
    client = HiveMessageBusClient(identity=identity)
    try:
        with pytest.raises(ConnectionRefusedError, match="password is wrong"):
            client.connect(FakeBus(), handshake_max_retries=4)
        client.password = PASSWORD
        assert client.handshake_event.wait(40)

        master.network_protocol.stop()
        client.close_connection()
        with pytest.raises(RuntimeError, match="timed out"):
            client.wait_for_handshake(timeout=1, max_retries=1)
    finally:
        client.close()


def test_a_new_connect_forgets_the_wrong_password_of_the_last_one(master, identity):
    """A caller can give the same protocol object to a second ``connect()``.
    That connect has the right password and no server, so it times out."""
    identity.password = WRONG_PASSWORD
    client = HiveMessageBusClient(identity=identity)
    try:
        with pytest.raises(ConnectionRefusedError, match="password is wrong"):
            client.connect(FakeBus(), handshake_max_retries=4)
        client.close()
        master.network_protocol.stop()
        client.password = PASSWORD
        with pytest.raises(RuntimeError, match="timed out"):
            client.connect(FakeBus(), protocol=client.protocol,
                           handshake_max_retries=1)
    finally:
        client.close()


def _async_connect(identity, max_retries=None, events=None):
    """Connect and close. ``events`` gets each "open" and "close" of connect()."""
    events = [] if events is None else events

    async def connect():
        client = AsyncHiveMessageBusClient(identity=identity)
        for event in ("open", "close"):
            client.emitter.on(event, lambda *_, name=event: events.append(name))
        try:
            await client.connect(FakeBus(), handshake_max_retries=max_retries)
            return client.protocol._noise_pattern
        finally:
            client.emitter.remove_all_listeners("close")
            await client.close()

    return asyncio.run(asyncio.wait_for(connect(), 60))


def _sync_error(identity, max_retries):
    client = HiveMessageBusClient(identity=identity)
    try:
        with pytest.raises(ConnectionRefusedError) as error:
            client.connect(FakeBus(), handshake_max_retries=max_retries)
        return str(error.value)
    finally:
        client.close()


@pytest.mark.parametrize("max_retries", [0, 1, 4])
def test_the_async_client_names_a_wrong_password_as_the_sync_client_does(
        identity, max_retries):
    identity.password = WRONG_PASSWORD
    sync_error = _sync_error(identity, max_retries)
    with pytest.raises(ConnectionRefusedError) as async_error:
        _async_connect(identity, max_retries)
    assert "the password is wrong" in str(async_error.value)
    assert str(async_error.value) == sync_error


@pytest.fixture
def paired(identity):
    """The identity after its first connection: it starts with KKpsk0."""
    assert _async_connect(identity) == "XXpsk2"
    assert _async_connect(identity) == "KKpsk0"
    return identity


@pytest.mark.parametrize("max_retries", [0, 4, None])
def test_a_paired_async_client_names_a_wrong_password(tmp_path, paired, max_retries):
    paired.password = WRONG_PASSWORD
    paired.save()
    (tmp_path / "node_psks.json").unlink()
    events = []
    with pytest.raises(ConnectionRefusedError) as async_error:
        _async_connect(paired, max_retries, events)
    assert "the password is wrong" in str(async_error.value)
    # the close between the two attempts is not the end of the connection
    assert events == ["open", "open", "close"]
    (tmp_path / "node_psks.json").unlink(missing_ok=True)
    assert str(async_error.value) == _sync_error(paired, 4)


# X25519 accepts the first key and refuses the second one before message 1
@pytest.mark.parametrize("pinned", [OTHER_HUB_KEY, "00" * 32], ids=["valid", "invalid"])
@pytest.mark.parametrize("max_retries", [0, None])
def test_a_paired_async_client_refuses_another_server_key(paired, pinned, max_retries):
    paired.pin_noise_key(_pin_id(paired), pinned)
    events = []
    with pytest.raises(ConnectionRefusedError) as async_error:
        _async_connect(paired, max_retries, events)
    assert "hivemind-client forget-server" in str(async_error.value)
    assert events.count("open") == 2
    assert paired.get_pinned_noise_key(_pin_id(paired)) == pinned
    assert str(async_error.value) == _sync_error(paired, 4)


def test_a_paired_async_client_gets_a_session_after_a_stale_psk(
        tmp_path, paired, monkeypatch):
    cache_file = tmp_path / "node_psks.json"
    good_cache = json.loads(cache_file.read_text())
    cache_file.write_text(json.dumps({entry: "01" * 32 for entry in good_cache}))
    monkeypatch.setattr(noise, "_derived_psks", {})  # as in a new process
    events = []
    assert _async_connect(paired, 0, events) == "XXpsk2"
    assert events == ["open", "open"]
    assert json.loads(cache_file.read_text()) == good_cache


def test_a_paired_async_client_names_the_lockout_of_the_server(paired):
    """The server refuses an access key after some failed handshakes."""
    paired.password = WRONG_PASSWORD
    for _ in range(8):
        with pytest.raises(ConnectionRefusedError) as error:
            _async_connect(paired)
        if "too many failed handshakes" in str(error.value):
            break
    paired.password = PASSWORD
    with pytest.raises(ConnectionRefusedError, match="too many failed handshakes"):
        _async_connect(paired)


def test_a_close_during_the_first_attempt_opens_no_second_connection(paired):
    """The application closes the client after the server ended KKpsk0."""
    paired.pin_noise_key(_pin_id(paired), OTHER_HUB_KEY)
    opened = []

    async def connect():
        client = AsyncHiveMessageBusClient(identity=paired)
        client.emitter.on("open", lambda: opened.append(1))
        ask = client._ask_for_the_retry

        def ask_and_close():
            closing.append(asyncio.ensure_future(client.close()))
            return ask()

        closing = []
        client._ask_for_the_retry = ask_and_close
        with pytest.raises(RuntimeError, match="timed out"):
            await client.connect(FakeBus(), handshake_max_retries=0)
        await asyncio.gather(*closing)

    asyncio.run(asyncio.wait_for(connect(), 60))
    assert opened == [1]


def test_the_async_client_connects_again_after_a_wrong_password(identity):
    async def connect():
        client = AsyncHiveMessageBusClient(identity=identity)
        client.password = WRONG_PASSWORD
        try:
            with pytest.raises(ConnectionRefusedError, match="password is wrong"):
                await client.connect(FakeBus(), handshake_max_retries=1)
            client.password = PASSWORD
            await client.connect(FakeBus(), protocol=client.protocol,
                                 handshake_max_retries=1)
            assert client.handshake_event.is_set()
        finally:
            await client.close()

    asyncio.run(asyncio.wait_for(connect(), 60))


def test_a_wait_before_connect_times_out(identity):
    async def wait():
        client = AsyncHiveMessageBusClient(identity=identity)
        with pytest.raises(RuntimeError, match="timed out"):
            await client.wait_for_handshake(timeout=0.1, max_retries=0)

    asyncio.run(asyncio.wait_for(wait(), 10))
