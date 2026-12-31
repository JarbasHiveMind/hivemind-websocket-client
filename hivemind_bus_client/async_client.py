"""asyncio-native HiveMind bus client.

Mirrors :class:`hivemind_bus_client.client.HiveMessageBusClient` but uses
the :mod:`websockets` library and :mod:`asyncio` primitives. All
transport-independent pieces (handshake state machine, encryption,
binary serialization, ``HiveMessage`` envelopes, ``NodeIdentity``,
``HiveMindSlaveProtocol``) are reused without modification.

This is an optional path: bare ``pip install hivemind-bus-client`` keeps
the threading-based client and does not require ``websockets``. To use
this module, install with ``pip install hivemind-bus-client[async]``.

Public surface mirrors the sync client where it makes sense:

- :class:`AsyncHiveMessageBusClient` — connect/emit/wait via ``await``.
- :class:`AsyncHiveMessageWaiter` / :class:`AsyncHivePayloadWaiter` —
  asyncio.Event-based waiters.

Handler registration (``on`` / ``once`` / ``remove``) stays synchronous,
keeping :class:`hivemind_bus_client.protocol.HiveMindSlaveProtocol`
drop-in compatible with both clients.
"""
from __future__ import annotations

import asyncio
import json
import ssl
from typing import Awaitable, Callable, Optional, Union

import pybase64
from ovos_bus_client import Message as MycroftMessage
from ovos_bus_client.conf import MessageBusClientConf
from ovos_bus_client.session import Session
from ovos_utils.fakebus import FakeBus
from ovos_utils.log import LOG
from pyee import EventEmitter

try:  # optional dep
    import websockets
    from websockets.exceptions import (ConnectionClosed,
                                       ConnectionClosedError,
                                       ConnectionClosedOK)
except ImportError:  # pragma: no cover - import-time guard
    websockets = None
    ConnectionClosed = ConnectionClosedError = ConnectionClosedOK = Exception

from hivemind_bus_client.encryption import (SupportedCiphers,
                                            SupportedEncodings, decrypt_bin,
                                            decrypt_from_json, encrypt_as_json,
                                            encrypt_bin, hybrid_encrypt)
from hivemind_bus_client.identity import NodeIdentity, shared_identity_for
from hivemind_bus_client.noise import NoiseTransportFailed
from hivemind_bus_client.exceptions import HandshakeNotComplete, MetadataTooLarge
from hivemind_bus_client.keepalive import websocket_keepalive_options
from hivemind_bus_client.message import HiveMessage, HiveMessageType, shape_error
from hivemind_bus_client.serialization import (BINARY_ENCODABLE_TYPES,
                                               HiveMindBinaryPayloadType,
                                               decode_bitstring, get_bitstring,
                                               is_handshake_frame)
from hivemind_bus_client.util import (check_password, parse_text_frame,
                                     serialize_message,
                                     unencrypted_frame_allowed)


_MISSING_WEBSOCKETS = (
    "The 'websockets' package is required for AsyncHiveMessageBusClient. "
    "Install it with: pip install hivemind-bus-client[async]"
)


class BinaryDataCallbacks:
    """Same shape as the sync client's callbacks; sync methods called from
    the receive task. Override if you need to handle TTS/file binaries."""

    def handle_receive_tts(self, bin_data: bytes, utterance: str,
                           lang: str, file_name: str):
        LOG.warning(f"Ignoring received binary TTS audio: {utterance} "
                    f"with {len(bin_data)} bytes")

    def handle_receive_file(self, bin_data: bytes, file_name: str):
        LOG.warning(f"Ignoring received binary file: {file_name} "
                    f"with {len(bin_data)} bytes")


class AsyncHiveMessageWaiter:
    """Wait for one HiveMessage of a given type. Same semantics as the
    sync ``HiveMessageWaiter`` but on ``asyncio.Event``."""

    def __init__(self, bus: "AsyncHiveMessageBusClient",
                 message_type: Union[HiveMessageType, str]):
        self.bus = bus
        self.msg_type = message_type
        self.received_msg: Optional[HiveMessage] = None
        self._event = asyncio.Event()
        self.bus.on(self.msg_type, self._handler)

    def _handler(self, message: HiveMessage):
        self.received_msg = message
        self._event.set()

    async def wait(self, timeout: float = 3.0) -> Optional[HiveMessage]:
        try:
            await asyncio.wait_for(self._event.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            pass
        finally:
            self.cancel()
        return self.received_msg

    def cancel(self):
        """Stop listening. Call it when ``wait()`` will not be called."""
        self.bus.remove(self.msg_type, self._handler)


class AsyncHivePayloadWaiter(AsyncHiveMessageWaiter):
    """Wait for a HiveMessage whose inner payload matches ``payload_type``."""

    def __init__(self, bus: "AsyncHiveMessageBusClient",
                 payload_type: Union[HiveMessageType, str],
                 message_type: Union[HiveMessageType, str] = HiveMessageType.BUS):
        super().__init__(bus=bus, message_type=message_type)
        self.payload_type = payload_type

    def _handler(self, message: HiveMessage):
        if getattr(message.payload, "msg_type", None) == self.payload_type:
            super()._handler(message)


class AsyncHiveMessageBusClient:
    """asyncio-native HiveMind bus client.

    Parameters mirror the sync :class:`HiveMessageBusClient`. The connect
    lifecycle is explicit: instantiate, then ``await connect()``. All I/O
    methods are coroutines; handler registration (``on``, ``once``,
    ``remove``) is synchronous so existing
    :class:`HiveMindSlaveProtocol` handlers work unchanged.

    Typical usage::

        bus = AsyncHiveMessageBusClient(key="...", password="...")
        await bus.connect()
        await bus.emit(HiveMessage(HiveMessageType.BUS, payload=mycroft_msg))
        reply = await bus.wait_for_response(query, timeout=3.0)
        await bus.close()
    """

    # True from a refused cleartext message until the next connection opens:
    # frames that are already in the receive buffer arrive before the close
    _refused_cleartext = False

    #: Older async clients pinned the server key under its ``node_id``. The
    #: slave protocol checks that pin when there is no host:port pin.
    reads_node_id_pin = True

    # seconds emit() waits for the handshake of an open connection
    _EMIT_HANDSHAKE_TIMEOUT = 10.0

    def __init__(self,
                 key: Optional[str] = None,
                 password: Optional[str] = None,
                 crypto_key: Optional[str] = None,
                 host: Optional[str] = None,
                 port: Optional[int] = None,
                 useragent: str = "",
                 self_signed: bool = True,
                 share_bus: bool = False,
                 compress: bool = True,
                 binarize: bool = True,
                 identity: Optional[NodeIdentity] = None,
                 internal_bus=None,
                 bin_callbacks: Optional[BinaryDataCallbacks] = None,
                 websocket_ping_interval: Optional[float] = None,
                 websocket_ping_timeout: Optional[float] = None,
                 max_protocol_version: int = 3):
        if websockets is None:
            raise ImportError(_MISSING_WEBSOCKETS)

        self.bin_callbacks = bin_callbacks or BinaryDataCallbacks()
        # highest HiveMind protocol version this client will negotiate
        # (HIVEMIND-WIRE-1 §2), mirroring the sync client. 3 -> Noise
        # handshake when the server also supports it. A server capped at 2 or
        # lower gets the legacy handshake, or a refusal when its key is
        # pinned. The shared HiveMindSlaveProtocol._should_use_noise reads
        # this attribute, so it MUST exist for v3 Noise to be negotiated. 2
        # forbids the Noise handshake.
        self.max_protocol_version = max_protocol_version
        # established protocol v3 Noise session (None on v2 and below)
        self.noise_transport = None
        self.json_encoding = SupportedEncodings.JSON_HEX
        self.cipher = SupportedCiphers.AES_GCM

        self.identity = identity
        self._password = password
        self._access_key = key
        self._name = useragent
        self._port = port
        self._host = host
        self.init_identity()

        self.crypto_key = crypto_key
        self.allow_self_signed = self_signed
        self.share_bus = share_bus
        self.compress = compress
        self.binarize = binarize
        self.websocket_ping_interval = websocket_ping_interval
        self.websocket_ping_timeout = websocket_ping_timeout

        # asyncio primitives
        self.connected_event = asyncio.Event()
        self.handshake_event = asyncio.Event()

        # internal OVOS bus (FakeBus in async mode unless caller provides one)
        if not internal_bus:
            sess = Session()
            self.internal_bus = FakeBus(session=sess)
        else:
            sess = Session(session_id=internal_bus.session_id)
            self.internal_bus = internal_bus
        self.session_id = sess.session_id
        LOG.info(f"Session ID: {sess.session_id}")

        self.emitter = EventEmitter()
        self._ws: Optional["websockets.WebSocketClientProtocol"] = None
        self._receive_task: Optional[asyncio.Task] = None
        # the event loop of connect(), for senders on other threads
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.protocol = None  # bound in connect()

        # Reconnecting cannot fix a wrong key or password: the credentials do
        # not change between attempts. When the hub closes with the auth-reject
        # code we record the reason here and stop waiting, mirroring the sync
        # client's ``_auth_rejected``.
        self._auth_rejected: Optional[str] = None
        self._auth_rejected_event = asyncio.Event()
        # A failed KKpsk0 asks the running wait_for_handshake() for one more
        # connection.
        self._kk_retry_event = asyncio.Event()
        self._handshake_waits = 0
        # Serializes connect/close so a re-connect cannot orphan the previous
        # websocket and receive task.
        self._lifecycle_lock = asyncio.Lock()

    #: WebSocket close code the hub sends when it refuses the credentials
    #: (mirrors :attr:`HiveMessageBusClient.AUTH_REJECTED_CLOSE_CODE`).
    AUTH_REJECTED_CLOSE_CODE = 1008

    # ------------------------------------------------------------------
    # identity / config — copied from sync client (CPU-only, no I/O)
    # ------------------------------------------------------------------

    def init_identity(self, site_id: Optional[str] = None):
        self.identity = self.identity or shared_identity_for(type(self).__name__)
        # Credentials say how to reach one master; they are not the node's
        # identity. Writing them back overwrote the node's own access key,
        # password and name on the first save — and pinning a peer key saves.
        self._password = self._password or self.identity.password
        check_password(self._password)
        self._access_key = self._access_key or self.identity.access_key
        self._host = self._host or self.identity.default_master
        self._port = self._port or self.identity.default_port
        self._name = self._name or "AsyncHiveMessageBusClientV0.0.1"
        self._site_id = site_id or self.identity.site_id

        if not self._access_key or not self._password:
            raise RuntimeError(
                "NodeIdentity not set, please pass key and password or "
                "call 'hivemind-client set-identity'")
        if not self._host:
            raise RuntimeError(
                "host not set, please pass host and port or "
                "call 'hivemind-client set-identity'")

    @property
    def useragent(self) -> str:
        return self._name

    @useragent.setter
    def useragent(self, val: str):
        self._name = val

    @property
    def password(self) -> str:
        return self._password

    @password.setter
    def password(self, val: str):
        check_password(val)
        self._password = val

    @property
    def key(self) -> str:
        return self._access_key

    @key.setter
    def key(self, val: str):
        self._access_key = val

    @property
    def site_id(self) -> Optional[str]:
        return self._site_id

    @site_id.setter
    def site_id(self, val: str):
        self._site_id = val

    @property
    def config(self) -> MessageBusClientConf:
        """The endpoint this client connects to, as the sync client has it.

        The slave protocol pins the server's Noise key under
        ``config.host:config.port``, and ``hivemind-client forget-server``
        removes the pin under that id.
        """
        host = self._host
        return MessageBusClientConf(
            host=host.replace("ws://", "").replace("wss://", "").strip(),
            port=self._port, route="/", ssl=host.startswith("wss://"))

    @staticmethod
    def build_url(key: str, host: str = "127.0.0.1", port: int = 5678,
                  useragent: str = "AsyncHiveMessageBusClientV0.0.1",
                  ssl: bool = True) -> str:
        scheme = "wss" if ssl else "ws"
        encoded = pybase64.b64encode(f"{useragent}:{key}".encode("utf-8")).decode("utf-8")
        return f"{scheme}://{host}:{port}?authorization={encoded}"

    # ------------------------------------------------------------------
    # connection lifecycle
    # ------------------------------------------------------------------

    async def connect(self, bus=None, protocol=None, site_id: Optional[str] = None,
                       handshake_max_retries: Optional[int] = None):
        """Open the WebSocket, bind the slave protocol, complete handshake.

        Blocks (awaits) until the HiveMind handshake completes successfully
        or raises if it times out.

        None retries forever; pass a bound so a failed handshake fails fast.
        """
        from hivemind_bus_client.protocol import HiveMindSlaveProtocol

        self.loop = asyncio.get_running_loop()
        # Fail closed before the handshake: the first Noise contact must pin
        # the server key, and an identity that refuses to persist cannot.
        self.identity._refuse_if_it_would_create_the_shared_file("pin a server key in")
        bus = bus if bus is not None else FakeBus()
        # The site this connection reports is the client's, not the identity's
        # — writing it back would rewrite the node's own site, and reading it
        # back would silently ignore `client.site_id = ...` set before connect.
        self._site_id = site_id or self._site_id or self.identity.site_id

        previous = self.protocol
        same_protocol = protocol is not None and protocol is previous
        if protocol is None:
            LOG.debug("Initializing HiveMindSlaveProtocol")
            self.protocol = HiveMindSlaveProtocol(
                self,
                shared_bus=self.share_bus,
                site_id=self._site_id or "unknown",
                identity=self.identity,
            )
        else:
            self.protocol = protocol
            self.protocol.identity = self.identity
            if self._site_id is not None:
                self.protocol.site_id = self._site_id

        if previous is not None and previous is not self.protocol:
            previous.unbind()

        async with self._lifecycle_lock:
            # A re-connect (or a connect after an unclosed drop) must not leave
            # the previous websocket and receive task running: tear them down
            # first, otherwise both orphaned objects keep consuming the socket.
            if self._ws is not None:
                # the previous session must not make the new socket look ready
                self.connected_event.clear()
                self.handshake_event.clear()
                self.crypto_key = None
                self.noise_transport = None
                if same_protocol:
                    self.protocol.reset_connection_state()
            await self._teardown_transport()
            self._auth_rejected = None
            self._auth_rejected_event.clear()
            self._kk_retry_event.clear()
            await self._open_transport()

        # Bind protocol — its bind() registers handlers on the emitter and
        # may emit the handshake start.
        self.protocol.bind(bus)
        await self.wait_for_handshake(max_retries=handshake_max_retries)

    async def _open_transport(self):
        """Open the websocket and read it. The caller holds the lifecycle lock."""
        endpoint = self.config
        url = self.build_url(
            key=self.key, host=endpoint.host, port=endpoint.port,
            useragent=self.useragent, ssl=endpoint.ssl,
        )
        LOG.info(f"Connecting to HiveMind: {url}")

        ssl_ctx = None
        if endpoint.ssl and self.allow_self_signed:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        self._ws = await websockets.connect(
            url, ssl=ssl_ctx, **self._websocket_keepalive_options()
        )
        self._refused_cleartext = False
        if self.protocol is not None:
            self.protocol.connection_opened()
        self.connected_event.set()
        self.emitter.emit("open")
        self._receive_task = asyncio.create_task(self._receive_loop())

    def _ask_for_the_retry(self) -> bool:
        """True when a running wait_for_handshake() opens the next connection.

        A ``KKpsk0`` failed, and ``XXpsk2`` on a new connection tells why.
        """
        if (not self._handshake_waits or self.protocol is None
                or not self.protocol.kk_attempt_failed()):
            return False
        self._kk_retry_event.set()
        return True

    async def _retry_after_kk(self):
        async with self._lifecycle_lock:
            if not self._kk_retry_event.is_set():
                return  # another task closed the client or connected again
            self._kk_retry_event.clear()
            self.protocol.reset_connection_state()  # selects XXpsk2
            await self._teardown_transport()
            # close_connection() took them off the bus
            self.protocol.release_bus()
            self.protocol.internal_protocol.register_bus_handlers()
            await self._open_transport()

    async def _teardown_transport(self):
        """Cancel the receive task and close the websocket, nulling both.

        Idempotent, so connect() can call it to reclaim a prior session and
        close() can call it to shut down for good.
        """
        task = self._receive_task
        self._receive_task = None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        ws = self._ws
        self._ws = None
        if ws is not None:
            try:
                await ws.close()
            except Exception:
                pass

    async def close_connection(self):
        """Close the current websocket, leaving the client reusable.

        Counterpart of :meth:`HiveMessageBusClient.close_connection`. The
        async client has no reconnect loop of its own — the caller drives
        ``connect()`` — so this is the same as :meth:`close`, except for a
        failed ``KKpsk0`` during ``connect()``, which gets its ``XXpsk2``.
        """
        await self._close()
        if not self._ask_for_the_retry():
            self.emitter.emit("close")

    def latch_refusal(self, reason: str) -> None:
        """Record a refusal that no retry can fix, and wake the waiter.

        The protocol calls this when this client refuses the server, such
        as for a server key that contradicts the pinned key.
        ``wait_for_handshake`` then raises ``ConnectionRefusedError``.
        """
        self._auth_rejected = reason
        LOG.error(f"HiveMind connection refused: {reason}. Not reconnecting.")
        self._auth_rejected_event.set()
        try:
            self.emitter.emit("auth_rejected", reason)
        except Exception:  # noqa: BLE001
            LOG.exception("failed to emit auth_rejected")

    async def close(self):
        """Cleanly close the WebSocket and stop the receive loop."""
        await self._close()
        self.emitter.emit("close")

    async def _close(self):
        async with self._lifecycle_lock:
            self.handshake_event.clear()
            self.crypto_key = None
            self.noise_transport = None
            self.connected_event.clear()
            self._kk_retry_event.clear()
            if self.protocol is not None:
                # the sync client does this in _clear_connection_state: a
                # protocol reused across connections must not carry the
                # previous session's handshake state into the next one
                self.protocol.reset_connection_state()
                self.protocol.release_bus()
            await self._teardown_transport()

    def on_receive_thread(self) -> bool:
        """True: the event loop that sends also reads the socket."""
        return True

    async def wait_for_handshake(self, timeout: float = 5.0, max_retries: Optional[int] = None):
        """Wait until the HiveMind handshake state machine reports success.

        Mirrors the sync client's retry loop, using asyncio sleeps. The
        default is to keep waiting forever. A failed ``KKpsk0`` gets one more
        connection, with ``XXpsk2``.

        Raises:
            ConnectionRefusedError: the password or the access key is wrong,
                or the server key is not the pinned key. This client does not
                connect again by itself, so this ends a wait with no limit too.
            RuntimeError: no handshake after ``max_retries`` retries.
        """
        self._handshake_waits += 1
        try:
            await self._wait_for_handshake(timeout, max_retries)
        finally:
            self._handshake_waits -= 1

    async def _wait_for_handshake(self, timeout: float, max_retries: Optional[int]):
        attempts = 0
        while not self.handshake_event.is_set():
            waits = [asyncio.ensure_future(event.wait()) for event in (
                self.handshake_event, self._auth_rejected_event, self._kk_retry_event)]
            try:
                await asyncio.wait(waits, timeout=timeout,
                                   return_when=asyncio.FIRST_COMPLETED)
            finally:
                for pending in waits:
                    pending.cancel()
            if self.protocol is not None and self.protocol._noise_auth_failure:
                # as in the sync client: the caller needs the cause
                raise ConnectionRefusedError(self.protocol._noise_auth_failure)
            if self._auth_rejected:
                # no number of retries fixes a wrong key or password
                raise ConnectionRefusedError(
                    f"HiveMind refused this identity: {self._auth_rejected}"
                )
            if self.handshake_event.is_set():
                return
            if self._kk_retry_event.is_set():
                await self._retry_after_kk()
                continue
            if self.protocol is not None and self.protocol.deriving_key:
                continue  # a slow device is not a server without an answer
            if max_retries is not None and attempts >= max_retries:
                raise RuntimeError("timed out waiting for handshake")
            attempts += 1

            if self.connected_event.is_set():
                self.protocol.start_handshake()
            else:
                LOG.warning("Can't start handshake — websocket not yet open")
                try:
                    await asyncio.wait_for(self.connected_event.wait(), timeout=timeout)
                except asyncio.TimeoutError:
                    pass

    def _websocket_keepalive_options(self):
        return websocket_keepalive_options(
            ping_interval=self.websocket_ping_interval,
            ping_timeout=self.websocket_ping_timeout,
            disabled_interval_value=None,
        )

    # ------------------------------------------------------------------
    # receive loop and message dispatch
    # ------------------------------------------------------------------

    async def _receive_loop(self):
        """Consume frames from the WebSocket and feed them to on_message."""
        try:
            async for raw in self._ws:
                try:
                    self.on_message(raw)
                except Exception:
                    LOG.exception("Error in on_message")
        except (ConnectionClosedOK, ConnectionClosedError, ConnectionClosed) as e:
            LOG.debug(f"WebSocket closed: {e!r}")
            # Read before the clear below: whether the session had been
            # established decides how to read a 1008 (see the branch further
            # down).
            session_was_established = self.handshake_event.is_set()
            self.handshake_event.clear()
            self.crypto_key = None
            self.noise_transport = None
            self.connected_event.clear()
            rcvd = getattr(e, "rcvd", None)
            close_code = getattr(rcvd, "code", None)
            if close_code is None:
                close_code = getattr(e, "code", None)
            protocol = getattr(self, "protocol", None)
            kk_retry = protocol is not None and protocol.kk_attempt_failed()
            if kk_retry:
                # A KKpsk0 the server could not complete: the protocol keeps
                # the pinned key, and _retry_after_kk() uses XXpsk2.
                LOG.warning("HiveMind closed a failed KKpsk0 handshake; "
                            "the next connection uses XXpsk2")
            if (close_code == self.AUTH_REJECTED_CLOSE_CODE and not kk_retry
                    and session_was_established):
                # 1008 on an ESTABLISHED session is not a credential refusal.
                # hivemind-core sends 1008 from decode() for a non-Noise
                # message on a v3 session, an invalid Noise transport message
                # and an unencrypted message, all of which need an admitted
                # connection to reach. The credentials were accepted minutes
                # ago. Latching here took a correctly registered satellite off
                # the mesh permanently and blamed its access key.
                LOG.warning(
                    f"HiveMind closed an established session with "
                    f"{self.AUTH_REJECTED_CLOSE_CODE}: "
                    f"{getattr(rcvd, 'reason', None) or getattr(e, 'reason', None) or 'no reason given'}. "
                    f"The credentials were already accepted on this session, "
                    f"so this is a protocol or transport error and not a "
                    f"credential refusal. Reconnecting."
                )
            elif close_code == self.AUTH_REJECTED_CLOSE_CODE and not kk_retry:
                # Reconnecting cannot help: the credentials are identical on
                # every attempt. Record the reason, wake wait_for_handshake so
                # it fails fast instead of blocking forever, and stop.
                reason = getattr(rcvd, "reason", None) or getattr(e, "reason", None)
                self._auth_rejected = reason or "the server refused these credentials"
                LOG.error(
                    f"HiveMind refused this identity: {self._auth_rejected}. "
                    f"Check the access key and password "
                    f"(hivemind-client set-identity), and that the client is "
                    f"registered on the server (hivemind-core list-clients). "
                    f"Not reconnecting."
                )
                self._auth_rejected_event.set()
                try:
                    self.emitter.emit("auth_rejected", self._auth_rejected)
                except Exception:  # noqa: BLE001
                    LOG.exception("failed to emit auth_rejected")
            if not self._ask_for_the_retry():
                self.emitter.emit("close")
        except asyncio.CancelledError:
            raise
        except Exception:
            LOG.exception("Unexpected error in receive loop")
            self.emitter.emit("error")
            self.handshake_event.clear()
            self.crypto_key = None
            self.noise_transport = None
            self.connected_event.clear()
        finally:
            if self.protocol is not None:
                self.protocol.connection_closed()

    def on_message(self, message):
        """Decode + dispatch a single WS frame. Mirrors the sync client."""
        if self._refused_cleartext:
            return
        if self.noise_transport is not None:
            # protocol v3: every post-handshake message is a Noise transport
            # message; there is no cleartext v3 session (CRYPTO-1 §3.4.5)
            if not isinstance(message, (bytes, bytearray)):
                LOG.error("dropping non-Noise message received on a "
                          "protocol v3 session")
                return
            try:
                message = self.noise_transport.decrypt_frame(bytes(message))
            except NoiseTransportFailed:
                # tampered / replayed / out-of-order — MUST reject; the
                # receive counter is now out of sync so the session is dead
                LOG.exception("rejecting invalid Noise transport message, "
                              "closing connection")
                asyncio.ensure_future(self.close_connection())
                return
        elif self.crypto_key:
            if isinstance(message, (bytes, bytearray)):
                message = decrypt_bin(self.crypto_key, message, cipher=self.cipher)
            elif (frame := parse_text_frame(message)) is None:
                LOG.error("dropping a text message that is not a JSON object "
                          "on an encrypted session")
                return
            elif "ciphertext" in frame:
                message = decrypt_from_json(self.crypto_key, frame,
                                            cipher=self.cipher,
                                            encoding=self.json_encoding)
            elif not unencrypted_frame_allowed(frame, self.handshake_event.is_set()):
                # CRYPTO-1 §3.5: once the key exists, only HELLO and HANDSHAKE
                # before the handshake completes may arrive in cleartext
                LOG.error("dropping an unencrypted message on an encrypted session")
                return
        elif not is_handshake_frame(message):
            self._refused_cleartext = True
            LOG.error("refusing a frame that is not a HELLO or HANDSHAKE "
                      "before the handshake, closing connection")
            asyncio.ensure_future(self.close_connection())
            return

        if isinstance(message, (bytes, bytearray)):
            try:
                message = decode_bitstring(message)
            except Exception:
                # WIRE-1 §4.2: reject a malformed binary frame (e.g. an
                # unassigned/reserved message-type code) instead of
                # crashing the receive loop.
                LOG.exception("dropping malformed binary frame")
                return
        elif isinstance(message, str):
            try:
                message = json.loads(message)
            except (json.JSONDecodeError, RecursionError):
                # HIVEMIND-MSG-1 §3: a payload a node does not understand is
                # ignored, and the connection is NOT rejected over it. This
                # `json.loads` was bare, so a truncated or non-JSON text frame
                # raised straight out of the receive callback: the transport
                # calls on_error, the error path clears state and closes, and
                # one frame from the peer ended the session. Widening
                # `_parse_or_drop` was not enough, because the raise happens
                # HERE, before that guard is reached -- measured.
                LOG.error("dropping a text frame that is not JSON "
                          "(HIVEMIND-MSG-1 §3)")
                return
        if isinstance(message, dict) and "ciphertext" in message:
            LOG.error("got encrypted message, but could not decrypt!")
            return

        try:
            if isinstance(message, HiveMessage) and message.msg_type == HiveMessageType.BINARY:
                self._handle_binary(message)
                return

            if isinstance(message, HiveMessage):
                self.emitter.emit("message", message.serialize())
                self._handle_hive_protocol(message)
            elif isinstance(message, str):
                self.emitter.emit("message", message)
                parsed = self._parse_or_drop(message)
                if parsed is None:
                    return
                self._handle_hive_protocol(parsed)
            else:
                if not isinstance(message, dict):
                    LOG.error("dropping a frame that is not a JSON object "
                              "(HIVEMIND-MSG-1 §3)")
                    return
                self.emitter.emit("message", json.dumps(message, ensure_ascii=False))
                parsed = self._parse_or_drop(message)
                if parsed is None:
                    return
                self._handle_hive_protocol(parsed)
        except RecursionError:
            # it decoded, but is nested too deep to be copied or serialized
            LOG.warning("dropping a message nested too deep to deliver "
                        "(HIVEMIND-MSG-1 §3)")

    @staticmethod
    def _parse_or_drop(frame) -> Optional[HiveMessage]:
        """Build a HiveMessage from a wire frame, or drop the frame.

        HIVEMIND-MSG-1 §3: "A node MUST forward or ignore a payload it does
        not understand. It MUST NOT reject the connection over it, and it MUST
        NOT stop its own handler over it."

        A refusal raised out of the receive callback does exactly what the
        clause forbids: the transport catches it, calls on_error, and the
        client clears its state and closes. One malformed frame from the peer
        would end the session. The binary door above already drops and stays
        up, citing WIRE-1 §4.2; this is the same treatment for the JSON door.

        Returns None when the frame is dropped, so the caller returns too.
        """
        try:
            return HiveMessage.from_wire(frame)
        except (ValueError, TypeError, RecursionError):
            # Widened from (MalformedWirePayload, json.JSONDecodeError).
            # Both of those are already a ValueError, so this still catches
            # them. It also catches the bare ValueError the constructor
            # raises for an unknown msg_type, and the TypeError Python raises
            # for a frame key the constructor does not accept -- both escaped
            # this guard before, and an unknown msg_type is exactly "a
            # payload it does not understand" under HIVEMIND-MSG-1 §3. This
            # door is reached with a dict here, so the text case is caught in
            # `on_message` above; both are guarded because the three copies
            # of this function are reached by different callers.
            #
            # The connection survives the frame, and the operator gets the
            # reason: no peer can observe this log, so it is the only place
            # the drop appears.
            LOG.exception("dropping malformed wire frame (HIVEMIND-MSG-1 §3)")
            return None

    def _handle_binary(self, message: HiveMessage):
        assert message.msg_type == HiveMessageType.BINARY
        reason = shape_error(message)
        if reason:
            LOG.warning(f"dropping a {message.msg_type} message: {reason}")
            return
        bin_data = message.payload
        LOG.debug(f"Got binary data of type: {message.bin_type}")
        if message.bin_type == HiveMindBinaryPayloadType.TTS_AUDIO:
            lang = message.metadata.get("lang")
            utt = message.metadata.get("utterance")
            file_name = message.metadata.get("file_name")
            try:
                self.bin_callbacks.handle_receive_tts(bin_data, utt, lang, file_name)
            except Exception:
                LOG.exception("Error in binary callback: handle_receive_tts")
        elif message.bin_type == HiveMindBinaryPayloadType.FILE:
            file_name = message.metadata.get("file_name")
            try:
                self.bin_callbacks.handle_receive_file(bin_data, file_name)
            except Exception:
                LOG.exception("Error in binary callback: handle_receive_file")
        else:
            LOG.warning(f"Ignoring received untyped binary data: {len(bin_data)} bytes")

    def _handle_hive_protocol(self, message: HiveMessage):
        reason = shape_error(message)
        if reason:
            LOG.warning(f"dropping a {message.msg_type} message: {reason}")
            return
        # A bound HiveMindSlaveProtocol delivers BUS through handle_bus on the
        # bus given to connect(). Emit directly only when that is not this bus,
        # or every frame reaches internal_bus twice (issue #251).
        if message.msg_type == HiveMessageType.BUS and not self._protocol_delivers_bus():
            self.internal_bus.emit(message.payload)
        self.emitter.emit(message.msg_type, message)

    def _protocol_delivers_bus(self) -> bool:
        """True when a bound protocol already delivers BUS frames to
        internal_bus through its handle_bus: self.protocol, or any
        protocol whose handle_bus is registered for BUS on this client
        (a second protocol can be bound by hand to internal_bus)."""
        owners = [getattr(self, "protocol", None)]
        try:
            owners += [getattr(handler, "__self__", None) for handler in
                       list(self.emitter.listeners(HiveMessageType.BUS))]
        except (AttributeError, TypeError):
            pass
        for owner in owners:
            internal = getattr(owner, "internal_protocol", None)
            if internal is not None and internal.bus is self.internal_bus:
                return True
        return False

    # ------------------------------------------------------------------
    # emit
    # ------------------------------------------------------------------

    async def emit(self, message: Union[MycroftMessage, HiveMessage],
                   binary_type: HiveMindBinaryPayloadType = HiveMindBinaryPayloadType.UNDEFINED):
        """Send a HiveMessage (or Mycroft Message wrapped as BUS) to the
        HiveMind. Awaits the connection if not yet open, then the handshake
        (HIVEMIND-CRYPTO-1 §3). Raises ``HandshakeNotComplete`` when no session
        exists after ``_EMIT_HANDSHAKE_TIMEOUT`` seconds; nothing was sent.

        Performs the same routing-context injection, optional binary
        framing, and optional encryption as the sync client.
        """
        if isinstance(message, MycroftMessage):
            message = HiveMessage(msg_type=HiveMessageType.BUS, payload=message)

        if not self.connected_event.is_set():
            LOG.warning("hivemind connection not ready!")
            try:
                await asyncio.wait_for(self.connected_event.wait(), timeout=10)
            except asyncio.TimeoutError:
                raise RuntimeError(
                    f"Can not send messages before opening the websocket "
                    f"connection. Failed to emit: {message.serialize()}")

        if message.msg_type not in (HiveMessageType.HANDSHAKE, HiveMessageType.HELLO):
            if not self.handshake_event.is_set():
                try:
                    await asyncio.wait_for(self.handshake_event.wait(),
                                           timeout=self._EMIT_HANDSHAKE_TIMEOUT)
                except asyncio.TimeoutError:
                    raise HandshakeNotComplete(
                        f"{message.msg_type} message not sent: the HiveMind "
                        "handshake is not complete") from None
            # The last handshake frames are tasks. An emit() that the loop
            # started before them would send its message first.
            hello = self.protocol._hello if self.protocol is not None else None
            if hello is not None and not hello.done():
                await asyncio.wait({hello})

        try:
            # Auto-inject routing context for BUS messages
            if message.msg_type == HiveMessageType.BUS:
                payload = message.payload
                ctx = payload.context
                ctx.setdefault("source", self.useragent)
                ctx.setdefault("platform", self.useragent)
                ctx.setdefault("destination", "HiveMind")
                ctx.setdefault("session", {})
                if not ctx["session"].get("session_id"):
                    ctx["session"]["session_id"] = self.session_id
                if not ctx["session"].get("site_id"):
                    ctx["session"]["site_id"] = self.site_id
                message.payload = payload
                # also surface to internal-bus subscribers, except when the
                # slave protocol would read the message there and send it again
                internal = getattr(self.protocol, "internal_protocol", None)
                if not (internal is not None
                        and internal.bus is self.internal_bus
                        and internal.is_for_master(payload)):
                    self.internal_bus.emit(message.payload)

            LOG.debug(f"sending to HiveMind: {message.msg_type}")

            binarize = False
            if message.msg_type == HiveMessageType.BINARY:
                binarize = True
            elif (message.msg_type in BINARY_ENCODABLE_TYPES
                  and message.msg_type not in (HiveMessageType.HELLO,
                                               HiveMessageType.HANDSHAKE)):
                binarize = (getattr(self.protocol, "binarize", False)
                            and self.binarize)

            bitstr = None
            if binarize:
                try:
                    bitstr = get_bitstring(hive_type=message.msg_type,
                                           payload=message.payload,
                                           compressed=self.compress,
                                           binary_type=binary_type,
                                           hivemeta=message.metadata)
                except MetadataTooLarge as e:
                    # WIRE-1 §4.1: fall back to a text frame. A BINARY payload
                    # has no text form, so that one has to be refused.
                    if message.msg_type == HiveMessageType.BINARY:
                        raise
                    LOG.warning(f"sending {message.msg_type} as a text frame: {e}")

            if (self.noise_transport is None and not self.crypto_key
                    and message.msg_type != HiveMessageType.HANDSHAKE):
                raise HandshakeNotComplete(
                    f"{message.msg_type} message not sent: the session ended")

            if bitstr is not None:
                if self.noise_transport is not None:
                    # protocol v3: Noise transport CipherState (replay
                    # resistant sequential nonces) replaces the v2 AEAD
                    payload_bytes = self.noise_transport.encrypt_frame(bitstr.bytes)
                else:
                    payload_bytes = encrypt_bin(self.crypto_key, bitstr.bytes,
                                                cipher=self.cipher)
                await self._ws.send(payload_bytes)
            else:
                ws_payload = serialize_message(message)
                # HANDSHAKE frames carry the Noise handshake itself and are
                # ALWAYS cleartext — they must never be transport-encrypted.
                # The sync client relies on timing for this (noise_transport is
                # still None when the final handshake frame is sent); on the
                # async client emit is deferred onto the loop and runs after
                # noise_transport is assigned, so guard on the type explicitly.
                if (self.noise_transport is not None
                        and message.msg_type != HiveMessageType.HANDSHAKE):
                    # v3 sessions are always encrypted, HELLO included
                    await self._ws.send(self.noise_transport.encrypt_frame(ws_payload))
                    return
                if self.crypto_key:
                    ws_payload = encrypt_as_json(
                        self.crypto_key, ws_payload,
                        cipher=self.cipher, encoding=self.json_encoding,
                    )
                await self._ws.send(ws_payload)
        except (ConnectionClosedOK, ConnectionClosedError, ConnectionClosed):
            LOG.warning(f"Could not send {message.msg_type} message because "
                        "connection has been closed")

    async def emit_mycroft(self, message: MycroftMessage):
        await self.emit(HiveMessage(msg_type=HiveMessageType.BUS, payload=message))

    def on_mycroft(self, mycroft_msg_type: str, func: Callable):
        LOG.debug(f"registering mycroft event: {mycroft_msg_type}")
        self.internal_bus.on(mycroft_msg_type, func)

    # ------------------------------------------------------------------
    # handler registration (sync, matching sync client)
    # ------------------------------------------------------------------

    def on(self, event_name: Union[HiveMessageType, str], func: Callable):
        if event_name not in list(HiveMessageType):
            self.on_mycroft(event_name, func)
        else:
            LOG.debug(f"registering handler: {event_name}")
            self.emitter.on(event_name, func)

    def once(self, event_name: Union[HiveMessageType, str], func: Callable):
        if event_name not in list(HiveMessageType):
            # FakeBus exposes once() the same way pyee does
            self.internal_bus.once(event_name, func)
        else:
            self.emitter.once(event_name, func)

    def remove(self, event_name: Union[HiveMessageType, str], func: Callable):
        if event_name not in list(HiveMessageType):
            self.internal_bus.remove(event_name, func)
        else:
            self.emitter.remove_listener(event_name, func)

    # ------------------------------------------------------------------
    # waiters
    # ------------------------------------------------------------------

    async def wait_for_message(self,
                               message_type: Union[HiveMessageType, str],
                               timeout: float = 3.0) -> Optional[HiveMessage]:
        return await AsyncHiveMessageWaiter(self, message_type).wait(timeout)

    async def wait_for_payload(self,
                               payload_type: Union[HiveMessageType, str],
                               message_type: Union[HiveMessageType, str] = HiveMessageType.BUS,
                               timeout: float = 3.0) -> Optional[HiveMessage]:
        return await AsyncHivePayloadWaiter(
            bus=self, payload_type=payload_type, message_type=message_type,
        ).wait(timeout)

    async def wait_for_mycroft(self, mycroft_msg_type: str,
                               timeout: float = 3.0) -> Optional[HiveMessage]:
        return await self.wait_for_payload(
            mycroft_msg_type, timeout=timeout, message_type=HiveMessageType.BUS,
        )

    async def wait_for_response(self,
                                message: Union[MycroftMessage, HiveMessage],
                                reply_type: Optional[Union[HiveMessageType, str]] = None,
                                timeout: float = 3.0) -> Optional[HiveMessage]:
        message_type = reply_type or message.msg_type
        if isinstance(message, MycroftMessage):
            waiter = AsyncHivePayloadWaiter(bus=self, payload_type=message_type)
        else:
            waiter = AsyncHiveMessageWaiter(bus=self, message_type=message_type)
        try:
            await self.emit(message)
        except BaseException:  # a cancelled task too
            waiter.cancel()
            raise
        return await waiter.wait(timeout)

    async def wait_for_payload_response(
        self, message: Union[MycroftMessage, HiveMessage],
        payload_type: Union[HiveMessageType, str],
        reply_type: Optional[Union[HiveMessageType, str]] = None,
        timeout: float = 3.0,
    ) -> Optional[HiveMessage]:
        if isinstance(message, MycroftMessage):
            message = HiveMessage(msg_type=HiveMessageType.BUS, payload=message)
        message_type = reply_type or message.msg_type
        waiter = AsyncHivePayloadWaiter(
            bus=self, payload_type=payload_type, message_type=message_type,
        )
        try:
            await self.emit(message)
        except BaseException:  # a cancelled task too
            waiter.cancel()
            raise
        return await waiter.wait(timeout)

    # ------------------------------------------------------------------
    # targeted (INTERCOM) helpers
    # ------------------------------------------------------------------

    async def emit_intercom(self,
                            message: Union[MycroftMessage, HiveMessage],
                            pubkey):
        """INTERCOM (hybrid-encrypted) send. Same shape as sync client.

        Matches ``HiveMessageBusClient.emit_intercom`` in ``client.py``: a
        bare, unaddressed INTERCOM is consumed and dropped at the first node
        it reaches (``handle_message`` discards ``handle_intercom_message``'s
        "not for me, keep relaying" answer — only the PROPAGATE handler
        checks it), and without ``target_pubkey`` the receiving node has
        nothing to route on. So the frame is addressed via ``target_pubkey``
        and wrapped in PROPAGATE, exactly like the sync client.
        """
        from poorman_handshake.asymmetric.utils import load_RSA_key
        private_key = load_RSA_key(self.identity.private_key)
        envelope = hybrid_encrypt(pubkey, message.serialize(), sign_key=private_key)
        inner = HiveMessage(HiveMessageType.INTERCOM, payload=envelope,
                            target_pubkey=pubkey if isinstance(pubkey, str) else None)
        await self.emit(HiveMessage(HiveMessageType.PROPAGATE, payload=inner))


__all__ = [
    "AsyncHiveMessageBusClient",
    "AsyncHiveMessageWaiter",
    "AsyncHivePayloadWaiter",
    "BinaryDataCallbacks",
]
