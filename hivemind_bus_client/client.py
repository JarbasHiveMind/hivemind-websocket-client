import asyncio
import json
import random
import socket
import ssl
import time
from collections.abc import Callable
from copy import deepcopy
from threading import Event, Lock, Thread, Timer, current_thread
from typing import Optional, Union

import pybase64
from Cryptodome.PublicKey import RSA
from ovos_bus_client import Message as MycroftMessage
from ovos_bus_client import MessageBusClient as OVOSBusClient
from ovos_bus_client.session import Session
from ovos_utils.fakebus import FakeBus
from ovos_utils.log import LOG
from poorman_handshake.asymmetric.utils import load_RSA_key
from pyee import EventEmitter
from websocket import (
    ABNF,
    WebSocketApp,
    WebSocketConnectionClosedException,
    WebSocketTimeoutException,
)

from hivemind_bus_client.encryption import (
    SupportedCiphers,
    SupportedEncodings,
    decrypt_bin,
    decrypt_from_json,
    encrypt_as_json,
    encrypt_bin,
    hybrid_encrypt,
)
from hivemind_bus_client.exceptions import HandshakeNotComplete, MetadataTooLarge
from hivemind_bus_client.identity import NodeIdentity, shared_identity_for
from hivemind_bus_client.keepalive import websocket_keepalive_options
from hivemind_bus_client.message import HiveMessage, HiveMessageType, shape_error
from hivemind_bus_client.noise import NoiseTransportFailed
from hivemind_bus_client.serialization import (
    BINARY_ENCODABLE_TYPES,
    HiveMindBinaryPayloadType,
    decode_bitstring,
    get_bitstring,
    is_handshake_frame,
)
from hivemind_bus_client.util import (check_password, parse_text_frame,
                                     serialize_message,
                                     unencrypted_frame_allowed)


WORKER_JOIN_TIMEOUT = 5  # seconds to wait for the reconnect worker to stop in close()
# seconds a connection attempt may take to open (TCP, TLS and the websocket
# upgrade) before it is abandoned and the reconnect loop tries again
WEBSOCKET_CONNECT_TIMEOUT = 30.0
_WORKER_RUNNING = "HiveMind websocket reconnect worker is already running"
_CLOSED_IN_HANDSHAKE = "the client was closed during the handshake"
#: Seconds until a refused client tries again, before the jitter that only adds
#: to it. hivemind-core blocks an access key after 5 failed handshakes in 60
#: seconds, so a refused client must not make several attempts in that time.
REFUSED_RETRY_INTERVAL = 60.0
#: Seconds after the last ``XXpsk2`` message in which a 1008 can still be the
#: refusal of the Noise key of this client. The server checks that key as soon
#: as it reads the message, so the time is for a slow network or server.
CLIENT_KEY_CHECK_TIME = 10.0

#: What repairs each refusal of hivemind-core, for the log only
_REFUSAL_REPAIRS = {
    "invalid api key":
        "Check that the client is registered on the server (hivemind-core "
        "list-clients) and that it uses the same access key (hivemind-client "
        "set-identity)",
    "invalid authorization":
        "Check the access key (hivemind-client set-identity)",
    "password below strength policy":
        "Set a stronger password for this client on the server and on the client",
    "client Noise static key contradicts the pinned key":
        "If this client was reinstalled or moved, run 'hivemind-core "
        "reset-noise-pin <client id>' on the server. If not, another device "
        "uses its access key",
    # a listener that closes late reads the next frame of a refused client first
    "invalid message":
        "The server can have another Noise key pinned for this client. If this "
        "client was reinstalled or moved, run 'hivemind-core reset-noise-pin "
        "<client id>' on the server. If not, look for the reason in the log "
        "of the server",
    "too many failed handshakes":
        "Check the password. The server accepts attempts again after a time, "
        "60 seconds by default",
    "this node requires protocol v3 (the Noise handshake)":
        "Set a password for this client on the server",
    "this node requires the v3 Noise handshake":
        "Do not set max_protocol_version below 3 on the client",
}
_DEFAULT_REPAIR = "Check the access key and the password (hivemind-client set-identity)"


class BinaryDataCallbacks:
    def handle_receive_tts(self, bin_data: bytes,
                           utterance: str,
                           lang: str,
                           file_name: str):
        LOG.warning(f"Ignoring received binary TTS audio: {utterance} with {len(bin_data)} bytes")

    def handle_receive_file(self, bin_data: bytes,
                            file_name: str):
        LOG.warning(f"Ignoring received binary file: {file_name} with {len(bin_data)} bytes")


class HiveMessageWaiter:
    """Wait for a single message.

    Encapsulate the wait for a message logic separating the setup from
    the actual waiting act so the waiting can be setuo, actions can be
    performed and _then_ the message can be waited for.

    Arguments:
        bus: Bus to check for messages on
        message_type: message type to wait for
    """

    def __init__(self, bus: 'HiveMessageBusClient',
                 message_type: Union[HiveMessageType, str]):
        self.bus = bus
        self.msg_type = message_type
        self.received_msg = None
        # Setup response handler
        self.response_event = Event()
        self.bus.on(self.msg_type, self._handler)

    def _handler(self, message):
        """Receive response data."""
        self.received_msg = message
        self.response_event.set()

    def wait(self, timeout=3.0):
        """Wait for message.

        Arguments:
            timeout (int or float): seconds to wait for message

        Returns:
            HiveMessage or None
        """
        try:
            self.response_event.wait(timeout)
        finally:
            self.cancel()
        return self.received_msg

    def cancel(self):
        """Stop listening. Call it when ``wait()`` will not be called."""
        self.bus.remove(self.msg_type, self._handler)


class HivePayloadWaiter(HiveMessageWaiter):
    def __init__(self, bus: 'HiveMessageBusClient',
                 payload_type: Union[HiveMessageType, str],
                 message_type: Union[HiveMessageType, str] = HiveMessageType.BUS,
                 *args, **kwargs):
        super(HivePayloadWaiter, self).__init__(bus=bus, message_type=message_type,
                                                *args, **kwargs)
        self.payload_type = payload_type

    def _handler(self, message):
        """Receive response data."""
        if message.payload.msg_type == self.payload_type:
            super()._handler(message)


#: Stamped on a WebSocketApp once its session completed the handshake.
#: A new connection is a new object, so the fact has exactly the lifetime of
#: the connection it describes — no reset to forget, and nothing to leak.
_SESSION_ESTABLISHED_ATTR = "_hivemind_session_was_established"


def _mark_session_established(socket) -> None:
    """Remember, on the socket, that this connection reached READY."""
    if socket is None:
        return
    try:
        setattr(socket, _SESSION_ESTABLISHED_ATTR, True)
    except Exception:  # a C object with no __dict__: fall back to forgetting
        LOG.debug("could not mark the session established on %r", type(socket))


def _session_was_established(socket) -> bool:
    # `is True`, not a truth test. Any object that auto-creates attributes —
    # a MagicMock in a test, a proxy in the wild — returns something TRUTHY
    # for an attribute nobody set, and this guard would then read "the session
    # was established" for a connection that never got past the credentials.
    # That fails OPEN: a genuinely refused key would stop latching and retry
    # for ever. Only the mark this module writes counts.
    return getattr(socket, _SESSION_ESTABLISHED_ATTR, False) is True


class _ClientEmitter(EventEmitter):
    """Keeps the connection when a listener emits before the handshake.

    The listeners of the protocol run on the same emitter, so every other
    exception still ends the connection.
    """

    def _emit_run(self, f, args, kwargs):
        try:
            super()._emit_run(f, args, kwargs)
        except HandshakeNotComplete:
            LOG.exception(f"the listener {f} emitted before the handshake")


class HiveMessageBusClient(OVOSBusClient):
    # emit() grace window (seconds) for the "connection not currently open"
    # case. Kept short and non-configurable on purpose: it only exists to let
    # a send that races the final moments of a handshake still succeed. It is
    # NOT a retry/backoff knob - if the transport is actually down (eg. an
    # unreachable master) emit() must fail fast rather than block its caller,
    # since callers include event-loop code (see emit() docstring).
    _EMIT_NOT_CONNECTED_GRACE = 0.05

    # seconds emit() waits for the handshake of an open connection
    _EMIT_HANDSHAKE_TIMEOUT = 10.0

    # The session state record the hub last returned for this client's own
    # session_id (OVOS-SESSION-1 §2.1). Override fields such as pipeline and
    # blacklisted_skills belong to the node and are never kept.
    _SESSION_STATE_FIELDS = ("active_handlers", "converse_handlers",
                             "response_mode", "intent_context")
    hub_session: Optional[dict] = None

    def __init__(self, key: Optional[str] = None,
                 password: Optional[str] = None,
                 crypto_key: Optional[str] = None,
                 host: Optional[str] = None,
                 port: Optional[int] = None,
                 useragent: str = "",
                 self_signed: bool = True,
                 share_bus: bool = False,
                 compress: bool = True,
                 binarize: bool = True,
                 identity: NodeIdentity = None,
                 internal_bus: Optional[OVOSBusClient] = None,
                 bin_callbacks: BinaryDataCallbacks = BinaryDataCallbacks(),
                 websocket_ping_interval: Optional[float] = None,
                 websocket_ping_timeout: Optional[float] = None,
                 max_protocol_version: int = 3,
                 websocket_connect_timeout: float | None = WEBSOCKET_CONNECT_TIMEOUT):
        self.bin_callbacks = bin_callbacks
        # highest HiveMind protocol version this client will negotiate
        # (HIVEMIND-WIRE-1 §2). 3 -> Noise handshake when the server also
        # supports it; servers capped at 2 or lower fall back to the legacy
        # handshake transparently. Set to 2 to force the legacy handshake.
        self.max_protocol_version = max_protocol_version
        # established protocol v3 Noise session (None on v2 and below)
        self.noise_transport = None
        self.json_encoding = SupportedEncodings.JSON_HEX  # server defaults before it was made configurable
        self.cipher = SupportedCiphers.AES_GCM  # server defaults before it was made configurable

        self.identity = identity or None
        self._password = password
        self._access_key = key
        self._name = useragent
        self._port = port
        self._host = host
        self._site_id = None
        self.init_identity()

        self.crypto_key = crypto_key
        self.allow_self_signed = self_signed
        self.share_bus = share_bus
        self.handshake_event = Event()
        self.protocol = None
        # Own the reconnect lifecycle here instead of relying on
        # ovos-bus-client's recursive on_error -> run_forever callback.  The
        # latter does not handle a clean websocket close and can leave the
        # worker thread dead while wait_for_handshake() waits forever.
        self._init_worker_lifecycle()
        self.websocket_ping_interval = websocket_ping_interval
        self.websocket_ping_timeout = websocket_ping_timeout
        # None or 0 disables the watchdog on a connection attempt
        self.websocket_connect_timeout = websocket_connect_timeout
        # set by on_open for the connection attempt that is running now
        self._ws_opened: Event | None = None
        # set by the first frame the hub sends on the current connection
        self._ws_heard: Event | None = None

        # if you want to reduce CPU usage in exchange for more bandwidth set below to False
        self.compress = compress  # None -> auto
        self.binarize = binarize  # only if hivemind reports also supporting it

        # connect to OVOS, if on a OVOS device
        if not internal_bus:
            # FakeBus needed to send emitted events to handlers registered within the client
            sess = Session()  # new session for this client
            self.internal_bus = FakeBus(session=sess)
        else:
            sess = Session(session_id=internal_bus.session_id)
            self.internal_bus = internal_bus
        LOG.info(f"Session ID: {sess.session_id}")

        # NOTE: self._host and self._port accessed only after self.init_identity()
        # this allows them to come from set-identity cli command
        use_ssl = self._host.startswith("wss://")
        host = self._host.replace("ws://", "").replace("wss://", "").strip()
        super().__init__(host=host, port=self._port, ssl=use_ssl,
                         emitter=_ClientEmitter(), session=sess)

    def _init_worker_lifecycle(self) -> None:
        """Initialize reconnect-worker ownership state."""
        # why the current or the last connection was refused, by the server
        # or by this client; the next attempt clears it
        self._auth_rejected = None
        self._stop_event = Event()
        self._worker_lock = Lock()
        self._worker_token: object | None = None
        self._worker_thread: Thread | None = None

    def init_identity(self, site_id=None):
        """Resolve the credentials this client connects with.

        A node has ONE identity: one keypair, one Noise static key, one set of
        pinned peer keys, used in both directions. Credentials are not part of
        it. They say how to reach one particular master, and a node that both
        serves clients and connects upstream has its own access key and
        password as well as its master's.

        So they are read from the identity as a fallback and never written
        back. Copying them in overwrote the node's own access key, password
        and name with its master's on the first save — and the first Noise
        handshake saves, because pinning a peer key persists the file. Every
        downstream client then failed with "invalid api key" against
        credentials the node no longer had.
        """
        self.identity = self.identity or shared_identity_for(type(self).__name__)
        self._password = self._password or self.identity.password
        check_password(self._password)
        self._access_key = self._access_key or self.identity.access_key
        self._host = self._host or self.identity.default_master
        self._port = self._port or self.identity.default_port
        self._name = self._name or "HiveMessageBusClientV0.0.1"
        self._site_id = site_id or self.identity.site_id

        if not self._access_key or not self._password:
            raise RuntimeError("NodeIdentity not set, please pass key and password or "
                               "call 'hivemind-client set-identity'")
        if not self._host:
            raise RuntimeError("host not set, please pass host and port or "
                               "call 'hivemind-client set-identity'")

    @property
    def useragent(self):
        return self._name

    @useragent.setter
    def useragent(self, val):
        self._name = val

    @property
    def password(self):
        return self._password

    @property
    def key(self):
        return self._access_key

    @property
    def stopping(self) -> bool:
        """True once :meth:`close` was called — a permanent shutdown.

        A dropped socket that the reconnect loop will replace is not this.
        The difference decides whether work waiting on an answer should be
        told the answer is lost or simply dropped, since after ``close()``
        nobody is listening on the internal bus.
        """
        return self._stop_event.is_set()

    @property
    def site_id(self):
        return self._site_id

    @site_id.setter
    def site_id(self, val):
        self._site_id = val

    @password.setter
    def password(self, val):
        check_password(val)
        self._password = val

    @key.setter
    def key(self, val):
        self._access_key = val

    def connect(self, bus=FakeBus(), protocol=None, site_id=None,
                handshake_max_retries=None):
        with self._worker_lock:
            if self._worker_token is not None:
                # run_in_thread() below refuses this too, but only after the
                # new protocol took the place of the one in use
                raise RuntimeError(_WORKER_RUNNING)
            # Forget an earlier close() here and not when the worker starts:
            # the keys below can take seconds, and a close() in that time
            # must end this connect().
            self._stop_event.clear()

        from hivemind_bus_client.protocol import HiveMindSlaveProtocol

        # Fail closed before the handshake: the first Noise contact must pin
        # the server key, and an identity that refuses to persist cannot.
        self.identity._refuse_if_it_would_create_the_shared_file("pin a server key in")
        # The site this connection reports is the client's, not the identity's
        # — writing it back would rewrite the node's own site, and reading it
        # back would silently ignore `client.site_id = ...` set before connect.
        self._site_id = site_id or self._site_id or self.identity.site_id

        previous = self.protocol
        if protocol is None:
            LOG.debug("Initializing HiveMindSlaveProtocol")
            self.protocol = HiveMindSlaveProtocol(self,
                                                  shared_bus=self.share_bus,
                                                  site_id=self._site_id or "unknown",
                                                  identity=self.identity)
        else:
            self.protocol = protocol
            self.protocol.identity = self.identity
            if self._site_id is not None:
                self.protocol.site_id = self._site_id

        LOG.info("Connecting to Hivemind")
        # bind BEFORE opening the websocket so the server's initial cleartext
        # HELLO + HANDSHAKE parameter payloads are never missed — protocol v3
        # needs them for Noise prologue binding (HIVEMIND-CRYPTO-1 §3.4.3)
        if previous is not None and previous is not self.protocol:
            previous.unbind()
        self.protocol.bind(bus)
        if self.stopping:
            # close() can run before bind() put the handlers on the bus
            self.protocol.release_bus()
            raise RuntimeError(_CLOSED_IN_HANDSHAKE)
        self.run_in_thread(keep_close=True)
        # None retries forever (legacy behaviour); pass a bound so a failed
        # handshake (e.g. wrong password on protocol v3) fails fast instead
        # of blocking connect() indefinitely
        self.wait_for_handshake(max_retries=handshake_max_retries)

    def on_open(self, *args):
        """
        Handle the "open" event from the websocket.
        A Basic message with the name "open" is forwarded to the emitter.
        """
        opened = getattr(self, "_ws_opened", None)
        if opened is not None:
            opened.set()
        LOG.debug("Connected")
        protocol = getattr(self, "protocol", None)
        if protocol is not None:
            protocol.connection_opened()
        self.connected_event.set()
        # An application callback that raises here, for example because it
        # emits before the handshake, must not close the connection.
        try:
            self.emitter.emit("open")
        except Exception as emitter_error:  # noqa: BLE001
            LOG.exception("Failed to emit websocket open event: %s",
                          emitter_error)
        # Restore reconnect timer to 5 seconds on sucessful connect
        self.retry = 5

    def on_error(self, *args):
        error = args[0] if len(args) == 1 else args[1]

        # websocket-client hands a CLOSE frame to on_error rather than to
        # on_close when the peer closes mid-read, so this is where an
        # "authorization refused" close is actually observable. It arrives as
        # a control frame, not an exception, so it must be classified before
        # the not-an-exception guard below drops it.
        if isinstance(error, ABNF):
            if self._is_auth_rejection(error):
                self._clear_connection_state()
            else:
                LOG.debug("ignoring websocket control frame: opcode=%s",
                          error.opcode)
            return

        # websocket-client can invoke this callback with other non-exception
        # values. Those are not connection failures.
        if not isinstance(error, BaseException):
            LOG.debug("ignoring non-exception websocket error callback: %r",
                      error)
            return

        self._clear_connection_state()
        # Closed/refused/reset/timeout are expected reconnect triggers. Log them
        # without emitting pyee's special "error" event, which raises when no
        # application listener is registered. Unclassified failures remain
        # observable to application error listeners below.
        if isinstance(error, WebSocketConnectionClosedException):
            LOG.warning("HiveMind websocket connection closed unexpectedly")
        elif isinstance(error, ConnectionRefusedError):
            LOG.warning("HiveMind websocket connection refused")
        elif isinstance(error, ConnectionResetError):
            LOG.warning("HiveMind websocket connection reset")
        elif isinstance(error, WebSocketTimeoutException):
            LOG.warning("HiveMind websocket heartbeat timed out")
        else:
            # the repr of a UnicodeError holds the whole text, which can be a
            # secret
            LOG.warning("HiveMind websocket error: %s",
                        type(error).__name__ if isinstance(error, UnicodeError)
                        else repr(error))
            # Event handlers are application callbacks; one faulty listener
            # must not terminate the reconnect worker.
            try:
                self.emitter.emit("error", error)
            except Exception as emitter_error:  # noqa: BLE001
                LOG.exception("Failed to emit websocket error event: %s",
                              emitter_error)

        # A callback exception does not make WebSocketApp.run_forever()
        # return by itself. Closing only the current socket guarantees that
        # every real error reaches the outer reconnect loop.
        try:
            if self.client.keep_running:
                self.client.close()
        except Exception as close_error:  # noqa: BLE001
            LOG.exception("Failed to close errored websocket: %s",
                          close_error)

    #: WebSocket close code the server sends when it refuses the credentials
    #: (hivemind-websocket-protocol: ``close(code=1008, reason="invalid
    #: authorization")``).
    AUTH_REJECTED_CLOSE_CODE = 1008

    #: RFC6455 CLOSE opcode, as websocket-client reports it on an ABNF frame

    def on_close(self, *args):
        # websocket-client calls this as (ws, close_status_code, close_msg).
        # Older versions call it with no arguments at all, so read defensively
        # by position rather than assuming an arity.
        close_code = args[1] if len(args) > 1 else None
        close_reason = args[2] if len(args) > 2 else None

        # The socket the close belongs to, when websocket-client passes one,
        # else the current one. `args[0] is not None` matters: a caller that
        # passes None as the ws took the None, and the guard then fell back
        # to handshake_event, which on_error has already cleared, so the 1008
        # latched again — measured. websocket-client 1.9.2 always passes the
        # app (_app.py:685), but it is a transitive dependency here and the
        # callback signature is not ours to rely on. Read with getattr throughout: on_close is a
        # CALLBACK and must not raise. A raise here loses the close handling
        # entirely, which is the shape of defect this guard exists to fix,
        # and it is the same reason the arguments above are read by position.
        closed_socket = (args[0] if args and args[0] is not None
                         else getattr(self, "client", None))
        session_was_established = (self._session_accepted()
                                   or _session_was_established(closed_socket))
        if (close_code == self.AUTH_REJECTED_CLOSE_CODE
                and not self._failed_kk_retry_pending()
                and session_was_established):
            # 1008 on an ESTABLISHED session is not a credential refusal; see
            # _is_auth_rejection for the full reasoning. Reconnect.
            LOG.warning(
                f"HiveMind closed an established session with "
                f"{self.AUTH_REJECTED_CLOSE_CODE}: "
                f"{close_reason or 'no reason given'}. The credentials were "
                f"already accepted on this session, so this is a protocol or "
                f"transport error and not a credential refusal. Reconnecting."
            )
            self._clear_connection_state()
            self.emitter.emit("close")
            return

        if (close_code == self.AUTH_REJECTED_CLOSE_CODE
                and not self._failed_kk_retry_pending()):
            self._clear_connection_state()
            self._server_refused(close_reason or
                                 "the server refused these credentials")
            self.emitter.emit("close")
            return

        self._clear_connection_state()
        self.emitter.emit("close")

    def _is_auth_rejection(self, frame: ABNF) -> bool:
        """True when *frame* is a CLOSE saying the credentials were refused."""
        if frame.opcode != ABNF.OPCODE_CLOSE:
            return False
        data = frame.data or b""
        if len(data) < 2:
            return False
        code = 256 * data[0] + data[1]
        if code != self.AUTH_REJECTED_CLOSE_CODE:
            return False
        if self._failed_kk_retry_pending():
            return False
        if self._session_accepted():
            # A 1008 on an ESTABLISHED session is not a credential refusal.
            # hivemind-core sends 1008 from decode() for a non-Noise message
            # on a v3 session, an invalid Noise transport message and an
            # unencrypted message. All three need an admitted connection to
            # reach, so the credentials were accepted before this frame.
            # Treating them as a refusal took a correctly registered
            # satellite off the mesh permanently and blamed its access key.
            #
            # The split is read from the connection state rather than from
            # the reason text: HIVEMIND-TRANSPORT-1 §2.2 makes a refusal
            # machine-readable through a STABLE reason string, and these
            # three reasons are free prose that no peer should parse.
            return False
        try:
            reason = data[2:].decode("utf-8") or "credentials refused"
        except UnicodeDecodeError:
            reason = "credentials refused"
        self._server_refused(reason)
        return True

    def _session_accepted(self) -> bool:
        """True when the server accepted this client on the open connection.

        In ``XXpsk2`` the client sends the last message, and the server checks
        the key of the client after that. hivemind-core sends no confirmation,
        so a close can still be the refusal of that key until the first frame
        of the server, or until the server had the time to check the key.
        """
        if not self.handshake_event.is_set():
            return False
        transport = getattr(self, "noise_transport", None)
        return (transport is None or bool(transport.peer_confirmed)
                or time.monotonic() - transport.started > CLIENT_KEY_CHECK_TIME)

    def _server_refused(self, reason: str) -> None:
        if self._auth_rejected:
            return  # websocket-client can report one close twice
        LOG.error(f"HiveMind refused this identity: {reason}. "
                  f"{_REFUSAL_REPAIRS.get(reason, _DEFAULT_REPAIR)}. "
                  f"The client keeps trying slowly")
        self._record_refusal(reason)

    def _record_refusal(self, reason: str) -> None:
        self._auth_rejected = reason
        try:
            self.emitter.emit("auth_rejected", reason)
        except Exception:  # noqa: BLE001
            LOG.exception("failed to emit auth_rejected")

    def _wrong_password(self) -> str | None:
        """The reason when the last handshake failed because of the password."""
        reason = getattr(getattr(self, "protocol", None),
                         "_noise_auth_failure", None)
        return reason if isinstance(reason, str) else None

    def _failed_kk_retry_pending(self) -> bool:
        """True when a 1008 close ends a failed ``KKpsk0`` attempt.

        The server closes with 1008 for a KK it cannot complete. The protocol
        keeps the pinned key and retries once with ``XXpsk2``, so that close
        must not latch as a refused identity.
        """
        protocol = getattr(self, "protocol", None)
        if protocol is None or not protocol.kk_attempt_failed():
            return False
        LOG.warning("HiveMind closed a failed KKpsk0 handshake; "
                    "reconnecting once with XXpsk2")
        return True

    def latch_refusal(self, reason: str) -> None:
        """Record that this client refused the server.

        That is a server key that contradicts the pinned key, or a server that
        does not have the password. The caller closes the connection. The
        client checks again slowly, because the cause can end on the server.
        """
        LOG.error(f"HiveMind connection refused: {reason}. "
                  f"The client keeps trying slowly")
        self._record_refusal(reason)

    def _clear_connection_state(self):
        # Read BEFORE the clear below, and remembered ON THE SOCKET.
        #
        # websocket-client delivers a close to on_error first, with an
        # exception, and that path clears the connection state; on_close then
        # runs with handshake_event already cleared and could not otherwise
        # tell an established session from one that never got past the
        # credentials. async_client keeps the same fact in a local, because
        # its close arrives on one path only.
        #
        # It is stamped on the WebSocketApp, not on self, for two reasons a
        # field could not give: a SECOND clear before on_close cannot
        # downgrade it (an assignment did, and the 1008 latched again), and
        # the next connection is a NEW WebSocketApp, so the fact cannot leak
        # into it even when on_open never fires — a hub that refuses the
        # upgrade outright closes with no open, and a genuinely refused key
        # must still latch there.
        if self._session_accepted():
            _mark_session_established(getattr(self, "client", None))
        self.connected_event.clear()
        self.handshake_event.clear()
        self.crypto_key = None
        self.noise_transport = None
        if self.protocol is not None:
            self.protocol.reset_connection_state()

    def close_connection(self):
        """Close the current websocket but keep reconnecting.

        Use this for a connection that has become unusable — a failed
        handshake, an invalid Noise transport frame — so that
        ``run_forever()`` returns and the reconnect loop establishes a
        fresh session. Public :meth:`close` is reserved for an intentional
        permanent shutdown.
        """
        self.client.close()

    def close(self, timeout: float = WORKER_JOIN_TIMEOUT):
        """Permanently stop reconnecting and close the websocket.

        Blocks until the reconnect worker thread has exited, bounded by
        ``timeout``. If the worker is still alive once the timeout elapses,
        a warning is logged rather than a lingering thread being guaranteed
        gone.
        """
        # Serialize the stop request with worker reservation. A worker that is
        # already shutting down retains ownership until its finally block, so
        # a second starter cannot clear this event and revive it.
        with self._worker_lock:
            self._stop_event.set()
        # taken before close(): WebSocketApp.close() drops its socket reference
        raw = self._raw_socket(self.client)
        # Read the thread handle without holding _worker_lock across the
        # join: the worker's own finally block takes that lock to release
        # itself, so joining while holding it would deadlock.
        thread = self._get_worker_thread()
        # A callback invoked from the worker thread (e.g. on_message) may
        # call close(); joining ourselves would deadlock forever.
        other_worker = thread is not None and thread is not current_thread()
        try:
            if other_worker:
                # Stop the worker before the socket is closed. The worker
                # waits in select() on this socket. WebSocketApp.close()
                # closes the file descriptor, and a descriptor closed on this
                # thread does not wake select() on the worker: the worker
                # then waits for ever. So send the close frame, shut the
                # socket down to wake the worker, and let the worker close
                # its own socket.
                self._send_close_frame(self.client)
                self._shutdown_websocket_socket(self.client, raw)
                thread.join(timeout=timeout)
            self.client.close()
            # a worker still waiting for the upgrade response is blocked in a
            # read that close() cannot wake
            self._shutdown_websocket_socket(self.client, raw)
        finally:
            self._clear_connection_state()
            if self.protocol is not None:
                self.protocol.release_bus()
        if other_worker and thread.is_alive():
            LOG.warning("HiveMind reconnect worker did not exit within "
                        "%.1fs of close(); thread still alive", timeout)

    @staticmethod
    def _send_close_frame(app) -> None:
        """Send a websocket close frame and do not wait for the answer."""
        sock = getattr(app, "sock", None)
        if sock is None or not getattr(sock, "connected", False):
            return
        try:
            sock.send_close()
        except Exception as error:  # noqa: BLE001 - the socket can be half gone
            LOG.debug("could not send the websocket close frame: %s", error)

    def wait_for_handshake(self, timeout=5, max_retries=None):
        """
        Waits for the HiveMind handshake to complete.

        By default this waits forever, also while the server refuses this
        client: the operator can add its key later. Pass ``max_retries`` to
        bound the wait. A bounded wait raises ``ConnectionRefusedError`` with
        the reason of a refusal, and the client keeps trying in the background
        until :meth:`close`.

        Parameters:
            timeout (float): Number of seconds to wait for each handshake or connection attempt before retrying.
            max_retries (int | None): Number of reconnect/handshake retries;
                                      ``None`` means retry forever.
        """
        attempts = 0
        while not self.handshake_event.is_set():
            self.handshake_event.wait(timeout=timeout)
            if self.handshake_event.is_set():
                return
            # read once: the worker clears both before its next attempt
            wrong_password = self._wrong_password()
            refused = self._auth_rejected
            closed = self.stopping
            if (wrong_password or refused) and (max_retries is not None or closed):
                raise ConnectionRefusedError(
                    wrong_password
                    or f"HiveMind refused this identity: {refused}")
            if closed:
                raise RuntimeError(_CLOSED_IN_HANDSHAKE)
            if self.protocol is not None and self.protocol.deriving_key:
                continue  # a slow device is not a server without an answer
            if max_retries is not None and attempts >= max_retries:
                raise RuntimeError("timed out waiting for handshake")
            attempts += 1
            if self.connected_event.is_set():
                try:
                    self.protocol.start_handshake()
                except (ValueError, RuntimeError) as error:
                    # The socket went down between the check above and the
                    # send. The next iteration reports a refusal, and the
                    # worker replaces a dropped connection.
                    LOG.warning("handshake retry lost the connection: %s",
                                error)
            elif not (wrong_password or refused):
                LOG.warning("Can't start handshake because websocket connection is not yet open...")
                self.connected_event.wait(timeout=timeout)

    @staticmethod
    def build_url(key, host='127.0.0.1', port=5678,
                  useragent="HiveMessageBusClientV0.0.1", ssl=True):
        scheme = 'wss' if ssl else 'ws'
        key = pybase64.b64encode(f"{useragent}:{key}".encode("utf-8")).decode("utf-8")
        return f'{scheme}://{host}:{port}?authorization={key}'

    def create_client(self):
        url = self.build_url(ssl=self.config.ssl,
                             host=self.config.host,
                             port=self.config.port,
                             key=self.key,
                             useragent=self.useragent)
        return WebSocketApp(url, on_open=self.on_open, on_close=self.on_close,
                            on_error=self.on_error, on_message=self.on_message)

    def run_in_thread(self, keep_close: bool = False) -> Thread:
        """Launch the reconnect lifecycle in a daemon thread.

        A :meth:`close` before this call has no effect. With ``keep_close``
        it stops the new thread before it connects.
        """
        token = self._reserve_worker(keep_close)
        try:
            thread = Thread(
                target=self._run_worker, args=(token,), daemon=True
            )
            # close() and run_forever() join this thread, so one that did not
            # start must not be visible to them
            with self._worker_lock:
                thread.start()
                self._worker_thread = thread
        except Exception:
            self._stop_event.set()
            self._release_worker(token)
            raise
        return thread

    def run_forever(self) -> None:
        """Block the calling thread while the connection is maintained.

        If nothing owns the reconnect lifecycle yet, this starts it and
        runs it on the calling thread, same as before.

        If ``connect()`` or ``run_in_thread()`` already started it in a
        background thread, this blocks on that worker instead.
        """
        while True:
            token = self._try_reserve_worker()
            if token is not None:
                self._set_worker_thread(token, current_thread())
                self._run_worker(token)
                return
            existing = self._get_worker_thread()
            if existing is None:
                # Reservation raced with the owning worker's shutdown
                # (it released the token between our failed reserve and
                # this read); nothing left to join, so try again -- either
                # we win the reservation this time or a new worker to
                # join appears.
                continue
            existing.join()
            return

    def _reserve_worker(self, keep_close: bool = False) -> object:
        """Claim exclusive ownership of the reconnect lifecycle, or raise."""
        token = self._try_reserve_worker(keep_close)
        if token is None:
            raise RuntimeError(_WORKER_RUNNING)
        return token

    def _try_reserve_worker(self, keep_close: bool = False) -> Optional[object]:
        """Claim exclusive ownership of the reconnect lifecycle, or return None."""
        with self._worker_lock:
            if self._worker_token is not None:
                return None
            token = object()
            self._worker_token = token
            self._worker_thread = None
            if not keep_close:
                self._stop_event.clear()
            return token

    def _get_worker_thread(self) -> Optional[Thread]:
        with self._worker_lock:
            return self._worker_thread

    def _set_worker_thread(self, token: object, thread: Thread) -> None:
        with self._worker_lock:
            if self._worker_token is token:
                self._worker_thread = thread

    def _release_worker(self, token: object) -> None:
        with self._worker_lock:
            if self._worker_token is token:
                self._worker_token = None
                self._worker_thread = None

    def _run_worker(self, token: object) -> None:
        try:
            self._run_forever()
        finally:
            self._release_worker(token)

    def _run_forever(self):
        self.started_running = True
        run_options = self._websocket_keepalive_options()
        if self.allow_self_signed:
            run_options["sslopt"] = {
                "cert_reqs": ssl.CERT_NONE,
                "check_hostname": False,
                "ssl_version": ssl.PROTOCOL_TLS_CLIENT}
        try:
            while not self._stop_event.is_set():
                self._auth_rejected = None
                if self.protocol is not None:
                    self.protocol._noise_auth_failure = None
                opened = Event()
                heard = Event()
                self._ws_opened = opened
                self._ws_heard = heard
                watchdog = self._start_connect_watchdog(self.client, opened, heard)
                try:
                    self.client.run_forever(**run_options)
                finally:
                    if watchdog is not None:
                        watchdog.cancel()
                self._clear_connection_state()
                if self._stop_event.is_set():
                    break

                wrong_password = self._wrong_password()
                if wrong_password and not self._auth_rejected:
                    self.latch_refusal(wrong_password)
                refused = self._auth_rejected
                # Jitter the wait (not the stored retry value) so that a core
                # restart, which disconnects the whole fleet at once, does not
                # make every satellite wake up and reconnect at the exact same
                # instant. Without this the herd never de-phases and keeps
                # re-forming into synchronized reconnect waves. Clamp the base
                # first and jitter afterwards: clamping the jittered value
                # instead would collapse half of the probability mass onto
                # exactly 60s at the ceiling, waking the whole fleet at the
                # same instant - the very thing the jitter prevents.
                if refused:
                    delay = REFUSED_RETRY_INTERVAL * random.uniform(1.0, 1.5)
                else:
                    delay = min(self.retry, 60) * random.uniform(0.5, 1.5)
                LOG.warning("HiveMind websocket disconnected; reconnecting "
                            "in %.1f seconds", delay)
                if self._stop_event.wait(delay):
                    break

                if not refused:
                    self.retry = min(max(self.retry, 1) * 2, 60)
                try:
                    self.emitter.emit("reconnecting")
                except Exception as emitter_error:  # noqa: BLE001
                    LOG.exception("Failed to emit websocket reconnecting "
                                  "event: %s", emitter_error)
                self.client = self.create_client()
        finally:
            self.started_running = False
            self._clear_connection_state()

    def _start_connect_watchdog(self, app, opened: Event,
                                heard: Event | None = None) -> Timer | None:
        """Abandon this connection attempt if it has not opened in time.

        A hub that accepts TCP but never answers the websocket upgrade (a
        stopped process, a wedged listener) leaves ``run_forever()`` blocked
        in the upgrade read, because websocket-client reads it with no
        timeout. The reconnect loop only runs after ``run_forever()``
        returns, so without this the client never tries again.

        A hub can also answer the upgrade and then send nothing: no HELLO and
        no handshake. The client then waits in the frame read for ever. When
        ``heard`` is given, the attempt is abandoned too if no frame arrived
        in the same interval.
        """
        # getattr: a subclass that skips __init__ still gets the default
        timeout = getattr(self, "websocket_connect_timeout",
                          WEBSOCKET_CONNECT_TIMEOUT)
        if not timeout or timeout <= 0:
            return None
        watchdog = Timer(timeout, self._abort_stalled_connect,
                         args=(app, opened, heard))
        watchdog.daemon = True
        watchdog.start()
        return watchdog

    def _abort_stalled_connect(self, app, opened: Event,
                               heard: Event | None = None) -> None:
        if self._stop_event.is_set():
            return
        if heard is not None and opened.is_set():
            if heard.is_set():
                return
            LOG.warning("HiveMind hub sent nothing within %.1f seconds of the "
                        "websocket upgrade (no HELLO or handshake); closing it "
                        "to retry", getattr(self, "websocket_connect_timeout",
                                            WEBSOCKET_CONNECT_TIMEOUT))
            self._shutdown_websocket_socket(app, self._raw_socket(app))
            return
        if opened.is_set():
            return
        LOG.warning("HiveMind websocket did not open within %.1f seconds "
                    "(no response to the upgrade request); closing it to "
                    "retry", getattr(self, "websocket_connect_timeout",
                                     WEBSOCKET_CONNECT_TIMEOUT))
        self._shutdown_websocket_socket(app, self._raw_socket(app))

    @staticmethod
    def _raw_socket(app):
        """The TCP socket under a WebSocketApp, once its connect has started."""
        return getattr(getattr(app, "sock", None), "sock", None)

    @staticmethod
    def _shutdown_websocket_socket(app, raw) -> None:
        """Wake a thread blocked reading ``raw``.

        Closing the websocket does not do it: websocket-client only acts on a
        connected socket, and closing a file descriptor does not reliably
        wake a read on another thread. ``shutdown`` does.
        """
        app.keep_running = False
        if raw is None:
            return
        try:
            raw.shutdown(socket.SHUT_RDWR)
        except OSError as error:
            LOG.debug("websocket socket already closed: %s", error)

    def _websocket_keepalive_options(self):
        return websocket_keepalive_options(
            ping_interval=self.websocket_ping_interval,
            ping_timeout=self.websocket_ping_timeout,
            disabled_interval_value=0,
        )

    # event handlers
    def on_message(self, *args):
        if len(args) == 1:
            message = args[0]
        else:
            message = args[1]
        heard = getattr(self, "_ws_heard", None)
        if heard is not None:
            heard.set()
        if self.noise_transport is not None:
            # protocol v3: every post-handshake message is a Noise transport
            # message; there is no cleartext v3 session (CRYPTO-1 §3.4.5)
            if not isinstance(message, bytes):
                LOG.error("dropping non-Noise message received on a "
                          "protocol v3 session")
                return
            try:
                message = self.noise_transport.decrypt_frame(message)
            except NoiseTransportFailed:
                # tampered / replayed / out-of-order, or a malformed
                # multi-frame sequence — MUST reject; the receive counter is
                # now out of sync so the session is dead
                LOG.exception("rejecting invalid Noise transport message, "
                              "closing connection")
                self.close_connection()
                return
            if message is None:
                # an in-progress multi-frame message: this chunk was buffered
                # for reassembly, there is nothing to dispatch yet
                return
        elif self.crypto_key:
            # handle binary encryption
            if isinstance(message, bytes):
                message = decrypt_bin(self.crypto_key, message, cipher=self.cipher)
            # handle json encryption
            elif (frame := parse_text_frame(message)) is None:
                LOG.error("dropping a text message that is not a JSON object "
                          "on an encrypted session")
                return
            elif "ciphertext" in frame:
                message = decrypt_from_json(self.crypto_key, frame,
                                            cipher=self.cipher, encoding=self.json_encoding)
            elif not unencrypted_frame_allowed(frame, self.handshake_event.is_set()):
                # CRYPTO-1 §3.5: once the key exists, only HELLO and HANDSHAKE
                # before the handshake completes may arrive in cleartext
                LOG.error("dropping an unencrypted message on an encrypted session")
                return
        elif not is_handshake_frame(message):
            LOG.error("refusing a frame that is not a HELLO or HANDSHAKE "
                      "before the handshake, closing connection")
            self.close_connection()
            return

        if isinstance(message, bytes):
            try:
                message = decode_bitstring(message)
            except Exception:
                # WIRE-1 §4.2: a malformed binary frame (e.g. an
                # unassigned/reserved message-type code) MUST be rejected.
                # Drop it instead of crashing the receive loop.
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
            if (isinstance(message, HiveMessage) and message.msg_type == HiveMessageType.BINARY):
                self._handle_binary(message)
                return

            if isinstance(message, HiveMessage):
                self.emitter.emit('message', message.serialize())  # raw message
                self._handle_hive_protocol(message)
            elif isinstance(message, str):
                self.emitter.emit('message', message)  # raw message
                parsed = self._parse_or_drop(message)
                if parsed is None:
                    return
                self._handle_hive_protocol(parsed)
            else:
                if not isinstance(message, dict):
                    LOG.error("dropping a frame that is not a JSON object "
                              "(HIVEMIND-MSG-1 §3)")
                    return
                self.emitter.emit('message', json.dumps(message, ensure_ascii=False))  # raw message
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
            except:
                LOG.exception("Error in binary callback: handle_receive_tts")
        elif message.bin_type == HiveMindBinaryPayloadType.FILE:
            file_name = message.metadata.get("file_name")
            try:
                self.bin_callbacks.handle_receive_file(bin_data, file_name)
            except:
                LOG.exception("Error in binary callback: handle_receive_file")
        else:
            LOG.warning(f"Ignoring received untyped binary data: {len(bin_data)} bytes")

    def _handle_hive_protocol(self, message: HiveMessage):
        reason = shape_error(message)
        if reason:
            LOG.warning(f"dropping a {message.msg_type} message: {reason}")
            return
        # LOG.debug(f"received HiveMind message: {message.msg_type}")
        # A bound HiveMindSlaveProtocol delivers BUS through handle_bus, which
        # strips forged verified-origin claims, updates the session and maps
        # destination to source (HIVEMIND-BRIDGE-1 §3.1). Emitting here as well
        # delivered every frame twice, the first time without those steps.
        # Emit directly only when no protocol delivers to this bus.
        if message.msg_type == HiveMessageType.BUS:
            # read the carrier as the hub sent it: emitting to internal_bus
            # stamps this client's own default session onto a frame that has
            # none, and those defaults are not hub state
            carrier = message.payload.context.get("session")
            if (isinstance(carrier, dict)
                    and carrier.get("session_id") == self.session_id):
                self.hub_session = {
                    **{k: deepcopy(carrier[k]) for k in self._SESSION_STATE_FIELDS
                       if k in carrier},
                    "session_id": self.session_id, "site_id": self.site_id}
            if not self._protocol_delivers_bus():
                self.internal_bus.emit(message.payload)
        self.emitter.emit(message.msg_type, message)  # hive message

    def _protocol_delivers_bus(self) -> bool:
        """True when a bound protocol already delivers BUS frames to
        internal_bus through its handle_bus: client.protocol, or any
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

    def on_receive_thread(self) -> bool:
        """True on the thread that reads the socket and answers pings."""
        return current_thread() is self._get_worker_thread()

    def _wait_for_session(self, message: HiveMessage) -> None:
        """Wait until the handshake is complete (HIVEMIND-CRYPTO-1 §3).

        Raises:
            HandshakeNotComplete: no session exists after the limit.
        """
        if (message.msg_type in (HiveMessageType.HANDSHAKE, HiveMessageType.HELLO)
                or self.handshake_event.is_set()):
            return
        timeout = self._EMIT_HANDSHAKE_TIMEOUT
        if self.on_receive_thread():
            # this thread receives the handshake frames: a wait blocks them
            timeout = 0
        else:
            try:
                asyncio.get_running_loop()
                timeout = self._EMIT_NOT_CONNECTED_GRACE
            except RuntimeError:
                pass  # no event loop to block on this thread
        if not self.handshake_event.wait(timeout):
            raise HandshakeNotComplete(
                f"{message.msg_type} message not sent: the HiveMind handshake "
                "is not complete")

    def emit(self, message: Union[MycroftMessage, HiveMessage],
             binary_type: HiveMindBinaryPayloadType = HiveMindBinaryPayloadType.UNDEFINED):
        """
        Send a HiveMessage or MycroftMessage to the HiveMind network, injecting routing context for BUS messages and optionally sending binary payloads.
       
        Parameters:
            message (MycroftMessage | HiveMessage): The message to send. If a MycroftMessage is provided it will be wrapped into a BUS HiveMessage.
            binary_type (HiveMindBinaryPayloadType): When sending binary payloads, indicates the binary payload subtype; defaults to UNDEFINED.
       
        Notes:
            - For messages with msg_type == HiveMessageType.BUS, the function will ensure the payload.context contains routing fields (source, platform, destination, session) and will emit the payload to the client's internal bus before sending.
            - A BUS message that carries no session is sent with the session state record (active_handlers, converse_handlers, response_mode, intent_context) the hub last returned for this client's session_id (hub_session), minus an expired response_mode, or with only session_id and site_id before any reply. A session set by the caller is never replaced.
            - This method transmits the message over the client's WebSocket and may perform serialization, optional compression, and optional encryption depending on client configuration.
       
        Raises:
            ValueError: If the client has not been started with run_forever() and the connection is not ready.
            RuntimeError: If the transport is down (eg. master unreachable) and does not
                          come up within a brief grace window.
            HandshakeNotComplete: If the connection is open and the handshake does
                          not complete in time. This is also a RuntimeError and a
                          ConnectionError. Nothing was sent.

        Note:
            When the connection is not currently open, this method waits only a short,
            bounded margin (``_EMIT_NOT_CONNECTED_GRACE`` seconds) rather than the old
            10 second timeout. ``emit()`` is called synchronously from callers that may
            themselves be running on an event loop (eg. hivemind-core forwarding a
            PROPAGATE message from its Tornado ioloop); blocking that caller for
            seconds every time a master/relay is unreachable stalls the whole loop and,
            because the subsequent RuntimeError bubbles up as a send failure, can get
            the sender itself disconnected. The short grace window still lets a send
            that merely races a connection that is finishing its handshake succeed,
            without parking an ioloop for multiple seconds on the common "peer is
            unreachable" case.

            On an open connection the method waits up to ``_EMIT_HANDSHAKE_TIMEOUT``
            seconds for the handshake. On a thread that runs an event loop it waits
            only the short grace window. On the thread that receives the handshake
            frames it does not wait.
        """
        if isinstance(message, MycroftMessage):
            message = HiveMessage(msg_type=HiveMessageType.BUS,
                                  payload=message)
        if not self.connected_event.is_set():
            LOG.warning("hivemind connection not ready!")
            if not self.started_running:
                raise ValueError('You must execute run_forever() '
                                 'before emitting messages')
            if not self.connected_event.wait(self._EMIT_NOT_CONNECTED_GRACE):
                raise RuntimeError(f"Can not send messages before opening the websocket connection. Failed to emit : {message.serialize()}")
        self._wait_for_session(message)

        try:
            # auto inject context for proper routing, this is confusing for
            # end users if they need to do it manually, error prone and easy
            # to forget
            if message.msg_type == HiveMessageType.BUS:
                updated_payload = message.payload
                if "source" not in updated_payload.context:
                    updated_payload.context["source"] = self.useragent
                if "platform" not in updated_payload.context:
                    updated_payload.context["platform"] = self.useragent
                if "destination" not in updated_payload.context:
                    updated_payload.context["destination"] = "HiveMind"
                if not updated_payload.context.get("session"):
                    # the client is the authority for its own session: send
                    # back the latest one the hub returned, so state such as
                    # response_mode survives to the next turn
                    updated_payload.context["session"] = deepcopy(
                        self.hub_session or {})
                    mode = updated_payload.context["session"].get("response_mode")
                    if isinstance(mode, dict) and mode.get("expires_at", float("inf")) <= time.time():
                        # an expired response mode is inert (OVOS-CONVERSE-1 §2.2)
                        del updated_payload.context["session"]["response_mode"]
                session = updated_payload.context["session"]
                if not session.get("session_id"):
                    session["session_id"] = self.session_id
                if not session.get("site_id"):
                    session["site_id"] = self.site_id
                message.payload = updated_payload

                # also send event to client registered handlers, except when the
                # slave protocol would read the message there and send it again
                internal = getattr(self.protocol, "internal_protocol", None)
                if not (internal is not None
                        and internal.bus is self.internal_bus
                        and internal.is_for_master(message.payload)):
                    self.internal_bus.emit(message.payload)

            elif message.msg_type == HiveMessageType.QUERY and self.protocol is not None:
                # NODE-1 §5.5: as originator, bound our own wait for the answer
                self.protocol.arm_query_timeout()

            LOG.debug(f"sending to HiveMind: {message.msg_type}")
            binarize = False
            if message.msg_type == HiveMessageType.BINARY:
                binarize = True
            elif (message.msg_type in BINARY_ENCODABLE_TYPES
                  and message.msg_type not in [HiveMessageType.HELLO, HiveMessageType.HANDSHAKE]):
                binarize = self.protocol.binarize and self.binarize

            bitstr = None
            if binarize:
                # the message carries its own bin_type; an explicit
                # binary_type argument overrides it. Without this a caller
                # that set bin_type on the HiveMessage -- the obvious thing
                # to do -- silently put UNDEFINED on the wire, and the
                # receiver could not tell audio from a file.
                if binary_type == HiveMindBinaryPayloadType.UNDEFINED:
                    binary_type = message.bin_type
                try:
                    bitstr = get_bitstring(hive_type=message.msg_type,
                                           payload=message.payload,
                                           compressed=self.compress,
                                           binary_type=binary_type,
                                           hivemeta=message.metadata)
                except MetadataTooLarge as e:
                    # WIRE-1 §4.1 offers text framing as the last of the three
                    # remedies; taking it beats dropping the message. A BINARY
                    # payload has no text form, so that one has to be refused.
                    if message.msg_type == HiveMessageType.BINARY:
                        raise
                    LOG.warning(f"sending {message.msg_type} as a text frame: {e}")

            # a disconnect on another thread clears both; read each one once
            noise_transport, crypto_key = self.noise_transport, self.crypto_key
            if (noise_transport is None and not crypto_key
                    and message.msg_type != HiveMessageType.HANDSHAKE):
                raise HandshakeNotComplete(
                    f"{message.msg_type} message not sent: the session ended")

            if bitstr is not None:
                if noise_transport is not None:
                    # protocol v3: Noise transport CipherState (replay
                    # resistant sequential nonces) replaces the v2 AEAD;
                    # send_message chunks an oversize payload transparently
                    noise_transport.send_message(
                        bitstr.bytes,
                        lambda b: self.client.send(b, ABNF.OPCODE_BINARY))
                    return
                ws_payload = encrypt_bin(crypto_key, bitstr.bytes, cipher=self.cipher)
                self.client.send(ws_payload, ABNF.OPCODE_BINARY)
            else:
                ws_payload = serialize_message(message)
                if noise_transport is not None:
                    # v3 sessions are always encrypted, HELLO included
                    noise_transport.send_message(
                        ws_payload,
                        lambda b: self.client.send(b, ABNF.OPCODE_BINARY))
                    return
                if crypto_key:
                    ws_payload = encrypt_as_json(crypto_key, ws_payload,
                                                 cipher=self.cipher, encoding=self.json_encoding)
                self.client.send(ws_payload)

        except WebSocketConnectionClosedException:
            LOG.warning(f'Could not send {message.msg_type} message because connection '
                        'has been closed')

    def emit_mycroft(self, message: MycroftMessage):
        message = HiveMessage(msg_type=HiveMessageType.BUS, payload=message)
        self.emit(message)

    def on_mycroft(self, mycroft_msg_type, func):
        LOG.debug(f"registering mycroft event: {mycroft_msg_type}")
        self.internal_bus.on(mycroft_msg_type, func)

    # event api
    def on(self, event_name, func):
        if event_name not in list(HiveMessageType):
            # assume it's a mycroft message
            # this could be done better,
            # but makes this lib almost a drop in replacement
            # for the mycroft bus client
            # LOG.info(f"registering mycroft handler: {event_name}")
            self.on_mycroft(event_name, func)
        else:
            # hivemind message
            LOG.debug(f"registering handler: {event_name}")
            self.emitter.on(event_name, func)

    def remove(self, event_name: str, func: Callable):
        if event_name not in list(HiveMessageType):
            self.internal_bus.remove(event_name, func)
        else:  # hivemind message
            self.emitter.remove_listener(event_name, func)

    # utility
    def wait_for_message(self, message_type: Union[HiveMessageType, str], timeout=3.0):
        """Wait for a message of a specific type.

        Arguments:
            message_type (HiveMessageType): the message type of the expected message
            timeout: seconds to wait before timeout, defaults to 3

        Returns:
            The received message or None if the response timed out
        """

        return HiveMessageWaiter(self, message_type).wait(timeout)

    def wait_for_payload(self, payload_type: Union[HiveMessageType, str],
                         message_type: Union[HiveMessageType, str] = HiveMessageType.BUS,
                         timeout=3.0):
        """Wait for a message of a specific type + payload of a specific type.

        Arguments:
            payload_type (str): the message type of the expected payload
            message_type (HiveMessageType): the message type of the expected message
            timeout: seconds to wait before timeout, defaults to 3

        Returns:
            The received message or None if the response timed out
        """

        return HivePayloadWaiter(bus=self, payload_type=payload_type,
                                 message_type=message_type).wait(timeout)

    def wait_for_mycroft(self, mycroft_msg_type: str, timeout: float = 3.0):
        return self.wait_for_payload(mycroft_msg_type, timeout=timeout,
                                     message_type=HiveMessageType.BUS)

    def wait_for_response(self, message: Union[MycroftMessage, HiveMessage],
                          reply_type: Optional[Union[HiveMessageType, str]] = None,
                          timeout=3.0):
        """Send a message and wait for a response.

        Arguments:
            message (HiveMessage): message to send, mycroft Message objects also accepted
            reply_type (HiveMessageType): the message type of the expected reply.
                                          Defaults to "<message.msg_type>".
            timeout: seconds to wait before timeout, defaults to 3

        Returns:
            The received message or None if the response timed out
        """
        message_type = reply_type or message.msg_type
        if isinstance(message, MycroftMessage):
            waiter = HivePayloadWaiter(bus=self, payload_type=message_type)
        else:
            waiter = HiveMessageWaiter(bus=self, message_type=message_type)  # Setup response handler
        # Send message and wait for it's response
        try:
            self.emit(message)
        except BaseException:
            waiter.cancel()
            raise
        return waiter.wait(timeout)

    def wait_for_payload_response(self, message: Union[MycroftMessage, HiveMessage],
                                  payload_type: Union[HiveMessageType, str],
                                  reply_type: Optional[Union[HiveMessageType, str]] = None,
                                  timeout=3.0):
        """Send a message and wait for a response.

        Arguments:
            message (HiveMessage): message to send, mycroft Message objects also accepted
            payload_type (str): the message type of the expected payload
            reply_type (HiveMessageType): the message type of the expected reply.
                                          Defaults to "<message.msg_type>".
            timeout: seconds to wait before timeout, defaults to 3

        Returns:
            The received message or None if the response timed out
        """
        if isinstance(message, MycroftMessage):
            message = HiveMessage(msg_type=HiveMessageType.BUS, payload=message)
        message_type = reply_type or message.msg_type
        waiter = HivePayloadWaiter(bus=self, payload_type=payload_type,
                                   message_type=message_type)  # Setup
        # response handler
        # Send message and wait for it's response
        try:
            self.emit(message)
        except BaseException:
            waiter.cancel()
            raise
        return waiter.wait(timeout)

    # targeted messages for nodes, asymmetric encryption
    def emit_intercom(self, message: Union[MycroftMessage, HiveMessage],
                      pubkey: Union[str, bytes, 'RSA.RsaKey']):
        """Send an INTERCOM message using hybrid encryption.

        Generates a random AES-256 key, encrypts the payload with AES-GCM,
        then RSA-encrypts only the AES key with the target's public key.
        The ciphertext is signed with this node's private key.

        Args:
            message: The message to send.
            pubkey: RSA public key of the target peer.
        """
        private_key = load_RSA_key(self.identity.private_key)
        envelope = hybrid_encrypt(pubkey, message.serialize(), sign_key=private_key)
        # `target_pubkey` is the address. Without it a node reads
        # `target_public_key` as None, tries to decrypt the envelope with its
        # own key, fails, and has nothing left to route on.
        #
        # PROPAGATE is the envelope that travels. A bare INTERCOM is dispatched
        # by `handle_message` to `handle_intercom_message`, whose return value
        # that call site discards — so a frame addressed to someone else is
        # consumed and dropped at the first node it reaches. The fan-out and
        # upstream-forward live in the PROPAGATE handler, which does check that
        # return value and keeps relaying a frame that is not for it.
        inner = HiveMessage(HiveMessageType.INTERCOM, payload=envelope,
                            target_pubkey=pubkey if isinstance(pubkey, str) else None)
        self.emit(HiveMessage(HiveMessageType.PROPAGATE, payload=inner))
