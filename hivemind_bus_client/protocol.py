import asyncio
import inspect
import pybase64
import json
import os
import random

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, ClassVar, Dict, List, Optional

from cryptography.exceptions import InvalidTag
from ovos_bus_client import Message as MycroftMessage
from ovos_bus_client import MessageBusClient
from ovos_bus_client.message import Message
from ovos_bus_client.session import Session, SessionManager
from ovos_utils.log import LOG

from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.encryption import SupportedEncodings, SupportedCiphers, optimal_ciphers, hybrid_decrypt
from hivemind_bus_client.hive_map import FloodIdCache, HiveMapper
from hivemind_bus_client.identity import NodeIdentity, shared_identity_for
from hivemind_bus_client.message import HiveMessage, HiveMessageType, shape_error
from hivemind_bus_client.util import check_password
from hivemind_bus_client.noise import (NOISE_PATTERN_KK, NOISE_PATTERN_XX,
                                       NOISE_SUPPORTED, PROTOCOL_V3,
                                       NoiseTransport, NoiseHandshakeFailed,
                                       build_prologue, canonical_json,
                                       derive_psk_once, derived_psk,
                                       forget_cached_psk, load_cached_psk,
                                       noise_protocol_name, save_cached_psk,
                                       select_noise_options,
                                       start_noise_handshake)
from poorman_handshake import HandShake, PasswordHandShake
from poorman_handshake.asymmetric.utils import load_RSA_key, verify_RSA
from poorman_handshake.symmetric.strength import WeakPasswordError


# QUERY/CASCADE answers stream as response chunks terminated by a response
# wrapping this control message (protocol contract with hivemind-core; the
# end-of-stream is content, not metadata).
QUERY_STREAM_END = "hive.query.complete"

# Bus messages that make this node send a message into the hive with its own
# rights. Any client that receives a CASCADE request can write an answer, so
# handle_query and handle_cascade drop them.
SEND_REQUESTS = ("hive.send.upstream", "hive.send.downstream")

# Context key an INTERCOM's verified signer is stamped under, on the inner
# bus message actually handed to ``bus.emit``. Namespaced so it cannot
# collide with ordinary bus context (``source``, ``destination``, session
# fields, ...); a consumer that wants the *authenticated* origin of a
# delivered INTERCOM, as opposed to the sender-supplied ``source_peer`` on
# the (discarded) outer envelope, reads this key.
VERIFIED_SOURCE_PEER_KEY = "hivemind_verified_source_peer"


# The random starts (IV, 16 hex digits) of the legacy envelopes that this
# process sent, oldest first. They outlive a connection and a protocol object.
# A client sends at most one each 5 seconds, so the limit is more than 3 days
# of handshakes, in less than 10 MB.
_MAX_SENT_IVS = 65536
_sent_ivs: Dict[str, None] = {}
_sent_ivs_lock = threading.Lock()


def _remember_sent_envelope(envelope: str) -> None:
    with _sent_ivs_lock:
        _sent_ivs[envelope[:16]] = None
        if len(_sent_ivs) > _MAX_SENT_IVS:
            del _sent_ivs[next(iter(_sent_ivs))]


def _pw_min_bits() -> float:
    """Minimum password entropy (bits) enforced when building the shared-password
    handshake.

    poorman-handshake refuses guessable passwords by default; deployments that
    knowingly use a weak shared secret (or tests) can disable the runtime check
    with the ``HIVEMIND_DISABLE_PASSWORD_STRENGTH_CHECK`` env var (mirrors the
    hivemind-core server-side backstop, without importing it).
    """
    disabled = os.environ.get(
        "HIVEMIND_DISABLE_PASSWORD_STRENGTH_CHECK", ""
    ).strip().lower() in ("1", "true", "yes", "on")
    return 0.0 if disabled else 40.0


class CascadeAggregator:
    """Collects the responses to one CASCADE, then selects the best responder.

    When the first response arrives a timer starts. Subsequent responses are
    buffered until the timer expires **or** ``expected_responses`` nodes have
    responded (whichever comes first), at which point ``select_callback``
    picks one message.

    A node can stream its answer as several messages (HIVEMIND-AGENT-1 §4).
    The selected message selects its responder: ``emit_callback`` gets each
    message of that node, in order, also those that arrive after the selection.
    A message with no ``responder_peer`` is an answer of its own.

    Args:
        timeout: Seconds to wait after the first response before resolving.
        select_callback: ``(List[HiveMessage]) -> Optional[HiveMessage]`` chooser.
        emit_callback: Called with each message to deliver.
        expected_responses: If set, resolve early once this many nodes responded.
    """

    def __init__(self, timeout: float,
                 select_callback: Callable[[List[HiveMessage]], Optional[HiveMessage]],
                 emit_callback: Callable[[HiveMessage], None],
                 expected_responses: Optional[int] = None) -> None:

        self.timeout = timeout
        self.select_callback = select_callback or random.choice
        self.emit_callback = emit_callback
        self.expected_responses = expected_responses
        self.responses: List[HiveMessage] = []
        self._selected: Optional[str] = None  # the responder
        self._complete = set()  # responders that ended their stream
        self._timer: Optional[threading.Timer] = None
        self._lock = threading.Lock()
        self._resolved = False

    @staticmethod
    def _responder(message: HiveMessage) -> Optional[str]:
        responder = (message.metadata or {}).get("responder_peer")
        return responder if isinstance(responder, str) else None

    def add_response(self, message: HiveMessage) -> None:
        """Buffer a response and start the timer on the first one.

        Resolves early if ``expected_responses`` have been collected.

        Args:
            message: A CASCADE response HiveMessage.
        """
        responder = self._responder(message)
        with self._lock:
            if responder in self._complete:
                return
            if self._resolved:
                if responder is not None and responder == self._selected:
                    self.emit_callback(message)
                return
            self.responses.append(message)
            if self._timer is None:
                self._timer = threading.Timer(self.timeout, self._resolve)
                self._timer.daemon = True
                self._timer.start()
            # early resolution when all expected nodes have responded
            if (self.expected_responses is not None
                    and len({self._responder(m) or id(m) for m in self.responses})
                    >= self.expected_responses):
                if self._timer is not None:
                    self._timer.cancel()
                self._do_resolve()
                return

    def end_stream(self, message: HiveMessage) -> None:
        """Take no more messages from the node that sent this end of stream."""
        with self._lock:
            self._complete.add(self._responder(message))
            self._complete.discard(None)

    def _resolve(self) -> None:
        """Timer callback — resolve under lock."""
        with self._lock:
            self._do_resolve()

    def _do_resolve(self) -> None:
        """Select the best response and emit it.  Caller must hold ``_lock``."""
        if self._resolved:
            return
        self._resolved = True
        responses = self.responses
        self.responses = []
        self._timer = None
        if responses:
            selected = self.select_callback(responses)
            if selected is None:
                return
            responder = self._responder(selected)
            if responder is None or not any(m is selected for m in responses):
                # an answer of its own, or a message that the callback made
                self.emit_callback(selected)
                return
            self._selected = responder
            for message in responses:
                if self._responder(message) == responder:
                    self.emit_callback(message)

    def cancel(self) -> None:
        """Cancel the pending timer without emitting."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            self.responses = []
            self._resolved = True


class QueryLivenessTimer:
    """Bounds how long a QUERY originator waits for the answer stream.

    HIVEMIND-NODE-1 §5.5 / HIVEMIND-AGENT-1 §5: a node whose backend
    declines a QUERY escalates it silently, sending nothing back down. The
    originator therefore cannot tell "still travelling" from "the node
    holding it went away", and without a bound of its own it waits forever.

    Every chunk restarts the clock, because a stream that is still
    producing is alive. The stream terminator and an explicit
    ``hive.query.timeout`` stop it. On expiry ``on_timeout`` is called with
    the last query id seen, or an empty string when no response ever
    arrived to name one.
    """

    def __init__(self, timeout: float, on_timeout: Callable[[str], None]) -> None:
        self.timeout = timeout
        self.on_timeout = on_timeout
        self.query_id = ""
        self._timer: Optional[threading.Timer] = None
        self._lock = threading.Lock()

    def arm(self, query_id: str = "") -> None:
        """Start or restart the interval. A known query id is remembered."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            if query_id:
                self.query_id = query_id
            self._timer = threading.Timer(self.timeout, self._fire)
            self._timer.daemon = True
            self._timer.start()

    def cancel(self) -> None:
        """Stop waiting — the stream ended or failed explicitly."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            self.query_id = ""

    def expire_now(self) -> bool:
        """Report the timeout at once instead of waiting out the interval.

        For a caller that already knows the answer can never arrive — the
        socket carrying the query is gone. Waiting the rest of the interval
        only delays the same report. Returns True when a wait was actually
        running, so a caller can tell a lost query from nothing in flight.
        """
        with self._lock:
            if self._timer is None:
                return False
            self._timer.cancel()
            self._timer = None
            query_id = self.query_id
            self.query_id = ""
        self.on_timeout(query_id)
        return True

    def _fire(self) -> None:
        with self._lock:
            if self._timer is None:
                return
            self._timer = None
            query_id = self.query_id
            self.query_id = ""
        self.on_timeout(query_id)


@dataclass()
class HiveMindSlaveInternalProtocol:
    """ this class handles all interactions between a hivemind listener and a ovos-core messagebus"""
    hm_bus: HiveMessageBusClient
    share_bus: bool = False
    bus: Optional[MessageBusClient] = None
    node_id: str = ""  # this is how ovos-core bus refers to this slave's master

    _registered: bool = field(default=False, init=False, repr=False)

    def unregister_bus_handlers(self):
        if self._registered:
            self._registered = False
            self.bus.remove("hive.send.upstream", self.handle_send)
            self.bus.remove("message", self.handle_outgoing_mycroft)

    def register_bus_handlers(self):
        self.bus.on("hive.send.upstream", self.handle_send) # meant for internal usage by agent protocol plugins
        self.bus.on("message", self.handle_outgoing_mycroft)  # catch all
        self._registered = True

    def _emit(self, message: HiveMessage):
        """Send through the bound client, from any thread.

        ``emit`` of the async client is a coroutine, and a bus handler can run
        outside the event loop thread.
        """
        result = self.hm_bus.emit(message)
        if asyncio.iscoroutine(result):
            loop = self.hm_bus.loop
            if loop is None or loop.is_closed():
                # raising here would stop the other handlers of the bus
                result.close()
                LOG.error(f"could not send {message.msg_type} to HiveMind: "
                          "the event loop of the client does not run")
                return
            asyncio.run_coroutine_threadsafe(
                result, loop).add_done_callback(self._log_send_error)

    @staticmethod
    def _log_send_error(future):
        if not future.cancelled() and future.exception() is not None:
            LOG.error(f"could not send to HiveMind: {future.exception()!r}")

    # mycroft handlers  - from slave -> master
    def handle_send(self, message: Message):
        """ ovos wants to send a HiveMessage

        a device can be both a master and a slave, upstream messages are handled here

        HiveMindListenerInternalProtocol will handle requests meant to go downstream
        """

        payload = message.data.get("payload")
        msg_type = message.data["msg_type"]

        hmessage = HiveMessage(msg_type, payload=payload)

        if msg_type == HiveMessageType.BROADCAST:
            # only masters can broadcast, ignore silently
            #   if this device is also a master to something,
            #   HiveMindListenerInternalProtocol will handle the request
            pass
        else:
            self._emit(hmessage)

    def handle_outgoing_mycroft(self, message: Message):
        """ forward internal messages to masters"""
        if isinstance(message, str):
            # "message" is a special case in ovos-bus-client that is not deserialized
            message = Message.deserialize(message)

        # this allows the master node to do passive monitoring of bus events
        if self.share_bus:
            msg = HiveMessage(HiveMessageType.SHARED_BUS,
                              payload=message)
            self._emit(msg)

        # this message is targeted at master
        # eg, a response to some bus event injected by master
        # note: master might completely ignore it
        if self.is_for_master(message):
            self._emit(HiveMessage(HiveMessageType.BUS, payload=message))

    def is_for_master(self, message: Message) -> bool:
        """True when handle_outgoing_mycroft sends this message to the master."""
        peers = message.context.get("destination") or []
        if not isinstance(peers, list):
            peers = [peers]
        return self.node_id in peers


@dataclass()
class HiveMindSlaveProtocol:
    """
    Joins this instance ovos-core bus with master ovos-core bus
    Master becomes able to inject arbitrary bus messages
    """
    hm: HiveMessageBusClient
    identity: Optional[NodeIdentity] = None
    handshake: Optional[HandShake] = None
    pswd_handshake: Optional[PasswordHandShake] = None
    internal_protocol: HiveMindSlaveInternalProtocol = None
    mpubkey: str = ""  # asc public PGP key from master
    shared_bus: bool = False
    binarize: bool = False
    site_id: str = "unknown"
    cascade_timeout: float = 5.0
    # NODE-1 §5.5: the deployment-configured interval after which this node,
    # as originator, gives up on a QUERY. Set to 0 to wait forever.
    query_timeout: float = 30.0
    cascade_select_callback: Optional[Callable[[List[HiveMessage]], Optional[HiveMessage]]] = None
    hive_mapper: Optional[HiveMapper] = None
    #: the aggregator of the CASCADE that got the last response
    cascade_aggregator: Optional[CascadeAggregator] = field(default=None, repr=False)
    # by query_id, oldest first. A resolved one stays, so that a late response
    # does not start a second gathering of its query.
    _cascades: Dict[str, CascadeAggregator] = field(default_factory=dict, repr=False)
    MAX_CASCADES: ClassVar[int] = 256
    query_liveness: Optional[QueryLivenessTimer] = field(default=None, repr=False)
    # protocol v3 (Noise handshake) state — HIVEMIND-CRYPTO-1 §3.4
    noise_handshake: Optional[object] = field(default=None, repr=False)
    _noise_pattern: Optional[str] = field(default=None, repr=False)
    # True once a Noise session actually established on this socket. Read on
    # disconnect to tell "the handshake worked and the peer went away" from
    # "the handshake never completed", which is what distinguishes a normal
    # reconnect from the KKpsk0 lockout.
    _noise_established: bool = field(default=False, repr=False)
    # Pin id whose KKpsk0 attempt failed. The next attempt uses XXpsk2, and
    # that attempt must still present the pinned key (CRYPTO-1 §3.5).
    _xx_retry_pin_id: str | None = field(default=None, repr=False)
    # True from a failed KKpsk0 until the next connection opens. The client
    # reads it when the close arrives, which can be after the state reset.
    _kk_failure_close_pending: bool = field(default=False, repr=False)
    # True from the legacy HANDSHAKE of this connection until its answer
    _legacy_handshake_started: bool = field(default=False, repr=False)
    # async client only: the send of the HELLO that opens the session
    _hello: Optional[asyncio.Future] = field(default=None, repr=False)
    _server_hello_payload: Optional[dict] = field(default=None, repr=False)
    _server_handshake_payload: Optional[dict] = field(default=None, repr=False)
    # Names the start of a Noise handshake that this connection waits for. A
    # closed connection takes the name away, and that start then sends nothing.
    # Only _take_key_job sets it, and _own_key_job releases it.
    _key_job: Optional[object] = field(default=None, repr=False)
    # async client only: the sends of this connection, and its close. The event
    # loop itself keeps no strong reference to a task.
    _sends: set = field(default_factory=set, repr=False)
    _closing: Optional[asyncio.Future] = field(default=None, repr=False)
    # Held while a handshake starts, so that its connection stays the current one
    connection_lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    # A fresh-XXpsk2 authentication failure, retained across socket resets for
    # bounded waiters. It is not a wire rejection and does not stop reconnects.
    _noise_auth_failure: Optional[str] = field(default=None, repr=False)
    # True when this attempt used a cached PSK. Its failure may be a stale cache.
    _noise_psk_from_cache: bool = field(default=False, repr=False)
    # True while the handlers of bind() are on the client
    _handlers_on_client: bool = field(default=False, repr=False)

    def bind_flood_cache(self, cache: FloodIdCache) -> None:
        """Share this node's PING flood dedup store with a co-located listener.

        A node that has an upstream runs two protocol objects: this slave
        (its connection to the upstream) and a
        ``HiveMindListenerProtocol`` (serving its own downstream clients).
        They are two halves of **one** node, and HIVEMIND-NODE-1 §4 gives
        the node — not the connection — exactly one part in a PING flood.
        With one cache each, both halves answer the same flood, under two
        different identities, and the flood's originator maps one node as
        two.

        hivemind-core calls this from
        ``HiveMindListenerProtocol.bind_upstream``, passing the listener's
        cache, so whichever half sees a ``flood_id`` first suppresses the
        other. A node with no upstream is unaffected and still answers
        exactly once.
        """
        if self.hive_mapper is None:
            self.hive_mapper = HiveMapper()
        self.hive_mapper._seen_flood_ids = cache

    def bind(self, bus: Optional[MessageBusClient] = None):
        if self.identity is None:
            self.identity = self.hm.identity or shared_identity_for(type(self).__name__)
        self.handshake = HandShake(self.identity.private_key)
        # PasswordHandShake is a legacy (v2) mechanism. Build it only after
        # the server explicitly selects that fallback in handle_handshake();
        # validating it here would apply v2 policy before v3 Noise negotiation.

        if bus is None:
            bus = MessageBusClient()
            bus.run_in_thread()
            bus.connected_event.wait()
        LOG.info("Initializing HiveMindSlaveInternalProtocol")
        self.release_bus()
        # a caller can bind one protocol object again for a new connect()
        self._noise_auth_failure = None
        self.internal_protocol = HiveMindSlaveInternalProtocol(bus=bus, hm_bus=self.hm)
        self.internal_protocol.register_bus_handlers()
        # connect() sets this already; a protocol bound by hand must be known
        # to the client too, or the client also emits every BUS frame (#251).
        if getattr(self.hm, "protocol", None) is None:
            self.hm.protocol = self
        LOG.info("registering protocol handlers")
        if not self._handlers_on_client:
            for msg_type, handler in self._client_handlers():
                self.hm.on(msg_type, handler)
            self._handlers_on_client = True

    def _client_handlers(self):
        return ((HiveMessageType.HELLO, self.handle_hello),
                (HiveMessageType.BROADCAST, self.handle_broadcast),
                (HiveMessageType.PROPAGATE, self.handle_propagate),
                (HiveMessageType.INTERCOM, self.handle_intercom),
                (HiveMessageType.ESCALATE, self.handle_illegal_msg),
                (HiveMessageType.SHARED_BUS, self.handle_illegal_msg),
                (HiveMessageType.QUERY, self.handle_query),
                (HiveMessageType.CASCADE, self.handle_cascade),
                (HiveMessageType.BUS, self.handle_bus),
                (HiveMessageType.HANDSHAKE, self.handle_handshake))

    def release_bus(self):
        """Remove the handlers of this protocol from the application bus."""
        if self.internal_protocol is not None:
            self.internal_protocol.unregister_bus_handlers()

    def unbind(self):
        """Undo :meth:`bind`: another protocol takes over the client."""
        self.connection_closed()
        self.release_bus()
        if self._handlers_on_client:
            for msg_type, handler in self._client_handlers():
                self.hm.remove(msg_type, handler)
            self._handlers_on_client = False

    def reset_connection_state(self):
        """Discard handshake state owned by the closed websocket.

        A socket can close between Noise messages. Reusing that partial
        handshake on the replacement socket would make the next server
        negotiation envelope look like a malformed Noise response.
        """
        self.connection_closed()
        # A KKpsk0 that never reached a session is the lockout signal. The
        # server does not send a Noise error for a KK it cannot complete — it
        # closes the socket — so this, not receive_noise_handshake, is where
        # most failures are observable.
        if not self._noise_established:
            self._note_kk_failure()
            if self.noise_handshake is not None:
                # A handshake was in flight and the socket closed under it.
                # For KKpsk0 that is how a rejected PSK looks from here (the
                # server closes rather than answering), so the cached key
                # may be the stale one. Forgetting a good key on a network
                # drop costs one derivation.
                self._forget_cached_psk()
        # close() and the socket close callback can both run this, on two
        # threads. Clear the pattern before the established flag, and both
        # before the slow RSA key load below. Then a second caller sees
        # either a session or no pattern, never a KKpsk0 that did not
        # complete, and a good session does not log a false KKpsk0 failure.
        with self.connection_lock:
            self._noise_pattern = None
            self._noise_established = False
            self.noise_handshake = None
        self.handshake = HandShake(self.identity.private_key)
        self.pswd_handshake = None
        self.mpubkey = ""
        # a new connection has not sent its legacy HANDSHAKE yet
        self._legacy_handshake_started = False
        self._server_hello_payload = None
        self._server_handshake_payload = None
        if self.internal_protocol is not None:
            self.internal_protocol.node_id = ""
        self._settle_query_liveness()

    def _settle_query_liveness(self) -> None:
        """Deal with a QUERY still waiting when the socket goes away.

        The timer was armed because intermediate nodes decline a QUERY
        silently, so only the clock tells the originator the answer is lost.
        A closed socket tells it sooner: whatever was in flight died with the
        connection, and the replacement socket carries a new session that the
        old query id means nothing in.

        A reconnect reports the loss immediately rather than waiting out the
        remaining interval, because the report is the same one and the wait
        adds nothing. A permanent ``close()`` cancels instead: nobody is
        listening on the internal bus, and firing there would either reach a
        closed bus or deliver a timeout to an application that has shut down.
        """
        if self.query_liveness is None:
            return
        if getattr(self.hm, "stopping", False):
            self.query_liveness.cancel()
        elif self.query_liveness.expire_now():
            LOG.debug("reported a QUERY as lost: its connection closed")

    @property
    def node_id(self):
        # this is how ovos-core bus refers to this slave's master
        return self.internal_protocol.node_id

    # hivemind events
    def handle_illegal_msg(self, message: HiveMessage):
        # Only ever sent from client to server. HIVEMIND-MSG-1 §3: a node
        # forwards or ignores a payload it does not understand and never
        # rejects the connection over it, so this is logged and dropped.
        LOG.warning(f"illegal message {message}")

    def handle_hello(self, message: HiveMessage):
        # this check is because other nodes in the hive
        # may also send HELLO with their pubkey
        # only want this on the first connection
        LOG.info(f"HELLO: {message.payload}")
        assert message.msg_type == HiveMessageType.HELLO
        if not self.node_id:
            self.mpubkey = message.payload.get("pubkey")
            node_id = message.payload.get("node_id", "")
            self.internal_protocol.node_id = node_id
            # retained for the Noise prologue (HIVEMIND-CRYPTO-1 §3.4.3)
            self._server_hello_payload = dict(message.payload)
            LOG.info(f"Connected to HiveMind: {node_id}")

    # ------------------------------------------------------- protocol v3 (Noise)
    @property
    def _noise_pin_id(self) -> str:
        """Identifier the server's Noise static key is pinned against.

        Uses the connection endpoint (host:port) so that distinct servers
        that announce the same default node_id do not collide in the pin
        store.
        """
        cfg = getattr(self.hm, "config", None)
        if cfg is not None:
            return f"{cfg.host}:{cfg.port}"
        return self.internal_protocol.node_id or "unknown"

    def _pinned_server_key(self) -> str | None:
        """The key pinned for this server.

        An async client with no host:port pin reads the ``node_id`` pin: older
        async clients pinned there, or under ``"unknown"`` for a server that
        sends no ``node_id``. The sync client never did, so a ``node_id`` pin
        that it finds belongs to the HTTP client.
        """
        pinned = self.identity.get_pinned_noise_key(self._noise_pin_id)
        if pinned or not getattr(self.hm, "reads_node_id_pin", False):
            return pinned
        return self.identity.get_pinned_noise_key(self.node_id or "unknown")

    def _forget_server_command(self) -> str:
        """The command that removes the pin of this server."""
        command = "hivemind-client"
        if self.identity.app_name:
            command += f" --app {self.identity.app_name}"
        command += " forget-server"
        cfg = getattr(self.hm, "config", None)
        if cfg is None or not self.identity.get_pinned_noise_key(self._noise_pin_id):
            # the pin is under node_id, where a host and port cannot find it
            return f"{command} --pinned-key {self._pinned_server_key()}"
        # forget-server takes the address of the identity, which is not always
        # the address of this client
        host = (self.identity.default_master or "").replace("ws://", "").replace("wss://", "")
        if self._noise_pin_id != f"{host}:{self.identity.default_port or 5678}":
            command += f" --host {cfg.host} --port {cfg.port}"
        return command

    def _emit(self, message: HiveMessage) -> Optional[asyncio.Future]:
        """Send a protocol frame through the bound client.

        The handshake state machine is shared by both the threading client
        (:class:`~hivemind_bus_client.client.HiveMessageBusClient`, whose
        ``emit`` is synchronous) and the asyncio client
        (:class:`~hivemind_bus_client.async_client.AsyncHiveMessageBusClient`,
        whose ``emit`` is a coroutine). Calling ``self.hm.emit(...)`` directly
        would leave the coroutine un-awaited on the async client, so the frame
        would never reach the wire and the handshake would hang. Detect the
        coroutine and schedule it on the running receive loop; on the sync
        client ``emit`` returns ``None`` and nothing extra happens.
        """
        result = self.hm.emit(message)
        if not asyncio.iscoroutine(result):
            return None
        send = asyncio.ensure_future(result)
        self._sends.add(send)
        send.add_done_callback(lambda _: self._send_ended(send, message.msg_type))
        return send

    def _send_ended(self, send: asyncio.Future, msg_type: str):
        """Close the connection when a frame of the handshake was not sent.

        The server waits for that frame, and the handshake cannot go on.
        """
        self._sends.discard(send)
        if send.cancelled() or send.exception() is None:
            return
        LOG.error(f"could not send {msg_type} to HiveMind: {send.exception()!r}")
        if msg_type in (HiveMessageType.HANDSHAKE, HiveMessageType.HELLO):
            self._close_connection()

    def _should_use_noise(self, payload: dict) -> bool:
        """True when both peers are v3-capable and can run the Noise handshake.

        Per HIVEMIND-WIRE-1 §2 both peers operate at the highest version both
        support: the server advertises ``max_protocol_version`` >= 3 together
        with its Noise ``patterns``/``suites``, and this client must support
        protocol v3 (noise primitive available + shared password set). With
        any other combination, a client that has a pin for the server refuses
        it, and a client with no pin starts the legacy (v2) handshake.
        """
        # The password belongs to this LINK, not to the node. A relay reaches
        # its master with credentials the master issued it, while its own
        # identity carries the keypair it is known by in both directions —
        # reading the password off the identity meant a node whose identity
        # holds no credentials silently skipped the encrypted handshake and
        # spoke plaintext to a server that requires crypto.
        if not NOISE_SUPPORTED or not self.identity or not self.hm.password:
            return False
        if getattr(self.hm, "max_protocol_version", 2) < PROTOCOL_V3:
            return False
        if payload.get("max_protocol_version", 1) < PROTOCOL_V3:
            return False
        noise_params = payload.get("noise")
        if not isinstance(noise_params, dict):
            return False
        pinned = self._pinned_server_key()
        return select_noise_options(noise_params.get("patterns") or [],
                                    noise_params.get("suites") or [],
                                    pinned) is not None

    @property
    def deriving_key(self) -> bool:
        """True while the handshake waits for the derivation of its key."""
        return self._key_job is not None

    def _begin_noise_handshake(self, server_payload: dict):
        """Start the Noise handshake, and derive its key when it has none.

        A small board needs more time for argon2id than a keepalive allows, so
        a client that calls this on the thread that reads its socket gets the
        key from another thread, and still answers pings. An in-process client
        without such a thread gets its handshake before this returns. The key
        needs the ``node_id`` of the server HELLO, so the first connection
        cannot derive it earlier. A key that is in memory or on disk is used
        at once.
        """
        self._take_key_job(lambda job: self._get_key(job, server_payload),
                           offer=server_payload)

    def _take_key_job(self, step: Callable[[object], bool],
                      offer: Optional[dict] = None):
        """Make this start the only one of the connection, and run its first
        step. With ``offer``, only when that is the offer of the connection."""
        with self.connection_lock:
            if (self.deriving_key or self._noise_established
                    or self.noise_handshake is not None
                    or offer is not None
                    and offer is not self._server_handshake_payload):
                return  # it started already, or the connection closed
            job = self._key_job = object()
        self._own_key_job(job, lambda: step(job))

    def _own_key_job(self, job: object, step: Callable[[], bool]):
        """Run one step of a start, and release ``job`` after it.

        While ``_key_job`` is set, wait_for_handshake counts no attempt, so a
        job that stays after an error is a wait without an end. Each step runs
        through this method. A step returns True only when another thread, or
        the event loop, has the job now and runs the next step.
        """
        handed_over = False
        try:
            handed_over = step()
        finally:
            if not handed_over:
                with self.connection_lock:
                    if self._key_job is job:
                        self._key_job = None

    def _get_key(self, job: object, server_payload: dict) -> bool:
        """The first step: use a key that exists, or derive one.

        Only the key of the password in the identity file goes to disk.
        """
        password, node_id = self.hm.password, self.internal_protocol.node_id
        cache_entry = self.identity.noise_key, node_id
        is_stored = password == self.identity._password_on_disk()

        def finish(psk) -> bool:
            # The lock stays held: the connection cannot close, and the next
            # one cannot open, between the check and the last write.
            with self.connection_lock:
                if self._key_job is not job:
                    LOG.info("the connection closed before its key was ready")
                elif psk is None:
                    self._abort_noise("failed to derive the Noise key")
                else:
                    if is_stored:
                        save_cached_psk(*cache_entry, psk, self.hm.key)
                    else:
                        forget_cached_psk(*cache_entry, self.hm.key)
                    self.start_noise_handshake(server_payload, psk, from_cache,
                                               _job=job)
            return False

        psk = derived_psk(password, node_id)
        from_cache = False
        if psk is None and is_stored:
            psk = load_cached_psk(*cache_entry, self.hm.key)
            from_cache = psk is not None
        if psk is not None:
            return finish(psk)

        # an in-process stand-in for a client has no such method
        on_receive_thread = getattr(self.hm, "on_receive_thread", None)
        if on_receive_thread is None or not on_receive_thread():
            return finish(derive_psk_once(password, node_id))

        # the async client sends on its event loop only
        loop = (asyncio.get_running_loop()
                if inspect.iscoroutinefunction(self.hm.emit) else None)

        def derive() -> bool:
            psk = None
            try:
                psk = derive_psk_once(password, node_id,
                                      wanted=lambda: self._key_job is job)
            except Exception:
                LOG.exception("failed to derive the Noise key")
            if loop is None:
                return finish(psk)
            loop.call_soon_threadsafe(
                self._own_key_job, job, lambda: finish(psk))
            return True

        def run():
            try:
                self._own_key_job(job, derive)
            except Exception:  # the connection or the event loop closed
                LOG.exception("failed to send Noise handshake message 1")

        # A daemon thread: an executor makes the end of the process wait for
        # the derivation.
        threading.Thread(target=run, daemon=True,
                         name="hivemind-noise-key").start()
        return True

    def start_noise_handshake(self, server_payload: dict,
                              psk: Optional[bytes] = None,
                              psk_from_cache: bool = False,
                              _job: Optional[object] = None):
        """Send Noise handshake message 1 (HIVEMIND-CRYPTO-1 §3.4.3 step 3).

        Selects one pattern and one suite from the server's advertised lists,
        binds the negotiation into the prologue, and carries the Noise message
        bytes inside the regular HANDSHAKE envelope. The Noise payload carries
        this node's preference-ordered encodings and binarize capability.

        Without ``psk`` this derives the key on the calling thread.
        ``psk_from_cache`` says that ``psk`` was on disk, where it can be the
        key of an earlier password. A call while another start runs, or after
        it, does nothing. ``_job`` marks the last step of a start.
        """
        if _job is None:
            self._take_key_job(lambda job: self.start_noise_handshake(
                server_payload, psk, psk_from_cache, _job=job))
            return
        node_id = self.internal_protocol.node_id
        noise_params = server_payload.get("noise") or {}
        pinned = self._kk_candidate_pin()
        selection = select_noise_options(noise_params.get("patterns") or [],
                                         noise_params.get("suites") or [],
                                         pinned)
        if selection is None:
            LOG.warning("no mutual Noise pattern/suite")
            self._legacy_start_handshake(server_payload)
            return
        pattern, suite = selection
        name = noise_protocol_name(pattern, suite)
        prologue = build_prologue(self._server_hello_payload or {},
                                  server_payload, name)
        LOG.info(f"starting protocol v3 handshake: {name}")
        key_path = self.identity.noise_key
        scope = self.hm.key
        # the identity file already stores its own password in clear;
        # any other password must leave nothing on disk, one that is
        # set on the identity object and not saved included
        persist_psk = self.hm.password == self.identity._password_on_disk()
        # a password that is not persisted never uses a stored PSK
        if psk is None:
            psk_from_cache = (persist_psk and isinstance(key_path, str)
                              and (scope is None or isinstance(scope, str))
                              and load_cached_psk(key_path, node_id, scope) is not None)
        try:
            handshake = start_noise_handshake(
                initiator=True, pattern=pattern, suite=suite, psk=psk,
                password=self.hm.password, node_id=node_id,
                prologue=prologue, key_path=self.identity.noise_key,
                remote_pubkey=pinned, cache_scope=self.hm.key,
                persist_psk=persist_psk)
            # Before message 1: when a bad pinned key makes that message fail,
            # this state is what selects XXpsk2 on the next connection.
            if self._key_job is not _job:
                LOG.debug("the connection closed while its Noise handshake "
                          "was starting")
                return
            self.noise_handshake = handshake
            self._noise_pattern = pattern
            self._noise_psk_from_cache = psk_from_cache
            noise_payload = canonical_json({
                "binarize": self.binarize,
                "encodings": [str(e.value) for e in SupportedEncodings]})
            try:
                msg1 = handshake.write_message(noise_payload)
            except ValueError as e:
                # X25519 rejects the pinned key. wait_for_handshake ignores a
                # ValueError, so the connection must close here to reach the
                # XXpsk2 retry.
                raise NoiseHandshakeFailed(f"message 1 failed: {e}") from e
        except NoiseHandshakeFailed:
            LOG.exception("failed to start Noise handshake")
            self._abort_noise("failed to initialize Noise handshake")
            return
        self._emit(HiveMessage(HiveMessageType.HANDSHAKE, {
            "noise": {"pattern": pattern, "suite": suite,
                      "msg": msg1.hex()}}))

    def receive_noise_handshake(self, payload: dict):
        """Consume the server's Noise handshake message (§3.4.3 step 4).

        Any authentication failure — wrong password (PSK mismatch), tampered
        negotiation (prologue mismatch), or a static key contradicting the
        pinned key — is fatal: the handshake aborts and the connection is
        rejected. On success the two transport CipherStates take over all
        session traffic and the encrypted HELLO is sent as the first Noise
        transport message.
        """
        try:
            msg = bytes.fromhex(payload["noise"]["msg"])
        except (KeyError, TypeError, ValueError):
            self._abort_noise("malformed Noise handshake envelope")
            return
        try:
            noise_payload = self.noise_handshake.read_message(msg)
        except Exception as error:
            # wrong password / tampered prologue / bad static key -> fatal,
            # fails cryptographically at handshake time (§3.4.3)
            if isinstance(error, InvalidTag):
                LOG.error("protocol v3 Noise handshake FAILED "
                          "(wrong password or tampered negotiation)")
                if (self._noise_pattern == NOISE_PATTERN_XX
                        and not self._noise_psk_from_cache):
                    # A cached PSK may be stale; a fresh one is derived from
                    # the password this connection was given.
                    self._noise_auth_failure = (
                        "the password is wrong: the server rejected the Noise "
                        "PSK derived from it")
            else:
                LOG.exception("protocol v3 Noise handshake FAILED "
                              "(wrong password or tampered negotiation)")
            self._note_kk_failure()
            # The PSK is one of the things this message authenticates, so the
            # rejection may mean the cached key was derived from a password
            # that has since been rotated. Drop it, so the next attempt
            # derives from the current one instead of failing the same way.
            self._forget_cached_psk()
            self._abort_noise("Noise handshake authentication failure")
            return
        try:
            if not self.noise_handshake.handshake_finished:
                # XXpsk2 message 3: our (encrypted) static key + final DH mix
                msg3 = self.noise_handshake.write_message(b"")
                self._emit(HiveMessage(HiveMessageType.HANDSHAKE,
                                         {"noise": {"msg": msg3.hex()}}))
            transport = NoiseTransport(self.noise_handshake)
        except Exception:
            # the key was right (message 2 verified); the socket or the
            # transport failed us, which is no reason to forget anything
            LOG.exception("protocol v3 Noise handshake could not complete")
            self._abort_noise("Noise handshake failure")
            return

        # TOFU-then-pin the server's static key (§3.5)
        pin_id = self._noise_pin_id
        endpoint_pin = self.identity.get_pinned_noise_key(pin_id)
        pinned = self._pinned_server_key()
        if pinned and transport.remote_static_key != pinned:
            repair = self._forget_server_command()
            LOG.error(
                f"server Noise static key CHANGED for {pin_id} — refusing "
                "to connect. If you did not reinstall or replace the "
                "master, another machine may be answering at this address. "
                f"If you did, the pinned key is stale: run '{repair}' to "
                "drop it and reconnect to trust the new key.")
            # Latch the reason before the abort closes the socket, so a
            # waiter that wakes to a dead connection finds the refusal and
            # not a bare send failure.
            self._latch_refusal(
                f"the server Noise static key for {pin_id} does not match "
                "the pinned key. Another machine may be answering at this "
                f"address. Run '{repair}' only if the master was reinstalled "
                "or replaced")
            self._abort_noise("pinned key mismatch")
            return
        if not endpoint_pin and transport.remote_static_key:
            self.identity.pin_noise_key(pin_id, transport.remote_static_key)

        try:
            server_selection = json.loads(noise_payload.decode("utf-8")) if noise_payload else {}
        except ValueError:
            server_selection = {}
        if server_selection.get("encoding"):
            self.hm.json_encoding = server_selection["encoding"]

        self.hm.noise_transport = transport  # session encryption from here on
        self.noise_handshake = None
        self._noise_established = True
        self._noise_auth_failure = None
        self._xx_retry_pin_id = None
        LOG.info("protocol v3 Noise session established "
                 f"(pattern={self._noise_pattern})")

        # first Noise transport message: session data + site id + pubkey
        sess = Session(self.hm.session_id)
        self._hello = self._emit(HiveMessage(HiveMessageType.HELLO, {
            "pubkey": self.identity.public_key,
            "session": sess.serialize(),
            "site_id": self.site_id}))
        self.hm.handshake_event.set()

    def _forget_cached_psk(self) -> None:
        """Drop the cached PSK for the hub this connection was talking to.

        Cleanup on an already-failed handshake: it must never raise and mask
        the real error, and it is a no-op before the hub said HELLO (no node
        id to key the cache on).
        """
        internal = self.internal_protocol
        node_id = internal.node_id if internal is not None else None
        if not node_id:
            return
        try:
            forget_cached_psk(self.identity.noise_key, node_id, self.hm.key)
        except Exception:
            LOG.debug("could not drop the cached Noise PSK", exc_info=True)

    def kk_attempt_failed(self) -> bool:
        """True when this connection is a ``KKpsk0`` attempt that failed.

        The server does not send a Noise error for a KK it cannot complete: it
        closes with 1008. That close is not a refused identity. The client
        retries once with ``XXpsk2``, so a close that ends such an attempt must
        not stop the client. A refusal of the ``XXpsk2`` retry still does.
        """
        return self._kk_failure_close_pending or self._is_failed_kk_attempt()

    def connection_opened(self) -> None:
        """Forget the failed ``KKpsk0`` of the previous connection.

        A 1008 on the new connection is a refusal again, for example a
        refused ``XXpsk2`` retry or an access key the server does not know.
        """
        self._kk_failure_close_pending = False

    def connection_closed(self) -> None:
        """Stop a handshake that did not send its message 1, and each send.

        These messages are bound to their connection. On another connection
        the server refuses message 1 and counts a failed handshake.
        """
        with self.connection_lock:
            self._key_job = None
            self._server_handshake_payload = None
            for send in self._sends:
                send.cancel()  # no effect on a message that went out

    def _is_failed_kk_attempt(self) -> bool:
        return (not self._noise_established
                and self._noise_pattern == NOISE_PATTERN_KK
                and bool(self._pinned_server_key()))

    def _kk_candidate_pin(self) -> str | None:
        """The pinned server key, unless ``KKpsk0`` just failed against it."""
        pin_id = self._noise_pin_id
        if self._xx_retry_pin_id == pin_id:
            return None
        return self._pinned_server_key()

    def _note_kk_failure(self) -> None:
        """Retry once with ``XXpsk2`` after a failed ``KKpsk0``; keep the pin.

        KK needs each side to hold the other's static key, but the client
        picks it on the strength of having pinned the *server's* key, which
        says nothing about whether the server still holds this node's. The two
        diverge whenever the identity is recreated (reinstall, fresh
        container, new machine on the same credentials), when an operator
        clears the server's pin, or when one access key is used from a second
        useragent, since the server stores one pin per access key.

        Without a fallback the node is locked out: it retries KK, fails, and
        retries KK again, forever. The fallback is one ``XXpsk2`` attempt.

        The pin is kept. HIVEMIND-CRYPTO-1 §3.5: "On every subsequent
        handshake with that identity, the presented static key MUST match the
        pinned key; a mismatch is a fatal authentication failure." The
        ``XXpsk2`` attempt is checked against the pin in
        :meth:`receive_noise_handshake`, so a server that presents a different
        key is refused, and the pin is never replaced silently. To trust a new
        master key, the operator runs ``hivemind-client forget-server``.
        """
        if not self._is_failed_kk_attempt():
            return
        # websocket-client can reset the connection state before it delivers
        # the close, so remember the failure until the next connection opens
        self._kk_failure_close_pending = True
        pin_id = self._noise_pin_id
        if self._xx_retry_pin_id == pin_id:
            return
        self._xx_retry_pin_id = pin_id
        LOG.warning(
            f"KKpsk0 failed for {pin_id}. The master may no longer hold this "
            "node's static key: this identity was recreated, the pin was "
            "reset on the master, or these credentials are in use from "
            "another node. Keeping the pinned server key and retrying once "
            "with XXpsk2, which must present the same key.")

    def _latch_refusal(self, reason: str) -> None:
        """Stop the client after it refused the server itself.

        A pinned-key mismatch does not go away on the next attempt: the
        same server presents the same key. Reconnecting only repeats the
        refusal every few seconds. The client stops, as it does when the
        server refuses the credentials, and the reason names the command
        that repairs a legitimate key change.
        """
        latch = getattr(self.hm, "latch_refusal", None)
        if not callable(latch):
            return
        try:
            result = latch(reason)
            if asyncio.iscoroutine(result):
                asyncio.ensure_future(result)
        except Exception:
            LOG.exception("failed to stop the client after a refusal")

    def _abort_noise(self, reason: str):
        """Fatal handshake failure — reject the connection (§3.4.3).

        The connection is dropped, but the client keeps reconnecting. Every
        abort reason here can be transient or repairable from the other
        side: a rotated password, a truncated handshake envelope, a master
        that was reinstalled. A permanent stop would leave the node dead
        until somebody edits its identity file by hand, and the failure
        would be logged once and then never again. Retrying re-reports the
        problem on every attempt and recovers by itself once the cause is
        fixed. Refusing the connection is what protects the session, not
        giving up on it.
        """
        LOG.error(f"aborting protocol v3 connection: {reason}")
        self.noise_handshake = None
        self.hm.noise_transport = None
        self._close_connection()

    def _close_connection(self):
        try:
            result = self.hm.close_connection()
            if asyncio.iscoroutine(result):
                self._closing = asyncio.ensure_future(result)
        except Exception:
            LOG.exception("failed to close the aborted connection")

    def start_handshake(self):
        # negotiated protocol v3 -> the Noise handshake replaces the legacy
        # password/pubkey handshake
        if self._noise_established:
            return  # Noise session already established, nothing to start
        if self.noise_handshake is not None:
            return  # Noise handshake already in flight, keep waiting
        # read once: a close on another thread clears it
        offer = self._server_handshake_payload
        if offer is None:
            # The retry fired before the server's HANDSHAKE offer arrived.
            # Nothing is known about the peer yet, so a legacy frame here
            # would be a downgrade on no evidence, and a 5.x node refuses a
            # v2 handshake with 1008 (HIVEMIND-CRYPTO-1 §3). Keep waiting:
            # wait_for_handshake calls this again, and raises only when
            # max_retries is set.
            LOG.debug("handshake retry before the server's offer arrived; "
                      "waiting rather than downgrading")
            return
        if self._should_use_noise(offer):
            self._begin_noise_handshake(offer)
            return
        # only the clients' wait_for_handshake retry reaches this line, and
        # only with a payload that shows a peer this client cannot speak v3
        # with
        self._legacy_start_handshake(offer, retry=True)

    def _refuse_server_without_noise(self):
        """Stop the client: only a Noise handshake can check the pinned key."""
        if (not NOISE_SUPPORTED or not self.hm.password
                or getattr(self.hm, "max_protocol_version", 2) < PROTOCOL_V3):
            reason = (f"this client has a pinned key for {self._noise_pin_id}, "
                      "but its settings prevent the protocol 3 handshake that "
                      "checks the key. Set a password, and do not set "
                      "max_protocol_version below 3")
        else:
            reason = (f"the server at {self._noise_pin_id} offers no handshake "
                      "that can check its pinned key. Another machine may be "
                      "answering at this address. Run "
                      f"'{self._forget_server_command()}' only if this server "
                      "now has a release without protocol 3")
        LOG.error(f"refusing the legacy handshake: {reason}")
        self._latch_refusal(reason)
        self._close_connection()

    def _refuse_legacy_handshake(self, reason: str):
        """Log ``reason`` and close the connection.

        The client reconnects, so it recovers when the cause is corrected.
        """
        LOG.error(f"refusing the legacy handshake: {reason}")
        self._close_connection()

    def _legacy_start_handshake(self, server_payload: dict, retry: bool = False):
        if self._pinned_server_key():
            self._refuse_server_without_noise()
            return
        if self.binarize:
            LOG.info("hivemind supports binarization protocol")
        else:
            LOG.info("hivemind does not support binarization protocol")

        payload = {"binarize": self.binarize,
                   "encodings": list(SupportedEncodings),
                   "ciphers": optimal_ciphers()}
        if self.pswd_handshake is not None:
            payload["envelope"] = self.pswd_handshake.generate_handshake()
            _remember_sent_envelope(payload["envelope"])
        else:
            # A server that requires protocol v3 answers this with its refusal.
            # receive_handshake accepts no envelope in reply.
            payload["pubkey"] = self.handshake.pubkey

        # A handshake envelope is only expected as the reply to this frame.
        # The timed retry resends the frame but does not open the window:
        # else a peer that holds its envelope back past the retry could
        # replace a pre-shared key.
        if not retry:
            self._legacy_handshake_started = True
        self._emit(HiveMessage(HiveMessageType.HANDSHAKE, payload))

    def receive_handshake(self, envelope) -> bool:
        """Derive the legacy session key from the server's envelope.

        Returns False, with the key and ``handshake_event`` unchanged, when the
        envelope is refused or cannot be processed.
        """
        # A client that already holds a key (a pre-shared crypto_key) and never
        # sent its own HANDSHAKE did not ask for an envelope. Anyone who can
        # write on the socket before the handshake (the hub, or an active man
        # in the middle on ws://) could otherwise install a key of their own
        # choosing through a cleartext HELLO and HANDSHAKE.
        existing_key = self.hm.crypto_key
        has_key = isinstance(existing_key, (str, bytes)) and len(existing_key) > 0
        if has_key and not self._legacy_handshake_started:
            LOG.error("refusing a handshake envelope that would replace the existing "
                      "key: this client did not start a handshake")
            return False
        try:
            # No password handshake, a wrong password or an envelope of this
            # client. Refuse it here: the key must not depend on ``secret``
            # raising on an empty salt.
            if (self.pswd_handshake is None
                    or envelope[:16].lower() in _sent_ivs
                    or not self.pswd_handshake.receive_and_verify(envelope)):
                self._refuse_legacy_handshake(
                    "password verification failed. The server did not prove "
                    "that it knows the password of this client. Check the "
                    "host and port of this client, and that the server stores "
                    "the same password for its access key")
                return False
            new_key = self.pswd_handshake.secret
        except Exception as e:
            # a malformed envelope must not raise out of the receive path
            self._refuse_legacy_handshake(
                f"the envelope could not be processed: {type(e).__name__}")
            return False
        self.hm.crypto_key = new_key  # update to new crypto key
        # one envelope answers one HANDSHAKE: a later envelope on this
        # connection must not replace the key it just set
        self._legacy_handshake_started = False

        # now that communication is secure, send our Session data and other personal info
        sess = Session(self.hm.session_id)
        msg = HiveMessage(HiveMessageType.HELLO, {"pubkey": self.identity.public_key,
                                                  "session": sess.serialize(),
                                                  "site_id": self.site_id})
        self._hello = self._emit(msg)
        self.hm.handshake_event.set()
        return True

    def handle_handshake(self, message: HiveMessage):
        # the payload comes from an unauthenticated peer and can carry a
        # password verifier: log its keys and size, never its content
        payload = message.payload
        size = len(str(payload))
        keys = sorted(str(k)[:32] for k in payload)[:10] if isinstance(payload, dict) else []
        LOG.info(f"HANDSHAKE: {type(payload).__name__} keys={keys} chars={size}")
        assert message.msg_type == HiveMessageType.HANDSHAKE
        # a HANDSHAKE frame arriving after the Noise session is already
        # established is a stray retry/offer from the peer, not a new
        # negotiation - starting a fresh handshake here would restart a
        # live session and get the connection closed by the other side
        if self._noise_established:
            LOG.debug("ignoring HANDSHAKE frame, Noise session already established")
            return
        # protocol v3: server's Noise handshake message. Only a handshake
        # MESSAGE carries noise.msg; the server's OFFER carries
        # noise.patterns/noise.suites, and a transport may redeliver it (the
        # HTTP protocol queues per access key and re-sends HELLO + offer
        # whenever /connect finds no cached connection). Feeding a repeated
        # offer to receive_noise_handshake would abort the handshake as a
        # malformed envelope and discard the genuine reply behind it.
        noise = message.payload.get("noise")
        # An offer without Noise is ignored too: it must not start the legacy
        # handshake beside the Noise handshake.
        if self.noise_handshake is not None:
            if isinstance(noise, dict) and "msg" in noise:
                self.receive_noise_handshake(message.payload)
                return
            if "envelope" not in message.payload:
                LOG.debug("ignoring a HANDSHAKE offer received while the "
                          "Noise handshake is in flight")
                return
        if self.deriving_key and "envelope" not in message.payload:
            LOG.debug("ignoring a repeated HANDSHAKE offer received while the "
                      "key of the Noise handshake is derived")
            return
        # master is performing the handshake
        if "envelope" in message.payload:
            envelope = message.payload["envelope"]
            self.hm.json_encoding = message.payload.get("encoding") or SupportedEncodings.JSON_HEX
            self.hm.cipher = message.payload.get("cipher") or SupportedCiphers.AES_GCM
            if not self.receive_handshake(envelope):
                return
            LOG.debug(f"Encoding: {self.hm.json_encoding}")
            LOG.debug(f"Cipher: {self.hm.cipher}")
            LOG.debug(f"Key size: {len(self.pswd_handshake.secret) * 8}bit")

        # master is requesting handshake start
        else:
            # One connection has one legacy handshake. A request that arrives
            # after the key is set would start a second handshake, and the
            # envelope that answers it would replace the session key.
            hm = getattr(self, "hm", None)
            event = getattr(hm, "handshake_event", None)
            if event is not None and event.is_set() is True:
                LOG.error("refusing a HANDSHAKE request: this connection "
                          "already has a session key")
                return
            # required = message.payload.get("handshake")
            # if not required:
            #    self.hm.handshake_event.set()  # don't wait
            #    return

            encodings = message.payload.get("encodings") or [SupportedEncodings.JSON_HEX]
            ciphers = message.payload.get("ciphers") or [SupportedCiphers.AES_GCM]
            LOG.debug(f"Server supported encodings: {encodings}")
            LOG.debug(f"Server supported ciphers: {ciphers}")
            self.binarize = message.payload.get("binarize", False)

            # retained for the Noise prologue + handshake retries
            self._server_handshake_payload = dict(message.payload)

            # protocol v3 negotiation (HIVEMIND-WIRE-1 §2): both peers
            # v3-capable -> Noise handshake; otherwise the pin check below
            # comes before the legacy (v2) handshake
            if self._should_use_noise(self._server_handshake_payload):
                self._begin_noise_handshake(self._server_handshake_payload)
                return

            # before the password checks, which give another reason
            if self._pinned_server_key():
                self._refuse_server_without_noise()
                return

            # Legacy v2 path, reached only against a pre-v3 server; the
            # password handshake is the only one it completes. Kept for
            # one stable cycle after the v3 flag-day, then removed.
            if message.payload.get("password") and self.hm.password:
                if self._legacy_handshake_started:
                    LOG.error("ignoring a second offer: the handshake of this "
                              "connection already started")
                    return
                check_password(self.hm.password)
                try:
                    self.pswd_handshake = PasswordHandShake(
                        self.hm.password, min_bits=_pw_min_bits())
                except WeakPasswordError:
                    self._refuse_legacy_handshake(
                        "the password of this client is too weak for a server "
                        "with protocol 2. Set a longer random password for the "
                        "access key on the server, and the same one on this client")
                    return
                self._legacy_start_handshake(self._server_handshake_payload)

    def _is_source_trusted(self, message: HiveMessage) -> bool:
        """Check if the message originates from a trusted peer.

        Checks the message's source_peer against the HiveMapper's trust
        data (populated from ``NodeIdentity.trusted_keys`` via
        ``HiveMapper.mark_trusted_nodes``).  Also checks the identity's
        trusted keys directly against any public key in the route.

        Args:
            message: The HiveMessage to check.

        Returns:
            True if the source peer is trusted.
        """
        # check HiveMapper trust data first (fast path)
        if self.hive_mapper and message.source_peer:
            if self.hive_mapper.is_peer_trusted(message.source_peer):
                return True
        # fallback: check route for any known trusted public key
        if self.identity:
            for hop in message.route:
                source = hop.get("source", "")
                if self.hive_mapper:
                    node = self.hive_mapper.nodes.get(source)
                    if node and node.public_key and self.identity.is_trusted_key(node.public_key):
                        return True
        return False

    def _verified_origin(self, envelope: dict,
                         message_source: Optional[str] = None) -> Optional[str]:
        """Whether *envelope*'s signature verifies against a trusted key.

        CRYPTO-1 §5 requires the origin signature on an INTERCOM to verify.
        hivemind-core enforces this; this side generated the signature and
        never checked one, so knowing a node's public key — which is the
        addressing mechanism, published in every PING answer — was enough to
        forge a message to it. The trust store's own contract already says
        otherwise: "Only messages from peers whose public key is in this
        mapping will be accepted for bus injection."

        Being addressed to us is not evidence of origin: the sender chooses
        the address. Only the signature is.
        """
        signature = envelope.get("signature")
        ciphertext = envelope.get("ciphertext")
        if not signature or not ciphertext:
            LOG.warning("dropping INTERCOM with no origin signature")
            return None
        if not self.identity:
            return None
        try:
            raw_sig = pybase64.b64decode(signature)
            raw_ciphertext = pybase64.b64decode(ciphertext)
        except Exception:
            LOG.warning("dropping INTERCOM with an undecodable signature")
            return None
        # The master this node is attached to is an anchor by construction:
        # the connection authenticated to it and it announced this key in
        # HELLO. Without it, a default deployment — which has an empty
        # trusted_keys — could not receive mail from its own master, and
        # nothing in the library or the CLI populates that store.
        candidates = dict(self.identity.trusted_keys)
        if self.mpubkey:
            candidates.setdefault("__master__", self.mpubkey)

        # `source_peer` is deliberately NOT used to narrow this. Relays
        # rewrite it hop by hop, so on arrival it names the last relay rather
        # than the origin — binding to it rejects every relayed frame while
        # proving nothing. What the claim cannot do is mislead: the key that
        # actually verified is stamped into the delivered message's context
        # (see ``_deliver_verified`` / ``VERIFIED_SOURCE_PEER_KEY``), so a
        # consumer reading that field sees the authenticated origin, not the
        # asserted one.

        for pub in candidates.values():
            try:
                if verify_RSA(pub, raw_ciphertext, raw_sig):
                    return pub
            except Exception:
                continue
        LOG.warning("dropping INTERCOM whose signature matches no trusted key")
        return None

    def _deliver_verified(self, message: HiveMessage, verified_key: str) -> None:
        """Inject the payload, recording who actually signed it.

        The envelope binds no origin identity, so ``source_peer`` is whatever
        the sender wrote — one trusted peer can put another's label on a frame
        it signed itself. What actually reaches the consumer is not this
        outer INTERCOM object (it is discarded once unwrapped) but the inner
        BUS message's ``payload`` — a plain ``ovos_bus_client.Message`` handed
        to ``bus.emit``. Stamping ``source_peer`` here, on the object nobody
        reads, would be inert. The verified key is instead written into that
        inner message's context under ``VERIFIED_SOURCE_PEER_KEY``, a name
        chosen not to collide with ordinary bus context (``source``,
        ``destination``, session fields, ...), so a consumer that wants the
        authenticated origin has somewhere real to read it from.
        """
        message.update_source_peer(verified_key)
        self.handle_bus(message.payload, verified_source=verified_key)

    def handle_bus(self, message: HiveMessage, verified_source: Optional[str] = None):
        """Dispatch event to the agent protocol bus.

        Args:
            message: The BUS HiveMessage to inject.
            verified_source: The public key THIS node itself verified as the
                signer of this delivery, if any. Only ``_deliver_verified``
                (the INTERCOM path) passes this. Every other path into this
                method — plain master BUS, PROPAGATE-wrapped BUS — leaves it
                None, because nothing on those paths verifies a signature.

        ``handle_bus`` is the common sink for every bus-injection path, not
        just INTERCOM. ``VERIFIED_SOURCE_PEER_KEY`` in the outgoing context
        is only meaningful if it is impossible to forge, so it is handled
        here, once, for all callers: any inbound value is unconditionally
        stripped first, then set — if and only if ``verified_source`` was
        passed — from what THIS node verified this delivery. A sender that
        pre-sets the key on a plain BUS or PROPAGATE frame (paths with no
        signature check at all) must not be able to make it survive to the
        consumer.
        """
        assert message.msg_type == HiveMessageType.BUS
        assert isinstance(message.payload, MycroftMessage)
        LOG.info(f"BUS: {message.payload.msg_type}")
        # master wants to inject message into mycroft bus
        pload = message.payload

        # No inbound frame, on any path, may carry a pre-set verified-origin
        # claim - strip it unconditionally before possibly re-setting it below.
        pload.context.pop(VERIFIED_SOURCE_PEER_KEY, None)
        if verified_source is not None:
            pload.context[VERIFIED_SOURCE_PEER_KEY] = verified_source

        # update session sent from hivemind-core; a carrier without an id
        # is the default session, which an observed message never writes
        carrier = pload.context.get("session")
        if carrier is not None and not isinstance(carrier, dict):
            # OVOS-SESSION-1 §2.5: a malformed carrier is not passed on
            LOG.warning(f"dropping {pload.msg_type}: its session carrier "
                        f"is not an object")
            return
        sid = carrier.get("session_id") if carrier else None
        if isinstance(sid, str) and sid:
            sess = Session.from_message(pload)
            if sess.session_id == self.hm.session_id:
                sess.site_id = self.site_id  # do not allow overwriting site_id
            SessionManager.update(sess)

        # from this point on, it should be a native source and execute audio
        if "destination" in pload.context:
            pload.context["source"] = pload.context.pop("destination")
        self.internal_protocol.bus.emit(pload)

    def handle_broadcast(self, message: HiveMessage):
        """Handle a BROADCAST message received from the master.

        By definition all messages from masters are trusted

        Args:
            message: The BROADCAST HiveMessage.
        """
        LOG.info(f"BROADCAST: {message.payload}")
        if message.msg_type != HiveMessageType.BROADCAST:
            LOG.error(f"not a BROADCAST message, dropping: {message.msg_type}")
            return

        inner = getattr(message.payload, "msg_type", None)
        if inner == HiveMessageType.INTERCOM:
            self.handle_intercom(message.payload)
        elif inner == HiveMessageType.BUS:
            # if the message targets our site_id, send it to internal bus
            site = message.target_site_id
            if site and site == self.site_id:
                # always trusted, comes from a master, never from other satellite
                self.handle_bus(message.payload)
        else:
            # MSG-1 §3: a node MUST forward or ignore a payload type it does
            # not handle. It MUST NOT reject the connection, and it must not
            # crash the handler either. An assert here also disappeared under
            # "python -O".
            LOG.debug(f"ignoring BROADCAST with unhandled payload type: {inner}")

    def handle_propagate(self, message: HiveMessage):
        """Handle a PROPAGATE message (bidirectional flood).

        BUS payloads are only injected if the source peer is trusted
        (via ``NodeIdentity.trusted_keys``).  Untrusted BUS payloads
        are silently dropped to prevent cross-satellite injection.

        Args:
            message: The PROPAGATE HiveMessage.
        """
        LOG.info(f"PROPAGATE: {message.payload}")
        if message.msg_type != HiveMessageType.PROPAGATE:
            LOG.error(f"not a PROPAGATE message, dropping: {message.msg_type}")
            return

        inner = getattr(message.payload, "msg_type", None)
        if inner == HiveMessageType.INTERCOM:
            self.handle_intercom(message.payload)
        elif inner == HiveMessageType.PING:
            self.handle_ping(message.payload)
        elif inner == HiveMessageType.BUS:
            site = message.target_site_id
            if site and site == self.site_id:
                if self._is_source_trusted(message):
                    self.handle_bus(message.payload)
                else:
                    LOG.warning(f"Dropping untrusted PROPAGATE(BUS) from {message.source_peer}")
        else:
            # MSG-1 §3: a node MUST forward or ignore a payload type it does
            # not handle. It MUST NOT reject the connection, and it must not
            # crash the handler either. An assert here also disappeared under
            # "python -O".
            LOG.debug(f"ignoring PROPAGATE with unhandled payload type: {inner}")

    def handle_ping(self, message: HiveMessage):
        """Handle a received PROPAGATE(PING) using flood-based discovery.

        If this ``flood_id`` has not been seen before, builds and sends
        this node's own responsive PING (same ``flood_id``) upstream.

        Args:
            message: The outer PROPAGATE HiveMessage whose inner payload is a PING.
        """
        assert message.msg_type == HiveMessageType.PING
        ping_payload = message.payload if isinstance(message.payload, dict) else {}

        flood_id = ping_payload.get("flood_id", "")

        # Lazy init for tests / callers that don't set hive_mapper
        if self.hive_mapper is None:
            self.hive_mapper = HiveMapper()

        # Flood-loop prevention — delegated to HiveMapper
        if self.hive_mapper.check_flood_id(flood_id):
            return

        # Build our own responsive PING with the same flood_id.
        #
        # Two fields, two jobs. ``peer`` is the connection-level label the
        # upstream master already knows this connection by, and is what the
        # HiveMapper keys its node table on. ``public_key`` is the node's
        # stable identity — it survives reconnects and is how the mesh
        # addresses a node end-to-end (INTERCOM ``target_public_key``, and
        # the loop-detection ``_node_id`` in hivemind-core). Every
        # responsive PING carries both, on this side and on the listener
        # side, so a consumer can always tell two nodes apart without
        # relying on the per-connection label.
        peer = f"{self.identity.name or 'satellite'}::{self.hm.session_id}"
        # announce lang from active session if available
        sess = SessionManager.get_default_session()
        lang = getattr(sess, "lang", None) if sess else None

        own_ping_payload = {
            "flood_id": flood_id,
            "peer": peer,
            "site_id": self.site_id,
            "timestamp": time.time(),
            "public_key": self.identity.public_key,
            "lang": lang,
        }
        own_ping_inner = HiveMessage(HiveMessageType.PING, own_ping_payload)
        own_ping_outer = HiveMessage(HiveMessageType.PROPAGATE, payload=own_ping_inner)

        LOG.debug(f"Sending responsive PING for flood_id={flood_id}")
        self._emit(own_ping_outer)

    @staticmethod
    def _is_stream_end(message: HiveMessage) -> bool:
        """True if this QUERY/CASCADE response is the end-of-stream control
        message (a wrapped BUS payload of type ``QUERY_STREAM_END``)."""
        inner = message.payload
        return (inner.msg_type == HiveMessageType.BUS
                and getattr(inner.payload, "msg_type", "") == QUERY_STREAM_END)

    @staticmethod
    def _is_send_request(message: HiveMessage) -> bool:
        """True if this QUERY/CASCADE response wraps one of ``SEND_REQUESTS``."""
        inner = message.payload
        return (inner.msg_type == HiveMessageType.BUS
                and inner.payload.msg_type in SEND_REQUESTS)

    def arm_query_timeout(self) -> None:
        """Start the originator's liveness bound for a QUERY just sent upstream.

        HIVEMIND-NODE-1 §5.5 requires the originator to carry this bound
        itself; intermediate declines are silent, so nothing else can tell it
        the query was lost.
        """
        if self.query_timeout <= 0:
            return
        if self.query_liveness is None:
            self.query_liveness = QueryLivenessTimer(self.query_timeout,
                                                     self.handle_query_timeout)
        self.query_liveness.arm()

    def handle_query_timeout(self, query_id: str) -> None:
        """Report a query that produced nothing within ``query_timeout``.

        The failure is announced with the same ``hive.query.timeout`` payload
        a top-of-chain node would have sent (HIVEMIND-AGENT-1 §5), so a
        consumer has one code path for "nobody answered" whether the mesh
        said so or the wait simply ran out.
        """
        LOG.warning(f"no QUERY response within {self.query_timeout}s, "
                    f"treating the query as failed: query_id={query_id}")
        self.internal_protocol.bus.emit(
            Message("hive.query.timeout",
                    {"query_id": query_id, "error": "no_answer"}))

    def handle_query(self, message: HiveMessage):
        """Handle a QUERY message received from the master.

        By definition all responses from masters are trusted

        Args:
            message: The QUERY HiveMessage.
        """
        LOG.info(f"QUERY: {message.payload}")
        assert message.msg_type == HiveMessageType.QUERY
        query_id = (message.metadata or {}).get("query_id", "")
        if self._is_stream_end(message):
            LOG.debug(f"QUERY stream complete: {query_id}")
            if self.query_liveness is not None:
                self.query_liveness.cancel()
            return
        if self._is_send_request(message):
            LOG.warning(f"dropping a QUERY answer of type {message.payload.payload.msg_type}")
            return
        inner = message.payload.msg_type
        if inner not in (HiveMessageType.BUS, HiveMessageType.INTERCOM):
            LOG.warning(f"dropping a QUERY with a payload of type {inner}")
            return
        if inner == HiveMessageType.INTERCOM:
            # using INTERCOM allows end2end privacy, nodes along the chain can't read responses
            self.handle_intercom(message.payload)
        elif message.payload.msg_type == HiveMessageType.BUS:
            if self.query_liveness is not None:
                if message.payload.payload.msg_type == "hive.query.timeout":
                    self.query_liveness.cancel()
                else:
                    # a chunk arrived, so the answer is still being produced
                    self.query_liveness.arm(query_id)
            # each streamed chunk wraps an inner BUS speak; emit that, not the wrapper
            self.handle_bus(message.payload)

    @staticmethod
    def _cascade_id(message: HiveMessage) -> str:
        return str((message.metadata or {}).get("query_id") or "")

    def handle_cascade(self, message: HiveMessage):
        """Handle a CASCADE response received from the master.

        Unlike QUERY we may receive untrusted responses from all across the hive

        The master also forwards the CASCADE requests of its other clients.
        A satellite does not answer them, and their payload never reaches the
        bus: any client can write it. ``is_response`` separates the two
        (HIVEMIND-MSG-1 §5.2).

        Responses are buffered in a ``CascadeAggregator``. After
        ``cascade_timeout`` seconds the ``cascade_select_callback``
        picks the best response, and all the messages of its responder are
        emitted on the internal bus. Each ``query_id`` has its own aggregator.
        An answer that wraps one of ``SEND_REQUESTS`` is dropped.

        Args:
            message: The CASCADE HiveMessage.
        """
        LOG.info(f"CASCADE: {message.payload}")
        assert message.msg_type == HiveMessageType.CASCADE
        if not (message.metadata or {}).get("is_response"):
            LOG.debug("ignoring a CASCADE request")
            return
        if self._is_stream_end(message):
            # a responder finished streaming; not an answer to aggregate
            query_id = self._cascade_id(message)
            aggregator = self._cascades.get(query_id)
            LOG.debug(f"CASCADE stream complete from a responder: {query_id}")
            if aggregator is not None:
                aggregator.end_stream(message)
            return
        if self._is_send_request(message):
            LOG.warning(f"dropping a CASCADE answer of type {message.payload.payload.msg_type}")
            return
        inner = message.payload.msg_type
        if inner != HiveMessageType.BUS:
            LOG.warning(f"dropping a CASCADE with a payload of type {inner}")
            return

        # using INTERCOM allows end2end privacy, nodes along the chain can't read responses
        query_id = self._cascade_id(message)
        aggregator = self._cascades.get(query_id)
        # responses with no query_id cannot be told apart, so the first one
        # after a selection starts a new gathering
        if aggregator is None or (not query_id and aggregator._resolved):
            while len(self._cascades) >= self.MAX_CASCADES:
                self._cascades.pop(next(iter(self._cascades))).cancel()
            select_cb = self.cascade_select_callback or random.choice
            expected = len(self.hive_mapper.nodes) if self.hive_mapper else None
            aggregator = self._cascades[query_id] = CascadeAggregator(
                timeout=self.cascade_timeout,
                select_callback=select_cb,
                emit_callback=lambda m: self.handle_bus(m.payload),
                expected_responses=expected,
            )
        self.cascade_aggregator = aggregator
        aggregator.add_response(message)

    def handle_intercom(self, message: HiveMessage):
        """Handle an INTERCOM (end-to-end encrypted) message.

        Decrypts the payload if it contains a ciphertext envelope,
        then injects the inner BUS message only if:
        - The message is explicitly targeted at us (target_public_key matches), OR
        - The source peer is in the trusted keys list.

        Untrusted, non-targeted INTERCOM messages are silently dropped.

        Args:
            message: The INTERCOM HiveMessage.
        """
        LOG.info(f"INTERCOM: {message.payload}")
        assert message.msg_type == HiveMessageType.INTERCOM
        # NOT "assert message.payload.msg_type == BUS" here. The payload of an
        # encrypted INTERCOM is the encryption envelope — a plain dict with no
        # msg_type — and that is the normal case, the one INTERCOM exists for.
        # Asserting the decrypted shape before decrypting raised
        # AttributeError: 'dict' object has no attribute 'msg_type' and killed
        # the handler on every encrypted frame. The inner type is checked below,
        # after decryption, where the value actually exists. An assert would be
        # the wrong tool anyway: it disappears under `python -O`.

        k = message.target_public_key
        if k and k != self.identity.public_key:
            # explicitly targeted at someone else — not for us
            return False

        pload = message.payload
        envelope = pload if isinstance(pload, dict) else {}
        if isinstance(pload, dict) and "encrypted_key" in pload:
            # hybrid encryption envelope (AES key RSA-encrypted)
            try:
                private_key = load_RSA_key(self.identity.private_key)
                decrypted = hybrid_decrypt(private_key, pload).decode("utf-8")
                message._payload = HiveMessage.deserialize(decrypted)
            except Exception:
                if k:
                    LOG.error("failed to decrypt INTERCOM message!")
                else:
                    LOG.debug("failed to decrypt INTERCOM, not for us")
                return False

        decrypted = message.payload
        reason = shape_error(decrypted) if isinstance(decrypted, HiveMessage) else None
        if reason:
            LOG.warning(f"dropping a decrypted INTERCOM message: {reason}")
            return False

        # the check the premature assert was trying to make, now that the
        # value exists: after decryption the inner payload must be a BUS
        # envelope, because injecting anything else onto the internal bus is
        # not something this handler knows how to do.
        inner = getattr(message.payload, "msg_type", None)
        if inner != HiveMessageType.BUS:
            LOG.warning(f"dropping INTERCOM whose inner payload is {inner}, "
                        f"expected {HiveMessageType.BUS}")
            return False

        # Deliver the DECRYPTED inner BUS envelope, not the outer INTERCOM.
        # handle_bus asserts its argument is a BUS message, so passing the
        # outer frame raised AssertionError from inside the handler — after a
        # successful decrypt, on exactly the messages that were meant to work.
        # Addressed to us, and the origin signature verifies against a key we
        # trust. Both halves are required: the address is chosen by the sender.
        verified = self._verified_origin(envelope, message.source_peer)
        if k and k == self.identity.public_key and verified:
            self._deliver_verified(message, verified)
            return True

        # not targeted — only inject if source is trusted
        if self._is_source_trusted(message) and verified:
            self._deliver_verified(message, verified)
            return True

        LOG.warning(f"Dropping untrusted INTERCOM from {message.source_peer}")
        return False
