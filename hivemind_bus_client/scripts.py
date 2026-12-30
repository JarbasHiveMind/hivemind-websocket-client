import json
import logging
import shlex
import socket
import ssl
import time
import uuid
from threading import Event, Thread

import click
from ovos_bus_client import Message
from ovos_utils.log import LOG
from ovos_utils.fakebus import FakeBus
from hivemind_bus_client.hive_map import HiveMapper
from hivemind_bus_client.noise import clear_cached_psks
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.exceptions import (IdentityFileCorrupted, InvalidPassword,
                                            SharedIdentityRefused)
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.util import check_password
from json_database import JsonConfigXDG
from ovos_utils.xdg_utils import xdg_config_home
from websocket import ABNF, WebSocketException
LOG.set_level("ERROR")


#: The application that owns the identity when the user names none and has no
#: shared identity file
DEFAULT_APP = "hivemind-client"


class _Commands(click.Group):
    """Ends each command with a short error for a fault that the user can repair.

    The library logs the same faults as errors, some with a traceback, so the
    log is off while a command runs.
    """

    def invoke(self, ctx):
        websocket_log = logging.getLogger("websocket")
        levels = LOG.level, websocket_log.level
        LOG.set_level("CRITICAL")
        websocket_log.setLevel(logging.CRITICAL)
        try:
            return super().invoke(ctx)
        except (SharedIdentityRefused, IdentityFileCorrupted) as error:
            raise click.ClickException(str(error)) from None
        except ConnectionRefusedError as error:
            raise click.ClickException(_refusal(str(error))) from None
        except InvalidPassword as error:
            command = "hivemind-client"
            if ctx.params["app"]:
                command += f" --app {shlex.quote(ctx.params['app'])}"
            elif ctx.params["shared"]:
                command += " --shared"
            raise click.ClickException(
                f"{error}. To replace the stored password, use "
                f"\"{command} set-identity --password\".") from None
        finally:
            LOG.set_level(levels[0])
            websocket_log.setLevel(levels[1])


@click.group(cls=_Commands)
@click.option("--app", help="application name: use the identity in "
                            "~/.config/hivemind/<app>/ instead of the shared "
                            "~/.config/hivemind/_identity.json",
              type=str, default=None)
@click.option("--shared", is_flag=True, default=False,
              help="use the shared ~/.config/hivemind/_identity.json, and "
                   "create it if it does not exist. Sharing one identity "
                   "across applications is a provisioning choice a deployer "
                   "makes explicitly (HIVEMIND-CRYPTO-1 §2); without this "
                   "flag and without --app, an existing shared file is read "
                   "but a new one is never created")
def hmclient_cmds(app, shared):
    pass


def _node_identity(shared_fallback: bool = True) -> NodeIdentity:
    """The identity of the application named by the group's --app option.

    ``shared_fallback=False`` is for a write: with ``--app`` it must land in
    that application's own file, never in the shared one.
    """
    ctx = click.get_current_context(silent=True)
    params = ctx.find_root().params if ctx else {}
    app = params.get("app")
    if app:
        try:
            return NodeIdentity(app_name=app, shared_fallback=shared_fallback)
        except ValueError as error:  # not a name of an application
            raise click.ClickException(str(error)) from None
    if params.get("shared"):
        # the deployer asked for the shared file by name, which is the
        # explicit provisioning choice HIVEMIND-CRYPTO-1 §2 allows. Passing
        # the path as identity_file takes the no-app_name branch out of the
        # way, so this is the one route that may create it.
        return NodeIdentity(identity_file=JsonConfigXDG(
            "_identity", subfolder="hivemind",
            xdg_folder=str(xdg_config_home())))
    # no --app and no --shared: reads an existing shared file, and refuses to
    # create one. save() raises with the fix in the message.
    identity = NodeIdentity()
    if shared_fallback and identity.refuses_to_create_shared:
        return NodeIdentity(app_name=DEFAULT_APP)
    return identity


@hmclient_cmds.command(help="persist node identity / credentials", name="set-identity")
@click.option("--key", help="HiveMind access key", type=str, default="")
@click.option("--password", help="HiveMind password", type=str, default="")
@click.option("--host", help="default host for hivemind-core", type=str, default="")
@click.option("--port", help="default port for hivemind-core", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context", type=str, default="")
def identity_set(key: str, password: str, host: str, port: int, siteid: str):
    if not key and not password and not siteid and not host and not port:
        raise click.ClickException("please set at least one of key/password/siteid/host/port")
    identity = _node_identity(shared_fallback=False)
    if password:
        check_password(password)
    _keep_shared_credentials(identity, key)
    check_password(password or identity.password)
    if password and password != identity.password:
        # every cached Noise PSK was derived from the old password
        clear_cached_psks(identity.noise_key)
    identity.password = password or identity.password
    identity.access_key = key or identity.access_key
    identity.site_id = siteid or identity.site_id
    identity.default_port = port or identity.default_port or 5678
    # a fresh identity has no master yet: with no --host there is nothing
    # to normalise or store, and the connecting commands ask for --host
    host = host or identity.default_master
    if host:
        if not host.startswith("ws://") and not host.startswith("wss://"):
            host = "ws://" + host
        identity.default_master = host
    if not identity.public_key:
        identity.create_keys()
        print("PUBKEY:", identity.public_key)
    identity.save()
    print(f"identity saved: {identity.IDENTITY_FILE.path}")


#: seconds that a server has to answer a TLS handshake
TLS_TIMEOUT = 10


def _check_tls(host: str, port: int) -> None:
    """Fail when the server at a ``wss://`` address does not speak TLS.

    A server with no TLS waits for the end of an HTTP request and never
    answers, so without this check the connection attempt has no end.
    """
    if not host.startswith("wss://"):
        return
    address = (host.removeprefix("wss://").strip("/[]"), port)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        sock = socket.create_connection(address, timeout=TLS_TIMEOUT)
    except OSError:
        return  # no server yet: the client tries again by itself
    with sock:
        try:
            context.wrap_socket(sock, server_hostname=address[0]).close()
        except OSError as error:
            raise click.ClickException(
                f"no TLS connection to {host}:{port} ({error}). If the server "
                f"has no TLS, use ws:// in place of wss://.") from None


#: seconds that a server has to answer a ping
PING_TIMEOUT = 10

#: seconds for a close that comes after the answers to the pings
CLOSE_TIME = 0.5

#: a close with this reason: another identity used the access key first
CLIENT_KEY_REFUSED = "contradicts the pinned key"


class _Client(HiveMessageBusClient):
    """A client that knows why a connection ended.

    It stops when the server refuses it a second time and took nothing from it
    in between. The reason can change from one refusal to the next: a server
    can replace it with "invalid message", and the KKpsk0 and XXpsk2
    handshakes fail with different reasons.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # of the last connection
        self.close_code = None
        self.close_reason = ""
        self.refused = False
        # of the closes with 1008, until the server answers
        self._refusals = 0
        self._refusal_reasons = []
        self._pong = None
        self._answer = Event()
        self._closed = Event()

    def on_open(self, *args):
        self._closed.clear()
        super().on_open(*args)

    def create_client(self):
        client = super().create_client()
        client.on_pong = self._on_pong
        return client

    def _on_pong(self, _, data):
        if data == self._pong:
            self._answer.set()

    def on_close(self, *args):
        code, reason = args[1:3] if len(args) > 2 else (None, None)
        self.close_code = code
        self.close_reason = reason or ""
        if code == self.AUTH_REJECTED_CLOSE_CODE:
            self._refusals += 1
            if reason and reason not in self._refusal_reasons:
                self._refusal_reasons.append(reason)
            self.refused = (self._refusals > 1
                            or CLIENT_KEY_REFUSED in self.close_reason)
        super().on_close(*args)
        if code == self.AUTH_REJECTED_CLOSE_CODE and self._refusal_reasons:
            reasons = "; ".join(self._refusal_reasons)
            if self._auth_rejected:  # the library keeps the last reason only
                self._auth_rejected = reasons
            elif self.refused:
                self.latch_refusal(reasons)
        elif self.refused and not self._auth_rejected:
            self.latch_refusal("the server gave no reason")
        self._closed.set()
        self._answer.set()

    def _session_accepted(self) -> bool:
        # on_close counts the refusals of a session without an answer
        return self.handshake_event.is_set()

    def _record_refusal(self, reason: str) -> None:
        """End the command: only a satellite waits until the cause is repaired."""
        super()._record_refusal(reason)
        self.close()

    def server_answers(self) -> bool:
        """True when the server took all that this client sent until now.

        The client reports a session before the server checks its Noise key
        (#364), and the server sends nothing when it accepts the key.

        hivemind-websocket-protocol reads one frame after the other, so the
        close of a refused client can come after the answer to one ping, but
        not after the answer to a second one. Another server can answer pings
        while it reads a message, so CLOSE_TIME comes on top.
        """
        for _ in range(2):
            self._answer.clear()
            self._pong = uuid.uuid4().bytes
            try:
                self.client.send(self._pong, ABNF.OPCODE_PING)
            except (WebSocketException, OSError):
                self._closed.wait(1)  # for the reason
                return False
            if not self._answer.wait(PING_TIMEOUT) or self._closed.is_set():
                return False
        if self._closed.wait(CLOSE_TIME):
            return False
        self._refusals = 0
        self._refusal_reasons = []
        return True


def _lost(reason: str) -> str:
    """One line for a connection that ended."""
    if reason:
        # repr() keeps control characters of the server away from the terminal
        return (f"HiveMind closed the connection: {reason!r}. The client tries "
                f"to connect again.")
    return "connection to HiveMind lost, the client tries to connect again."


def _refusal(reason: str) -> str:
    """One error line for a server that refused this client."""
    reason = reason.removeprefix("HiveMind refused this identity: ")
    line = f"HiveMind refused this identity: {reason}"
    if "forget-server" in reason:
        return line
    if CLIENT_KEY_REFUSED in reason:
        line += (". The server accepts only the identity that used this "
                 "access key first. ")
    else:
        line += ". Check the access key and the password."
        if "invalid api key" in reason or "the password is wrong" in reason:
            return line
        line += (" If another application uses this access key, the server "
                 "accepts only that application. ")
    line += ("Use a new access key for this application, or run "
             "'hivemind-core reset-noise-pin <client id>' on the server.")
    if "too many failed handshakes" in reason:
        line += (" Then wait 60 seconds (the default of the server) before "
                 "you try again.")
    return line


def _connected_node(key: str, password: str, host: str, port: int,
                    siteid: str) -> tuple[_Client, str]:
    """A client that the server accepted, and its site.

    Each argument that is empty comes from the identity of the --app option.
    While there is no server, this waits.
    """
    identity = _node_identity()
    password = password or identity.password
    key = key or identity.access_key
    host = host or identity.default_master
    siteid = siteid or identity.site_id or "unknown"
    port = port or identity.default_port or 5678
    if not key or not password or not host:
        raise click.ClickException(
            "NodeIdentity not set, please pass key/password/host or "
            "call 'hivemind-client set-identity'")
    if not host.startswith("ws://") and not host.startswith("wss://"):
        host = "ws://" + host

    node = _Client(key, host=host, port=port, password=password,
                   identity=identity)
    _check_tls(host, port)
    shown = set()

    def show(line: str):
        if line not in shown:
            shown.add(line)
            click.echo(line, err=True)

    def show_close():
        # 1008 ends an attempt with a wrong password too, and the client stops
        # at the second one
        if node.close_reason and node.close_code != node.AUTH_REJECTED_CLOSE_CODE:
            show(_lost(node.close_reason))

    node.emitter.on("close", show_close)
    node.emitter.on("error", lambda error: show(f"connection error: {error}"))
    try:
        # the waits are bounded, because only a bounded wait reports a wrong
        # password
        try:
            node.connect(FakeBus(), site_id=siteid, handshake_max_retries=1)
        except RuntimeError:
            show(f"no connection to {host}:{port} yet, the client continues "
                 f"to try. Press Ctrl+C to stop.")
        while True:
            try:
                node.wait_for_handshake(max_retries=1)
            except RuntimeError:
                continue
            if node.server_answers():
                node.emitter.remove_listener("close", show_close)
                return node, siteid
    except BaseException:
        node.close()
        raise


def _json_object(ctx, param, value: str) -> dict:
    """The value of --payload."""
    try:
        data = json.loads(value)
    except ValueError as error:
        raise click.BadParameter(f"not JSON: {error}") from None
    if not isinstance(data, dict):
        raise click.BadParameter("not a JSON object")
    return data


def _deliver(node: _Client, message: Message | HiveMessage) -> None:
    """Send one message, and end the command.

    Raises:
        ClickException: the server did not take the message.
    """
    denials = []
    node.on_mycroft("hive.policy.denied", denials.append)
    try:
        node.emit(message)
        taken = node.server_answers()
    finally:
        node.close()
    if denials:
        raise click.ClickException(_denial(denials[0].data))
    if not taken:
        if node.refused:
            raise click.ClickException(_refusal(node._auth_rejected))
        raise click.ClickException("HiveMind did not confirm the message: " + (
            repr(node.close_reason) if node.close_reason else "no answer"))


def _denial(data: dict) -> str:
    """One line for a message that the server did not accept."""
    # repr() keeps control characters of the server away from the terminal
    line = f"HiveMind denied {data['denied_type']!r}: "
    if data["code"] == "acl_disallowed_type":
        return line + ("to allow it, run this on the server: hivemind-core "
                       f"allow-msg {shlex.quote(data['denied_type'])} <client id>")
    return line + (data["reason"] or data["code"])


@hmclient_cmds.command(help="simple cli interface to inject utterances and print speech", name="terminal")
@click.option("--key", help="HiveMind access key (default read from identity file)", type=str, default="")
@click.option("--password", help="HiveMind password (default read from identity file)", type=str, default="")
@click.option("--host", help="HiveMind host (default read from identity file)", type=str, default="")
@click.option("--port", help="HiveMind port number (default: 5678)", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context  (default read from identity file)", type=str, default="")
def terminal(key: str, password: str, host: str, port: int, siteid: str):
    node, siteid = _connected_node(key, password, host, port, siteid)
    print("== connected to HiveMind")
    denied = set()
    lost = Event()
    shown_loss = None

    def handle_speak(message: Message):
        utt = message.data["utterance"]
        print("> ", utt)

    def handle_denied(message: Message):
        denial = message.data["denied_type"], message.data["code"]
        if denial not in denied:
            denied.add(denial)
            print(_denial(message.data))

    def handle_close():
        nonlocal shown_loss
        line = _lost(node.close_reason)
        if (line != shown_loss and not node.stopping
                and not (node.refused or node._auth_rejected)):
            shown_loss = line
            print(line)
        lost.set()

    def tell_reconnects():
        nonlocal shown_loss
        while not node.stopping:
            if (lost.wait(1) and node.handshake_event.wait(1)
                    and node.server_answers()):
                lost.clear()
                shown_loss = None
                print("== connected to HiveMind again")

    node.on_mycroft("speak", handle_speak)
    node.on_mycroft("hive.policy.denied", handle_denied)
    node.emitter.on("close", handle_close)

    node.emitter.on("auth_rejected", lambda reason: print(
        f"{_refusal(reason)} Press Enter to stop."))
    Thread(target=tell_reconnects, daemon=True).start()

    try:
        while True:
            utt = input("Utterance:")
            try:
                node.emit_mycroft(
                    Message("recognizer_loop:utterance",
                            {"utterances": [utt]},
                            {"destination": "skills"})
                )
            except (RuntimeError, ValueError):
                if node._auth_rejected:
                    raise click.ClickException(
                        _refusal(node._auth_rejected)) from None
                print("not sent: there is no connection to HiveMind. Ask "
                      "again after the line '== connected to HiveMind again'.")
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        node.close()


@hmclient_cmds.command(help="send a single mycroft message",
                       name="send-mycroft")
@click.option("--key", help="HiveMind access key (default read from identity file)", type=str, default="")
@click.option("--password", help="HiveMind password (default read from identity file)", type=str, default="")
@click.option("--host", help="HiveMind host (default read from identity file)", type=str, default="")
@click.option("--port", help="HiveMind port number (default: 5678)", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context  (default read from identity file)", type=str, default="")
@click.option("--msg", help="ovos message type to inject", type=str, required=True)
@click.option("--payload", help="ovos message.data json", type=str, required=True,
              callback=_json_object)
def send_mycroft(key: str, password: str, host: str, port: int, siteid: str, msg: str, payload: dict):
    node, siteid = _connected_node(key, password, host, port, siteid)
    print("== connected to HiveMind")

    _deliver(node, Message(msg, payload))


@hmclient_cmds.command(help="escalate a single mycroft message",
                       name="escalate")
@click.option("--key", help="HiveMind access key (default read from identity file)", type=str, default="")
@click.option("--password", help="HiveMind password (default read from identity file)", type=str, default="")
@click.option("--host", help="HiveMind host (default read from identity file)", type=str, default="")
@click.option("--port", help="HiveMind port number (default: 5678)", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context  (default read from identity file)", type=str, default="")
@click.option("--msg", help="ovos message type to inject", type=str, required=True)
@click.option("--payload", help="ovos message.data json", type=str, required=True,
              callback=_json_object)
def escalate(key: str, password: str, host: str, port: int, siteid: str, msg: str, payload: dict):
    node, siteid = _connected_node(key, password, host, port, siteid)
    print("== connected to HiveMind")

    # HIVEMIND-MSG-1 §4: an ESCALATE payload "is itself a HiveMessage (a
    # nested envelope) whose msg_type is typically BUS". A Layer-1 Message
    # passed straight in becomes {"type", "data", "context"} with no
    # msg_type, which is NOT an envelope: the far end raises TypeError the
    # moment it reads .payload, and the sender is told nothing.
    # target_site_id on the OUTER envelope, and it is not decoration.
    # HIVEMIND-MSG-1 §5: "When target_site_id is not set, or is empty, on a
    # BROADCAST, a PROPAGATE, or an ESCALATE, no site identifier is equal to
    # it. A node MUST NOT deliver the inner BUS message of that envelope to
    # its Layer-1 bus." The key is read from the outer envelope, so without
    # it the frame travels the mesh and nothing may deliver it. --siteid was
    # reaching node.connect, which declares THIS node's own site, and never
    # the message.
    hm = HiveMessage(HiveMessageType.ESCALATE,
                     HiveMessage(HiveMessageType.BUS,
                                 Message(msg, payload)),
                     target_site_id=siteid)
    _deliver(node, hm)


@hmclient_cmds.command(help="propagate a single mycroft message",
                       name="propagate")
@click.option("--key", help="HiveMind access key (default read from identity file)", type=str, default="")
@click.option("--password", help="HiveMind password (default read from identity file)", type=str, default="")
@click.option("--host", help="HiveMind host (default read from identity file)", type=str, default="")
@click.option("--port", help="HiveMind port number (default: 5678)", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context  (default read from identity file)", type=str, default="")
@click.option("--msg", help="ovos message type to inject", type=str, required=True)
@click.option("--payload", help="ovos message.data json", type=str, required=True,
              callback=_json_object)
def propagate(key: str, password: str, host: str, port: int, siteid: str, msg: str, payload: dict):
    node, siteid = _connected_node(key, password, host, port, siteid)
    print("== connected to HiveMind")

    # §4 again: the payload of a PROPAGATE is a nested envelope, not the
    # Layer-1 message itself. See the note on `escalate`.
    # §5 again: unset means no node may deliver the inner BUS. See the note
    # on `escalate`.
    hm = HiveMessage(HiveMessageType.PROPAGATE,
                     HiveMessage(HiveMessageType.BUS,
                                 Message(msg, payload)),
                     target_site_id=siteid)
    _deliver(node, hm)


@hmclient_cmds.command(help="test if Identity file can connect to HiveMind",
                       name="test-identity")
@click.option("--timeout", help="seconds to wait before giving up", type=float, default=30.0)
def test_identity(timeout: float):
    identity = _node_identity()
    try:
        node = _Client(identity=identity)
    except RuntimeError as error:  # a credential is missing
        raise click.ClickException(str(error)) from None
    _check_tls(node._host, node._port)

    # Bounded on purpose. connect() defaults to retrying the handshake
    # forever, so a refused identity used to hang here indefinitely while the
    # reconnect loop printed raw close frames - which reads as "the tool
    # froze" rather than "your key is wrong".
    retries = max(1, int(timeout // 5))
    deadline = time.monotonic() + timeout
    connected = False
    refusal = None
    try:
        node.connect(FakeBus(), handshake_max_retries=retries)
        connected = node.server_answers()
        # one refusal does not always name the cause, so wait for the second
        while not connected and time.monotonic() < deadline:
            try:
                node.wait_for_handshake(max_retries=1)
            except RuntimeError:
                continue
            connected = node.server_answers()
    except ConnectionRefusedError as error:
        connected = False
        refusal = str(error)
    except RuntimeError:
        connected = False
    finally:
        node.close()

    if connected and not node._auth_rejected:
        print("== Identity successfully connected to HiveMind!")
        return

    reason = refusal or node._auth_rejected or "; ".join(node._refusal_reasons)
    if reason:
        reason = reason.removeprefix("HiveMind refused this identity: ")
        if "invalid api key" not in reason and "the password is wrong" not in reason:
            raise click.ClickException(_refusal(reason))
        raise click.ClickException(
            f"HiveMind refused this identity: {reason}\n"
            f"Check the access key and password with 'hivemind-client "
            f"set-identity', and confirm the client is registered on the "
            f"server with 'hivemind-core list-clients'."
        )
    if node.close_reason:
        raise click.ClickException(
            f"HiveMind closed the connection: {node.close_reason!r}")
    raise click.ClickException(
        f"could not reach HiveMind within {timeout:g}s. Check the host and "
        f"port in the identity file, and that hivemind-core is listening."
    )


@hmclient_cmds.command(help="forget the pinned encryption key of a hivemind-core",
                       name="forget-server")
@click.option("--host", help="host of the hivemind-core (default read from identity file)", type=str, default="")
@click.option("--port", help="port of the hivemind-core (default read from identity file)", type=int, required=False)
@click.option("--pinned-key", type=str, default=None,
              help="forget the pin with this key that is stored under a server "
                   "node_id, not under host:port")
def forget_server(host: str, port: int, pinned_key: str):
    """Drop the pinned Noise key of a master.

    A master is pinned the first time it is seen and every later
    connection checks that the key did not change. Reinstalling the master
    or restoring it from a backup gives it a new key, so the satellite
    stops connecting. Forget the old key here, then connect again to trust
    the new one.
    """
    if pinned_key is not None:
        pinned_key = pinned_key.strip()
        if not pinned_key:
            raise click.UsageError("--pinned-key needs the key of the pin to forget")
        if host or port:
            raise click.UsageError("use --pinned-key without --host and --port")
    identity = _node_identity()
    host = host or identity.default_master or ""
    host = host.replace("ws://", "").replace("wss://", "")
    port = port or identity.default_port or 5678
    pin_id = f"{host}:{port}"
    if not host and not pinned_key:
        raise click.ClickException("please set --host, no default master in the identity file")
    if identity.uses_shared_fallback:
        # the pin lives in the shared file until this application has its own
        print(f"{identity.app_name} has no identity file of its own: this pin is "
              f"in the shared {identity.IDENTITY_FILE.path}, checked by every "
              f"application on this box")

    # only the holder of the private key can be pinned under it, so a node_id
    # pin with the same key is a pin of the same server
    key = pinned_key or identity.get_pinned_noise_key(pin_id)
    same_server = [node_id for node_id, pinned in identity.node_id_pins.items()
                   if pinned == key and (pinned_key or node_id != pin_id)]
    for node_id in same_server:
        identity.forget_noise_key(node_id)

    if pinned_key:
        if same_server:
            print(f"forgot pinned key {key}, stored under the server node_id")
            print("the next connection of the HTTP client will trust and pin the "
                  "key it sees, and so will the async client if it has no "
                  "host:port pin")
        else:
            print(f"no pin under a server node_id has the key {key}")
    elif identity.forget_noise_key(pin_id):
        print(f"forgot pinned key for {pin_id}")
        if same_server:
            print("forgot the same key under the server node_id, where the HTTP "
                  "client pins it")
        if identity.node_id_pins:
            print("the next connection of the sync client will trust and pin the "
                  "key it sees. If a pin below belongs to this server, the async "
                  "client and the HTTP client accept only its key")
        else:
            print("the next connection will trust and pin the key it sees")
    else:
        print(f"no pinned key for {pin_id}")
        known = ", ".join(pin for pin in identity.pinned_noise_keys
                          if pin not in identity.node_id_pins) or "none"
        print(f"pinned servers: {known}")

    if identity.node_id_pins:
        print("these pins are stored under a server node_id, which does not tell "
              "the address. To forget one, name its key:")
        for node_id, pinned in identity.node_id_pins.items():
            # the server chooses its node_id: repr() keeps control characters
            # away from the terminal
            print(f"  --pinned-key {pinned}  (node_id: {node_id!r})")


def _keep_shared_credentials(identity: NodeIdentity, key: str = "") -> None:
    """Copy the shared credentials to an application that reads them.

    The first write gives the application its own file, and from then on it
    reads only that file. With another access ``key`` it keeps nothing.
    """
    current = _node_identity()
    if not current.uses_shared_fallback or key not in ("", current.access_key):
        return
    try:
        identity._copy_from(current)
    except FileNotFoundError:
        # each identity would make its own Noise key, and the server accepts
        # only the first one that uses the access key
        raise click.ClickException(
            f"{current.app_name} uses the access key of the shared "
            f"{current.IDENTITY_FILE.path}, which has no Noise key yet. Connect "
            f"one time first, or give {current.app_name} its own access key with "
            f"'hivemind-client --app {current.app_name} set-identity --key <key> "
            f"--password <password> --host <host>'.") from None


@hmclient_cmds.command(help="recreate the private RSA key for inter-node communication", name="reset-pgp")
def reset_keys():
    # new keys for the named application go into its own file, never into
    # the shared one that every other application still reads
    identity = _node_identity(shared_fallback=False)
    _keep_shared_credentials(identity)
    identity.create_keys()
    print("PUBKEY:", identity.public_key)
    identity.save()
    print(f"identity saved: {identity.IDENTITY_FILE.path}")


@hmclient_cmds.command(
    help="Send a PING and display the reachable hive map.",
    name="ping",
)
@click.option("--key", help="HiveMind access key (default read from identity file)", type=str, default="")
@click.option("--password", help="HiveMind password (default read from identity file)", type=str, default="")
@click.option("--host", help="HiveMind host (default read from identity file)", type=str, default="")
@click.option("--port", help="HiveMind port number (default: 5678)", type=int, required=False)
@click.option("--siteid", help="location identifier (default read from identity file)", type=str, default="")
@click.option("--timeout", help="seconds to collect responses (default: 5.0)", type=float, default=5.0)
@click.option("--json", "output_json", is_flag=True, default=False, help="output raw JSON topology")
def ping(key: str, password: str, host: str, port: int, siteid: str,
         timeout: float, output_json: bool):
    """Send a PING flood and collect responsive PINGs to map the hive topology."""
    mapper = HiveMapper()
    flood_id = str(uuid.uuid4())
    node, siteid = _connected_node(key, password, host, port, siteid)
    my_peer = f"{node.identity.name or 'hivemind-client'}::{flood_id[:8]}"
    print(f"== connected to HiveMind, sending PING (timeout={timeout}s)")

    mapper.start_ping(flood_id)

    def on_ping_response(outer: HiveMessage):
        """Handle a PROPAGATE message whose inner payload is a responsive PING."""
        inner = outer.payload
        if not isinstance(inner, HiveMessage):
            return
        if inner.msg_type != HiveMessageType.PING:
            return
        ping_data = inner.payload
        if not isinstance(ping_data, dict):
            return
        if ping_data.get("flood_id") != flood_id:
            return
        # Transfer route from outer PROPAGATE to inner PING so HiveMapper can read it
        inner.replace_route(outer.route)
        if mapper.on_ping(inner, received_at=time.time()):
            peer = ping_data.get("peer", "?")
            site = ping_data.get("site_id", "")
            site_str = f"  site={site}" if site else ""
            print(f"  PING from {peer}{site_str}")

    node.on(HiveMessageType.PROPAGATE, on_ping_response)

    ping_payload = {
        "flood_id": flood_id,
        "timestamp": time.time(),
        "peer": my_peer,
        "site_id": siteid,
    }
    ping_inner = HiveMessage(HiveMessageType.PING, ping_payload)
    ping_outer = HiveMessage(HiveMessageType.PROPAGATE, payload=ping_inner)
    node.emit(ping_outer)

    time.sleep(timeout)
    node.close()

    if not mapper.nodes:
        print("[No responses received within the timeout window]")
        return

    if output_json:
        print(mapper.to_json())
    else:
        print("\n== Hive Map ==")
        print(mapper.to_ascii(root_peer=my_peer))


if __name__ == "__main__":
    hmclient_cmds()
