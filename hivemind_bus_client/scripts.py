import json
import shlex
import time
import uuid
from os.path import dirname

import click
from ovos_bus_client import Message
from ovos_utils.log import LOG
from ovos_utils.fakebus import FakeBus
from hivemind_bus_client.hive_map import HiveMapper
from hivemind_bus_client.noise import clear_cached_psks
from hivemind_bus_client.client import HiveMessageBusClient
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.exceptions import InvalidPassword
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.util import check_password
from json_database import JsonConfigXDG
from ovos_utils.xdg_utils import xdg_config_home
LOG.set_level("ERROR")


class _Commands(click.Group):
    """Ends each command with a short error for a password that is not usable."""

    def invoke(self, ctx):
        try:
            return super().invoke(ctx)
        except InvalidPassword as error:
            command = "hivemind-client"
            if ctx.params["app"]:
                command += f" --app {shlex.quote(ctx.params['app'])}"
            elif ctx.params["shared"]:
                command += " --shared"
            raise click.ClickException(
                f"{error}. To replace the stored password, use "
                f"\"{command} set-identity --password\".") from None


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
        return NodeIdentity(app_name=app, shared_fallback=shared_fallback)
    if params.get("shared"):
        # the deployer asked for the shared file by name, which is the
        # explicit provisioning choice HIVEMIND-CRYPTO-1 §2 allows. Passing
        # the path as identity_file takes the no-app_name branch out of the
        # way, so this is the one route that may create it.
        return NodeIdentity(identity_file=JsonConfigXDG(
            "_identity", subfolder="hivemind",
            xdg_folder=str(xdg_config_home())))
    # no --app and no --shared: reads an existing shared file, warns, and
    # refuses to create one. save() raises with the fix in the message.
    return NodeIdentity()


@hmclient_cmds.command(help="persist node identity / credentials", name="set-identity")
@click.option("--key", help="HiveMind access key", type=str, default="")
@click.option("--password", help="HiveMind password", type=str, default="")
@click.option("--host", help="default host for hivemind-core", type=str, default="")
@click.option("--port", help="default port for hivemind-core", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context", type=str, default="")
def identity_set(key: str, password: str, host: str, port: int, siteid: str):
    if not key and not password and not siteid and not host and not port:
        raise ValueError("please set at least one of key/password/siteid/host/port")
    identity = _node_identity(shared_fallback=False)
    if password:
        check_password(password)
    _keep_shared_credentials(identity, key)
    check_password(password or identity.password)
    new_password = password and password != identity.password
    identity.password = password or identity.password
    identity.access_key = key or identity.access_key
    if new_password:
        # the cached Noise PSKs come from the old password. Beside a Noise key
        # in another folder, the cache has the PSKs of other identities too
        own = dirname(identity.noise_key) == dirname(identity.IDENTITY_FILE.path)
        clear_cached_psks(identity.noise_key, None if own else identity.access_key)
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


@hmclient_cmds.command(help="simple cli interface to inject utterances and print speech", name="terminal")
@click.option("--key", help="HiveMind access key (default read from identity file)", type=str, default="")
@click.option("--password", help="HiveMind password (default read from identity file)", type=str, default="")
@click.option("--host", help="HiveMind host (default read from identity file)", type=str, default="")
@click.option("--port", help="HiveMind port number (default: 5678)", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context  (default read from identity file)", type=str, default="")
def terminal(key: str, password: str, host: str, port: int, siteid: str):
    identity = _node_identity()
    password = password or identity.password
    key = key or identity.access_key
    host = host or identity.default_master
    siteid = siteid or identity.site_id or "unknown"
    port = port or identity.default_port or 5678

    if host and not host.startswith("ws://") and not host.startswith("wss://"):
        host = "ws://" + host

    if not key or not password or not host:
        raise RuntimeError("NodeIdentity not set, please pass key/password/host or "
                           "call 'hivemind-client set-identity'")

    node = HiveMessageBusClient(key, host=host, port=port, password=password,
                               identity=identity)
    node.connect(FakeBus(), site_id=siteid)

    # node.connected_event.wait()
    print("== connected to HiveMind")

    def handle_speak(message: Message):
        utt = message.data["utterance"]
        print("> ", utt)

    node.on_mycroft("speak", handle_speak)

    while True:
        try:
            utt = input("Utterance:")
            node.emit_mycroft(
                Message("recognizer_loop:utterance",
                        {"utterances": [utt]},
                        {"destination": "skills"})
            )
        except KeyboardInterrupt:
            break
        except Exception:
            LOG.exception("error")
            break

    node.close()


@hmclient_cmds.command(help="send a single mycroft message",
                       name="send-mycroft")
@click.option("--key", help="HiveMind access key (default read from identity file)", type=str, default="")
@click.option("--password", help="HiveMind password (default read from identity file)", type=str, default="")
@click.option("--host", help="HiveMind host (default read from identity file)", type=str, default="")
@click.option("--port", help="HiveMind port number (default: 5678)", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context  (default read from identity file)", type=str, default="")
@click.option("--msg", help="ovos message type to inject", type=str)
@click.option("--payload", help="ovos message.data json", type=str)
def send_mycroft(key: str, password: str, host: str, port: int, siteid: str, msg: str, payload: str):
    # like its siblings: the --app identity, both for the credentials and
    # for the keys the client presents
    identity = _node_identity()
    password = password or identity.password
    key = key or identity.access_key
    host = host or identity.default_master
    siteid = siteid or identity.site_id or "unknown"
    port = port or identity.default_port or 5678

    if host and not host.startswith("ws://") and not host.startswith("wss://"):
        host = "ws://" + host

    if not key or not password or not host:
        raise RuntimeError("NodeIdentity not set, please pass key/password/host or "
                           "call 'hivemind-client set-identity'")

    node = HiveMessageBusClient(key, host=host, port=port, password=password,
                                identity=identity)
    node.connect(FakeBus(), site_id=siteid)

    node.connected_event.wait()
    print("== connected to HiveMind")

    node.emit_mycroft(Message(msg, json.loads(payload)))

    node.close()


@hmclient_cmds.command(help="escalate a single mycroft message",
                       name="escalate")
@click.option("--key", help="HiveMind access key (default read from identity file)", type=str, default="")
@click.option("--password", help="HiveMind password (default read from identity file)", type=str, default="")
@click.option("--host", help="HiveMind host (default read from identity file)", type=str, default="")
@click.option("--port", help="HiveMind port number (default: 5678)", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context  (default read from identity file)", type=str, default="")
@click.option("--msg", help="ovos message type to inject", type=str)
@click.option("--payload", help="ovos message.data json", type=str)
def escalate(key: str, password: str, host: str, port: int, siteid: str, msg: str, payload: str):
    identity = _node_identity()
    password = password or identity.password
    key = key or identity.access_key
    host = host or identity.default_master
    siteid = siteid or identity.site_id or "unknown"
    port = port or identity.default_port or 5678

    if host and not host.startswith("ws://") and not host.startswith("wss://"):
        host = "ws://" + host

    if not key or not password or not host:
        raise RuntimeError("NodeIdentity not set, please pass key/password/host or "
                           "call 'hivemind-client set-identity'")

    node = HiveMessageBusClient(key, host=host, port=port, password=password,
                               identity=identity)
    node.connect(FakeBus(), site_id=siteid)

    node.connected_event.wait()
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
                                 Message(msg, json.loads(payload))),
                     target_site_id=siteid)
    node.emit(hm)

    node.close()


@hmclient_cmds.command(help="propagate a single mycroft message",
                       name="propagate")
@click.option("--key", help="HiveMind access key (default read from identity file)", type=str, default="")
@click.option("--password", help="HiveMind password (default read from identity file)", type=str, default="")
@click.option("--host", help="HiveMind host (default read from identity file)", type=str, default="")
@click.option("--port", help="HiveMind port number (default: 5678)", type=int, required=False)
@click.option("--siteid", help="location identifier for message.context  (default read from identity file)", type=str, default="")
@click.option("--msg", help="ovos message type to inject", type=str)
@click.option("--payload", help="ovos message.data json", type=str)
def propagate(key: str, password: str, host: str, port: int, siteid: str, msg: str, payload: str):
    identity = _node_identity()
    password = password or identity.password
    key = key or identity.access_key
    host = host or identity.default_master
    siteid = siteid or identity.site_id or "unknown"
    port = port or identity.default_port or 5678

    if host and not host.startswith("ws://") and not host.startswith("wss://"):
        host = "ws://" + host

    if not key or not password or not host:
        raise RuntimeError("NodeIdentity not set, please pass key/password/host or "
                           "call 'hivemind-client set-identity'")

    node = HiveMessageBusClient(key, host=host, port=port, password=password,
                               identity=identity)
    node.connect(FakeBus(), site_id=siteid)

    node.connected_event.wait()
    print("== connected to HiveMind")

    # §4 again: the payload of a PROPAGATE is a nested envelope, not the
    # Layer-1 message itself. See the note on `escalate`.
    # §5 again: unset means no node may deliver the inner BUS. See the note
    # on `escalate`.
    hm = HiveMessage(HiveMessageType.PROPAGATE,
                     HiveMessage(HiveMessageType.BUS,
                                 Message(msg, json.loads(payload))),
                     target_site_id=siteid)
    node.emit(hm)

    node.close()


@hmclient_cmds.command(help="test if Identity file can connect to HiveMind",
                       name="test-identity")
@click.option("--timeout", help="seconds to wait before giving up", type=float, default=30.0)
def test_identity(timeout: float):
    node = HiveMessageBusClient(identity=_node_identity())

    # Bounded on purpose. connect() defaults to retrying the handshake
    # forever, so a refused identity used to hang here indefinitely while the
    # reconnect loop printed raw close frames - which reads as "the tool
    # froze" rather than "your key is wrong".
    retries = max(1, int(timeout // 5))
    connected = False
    refusal = None
    try:
        node.connect(FakeBus(), handshake_max_retries=retries)
        connected = node.handshake_event.is_set() or node.connected_event.is_set()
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

    reason = refusal or node._auth_rejected
    if reason:
        reason = reason.removeprefix("HiveMind refused this identity: ")
        if "forget-server" in reason:
            raise click.ClickException(
                f"HiveMind refused this identity: {reason}"
            )
        raise click.ClickException(
            f"HiveMind refused this identity: {reason}\n"
            f"Check the access key and password with 'hivemind-client "
            f"set-identity', and confirm the client is registered on the "
            f"server with 'hivemind-core list-clients'."
        )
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
        raise ValueError("please set --host, no default master in the identity file")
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
    identity = _node_identity()
    password = password or identity.password
    key = key or identity.access_key
    host = host or identity.default_master
    siteid = siteid or identity.site_id or "unknown"
    port = port or identity.default_port or 5678

    if not key or not password or not host:
        raise RuntimeError("NodeIdentity not set, please pass key/password/host or "
                           "call 'hivemind-client set-identity'")

    if not host.startswith("ws://") and not host.startswith("wss://"):
        host = "ws://" + host

    mapper = HiveMapper()
    flood_id = str(uuid.uuid4())
    my_peer = f"{identity.name or 'hivemind-client'}::{flood_id[:8]}"

    node = HiveMessageBusClient(key, host=host, port=port, password=password,
                               identity=identity)
    node.connect(FakeBus(), site_id=siteid)
    if not node.connected_event.wait(timeout=10):
        print("[ERROR] Failed to connect to HiveMind within 10 seconds")
        return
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
