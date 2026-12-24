# Install and connect
<!-- agent-hint
covers: how to install the client, start a local hub, and do a sync and an async round trip
source: hivemind_bus_client/client.py:HiveMessageBusClient, hivemind_bus_client/async_client.py:AsyncHiveMessageBusClient, pyproject.toml
generated: no
verify: python -c "from hivemind_bus_client import HiveMessageBusClient, AsyncHiveMessageBusClient as A; import inspect; s=inspect.signature(HiveMessageBusClient.connect); assert s.parameters['handshake_max_retries'].default is None; assert 'wait_for_mycroft' in dir(A)"
see: identity.md
-->

This page installs the client, starts a hub on your machine, and sends one utterance through it with the sync client and with the async client.

## Example

```python
from ovos_bus_client.message import Message
from ovos_utils.log import LOG
from hivemind_bus_client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity

LOG.set_level("ERROR")

client = HiveMessageBusClient(identity=NodeIdentity(app_name="docs-sat"))
client.connect(handshake_max_retries=3)

client.emit_mycroft(Message("recognizer_loop:utterance",
                            {"utterances": ["hello hive"]},
                            {"destination": "skills"}))
reply = client.wait_for_mycroft("speak", timeout=5)
print(reply.msg_type, reply.payload.msg_type, reply.payload.data)
client.close()
```

```text
bus speak {'utterance': 'you said hello hive'}
```

The async client has the same calls as coroutines:

```python
import asyncio

from ovos_bus_client.message import Message
from ovos_utils.log import LOG
from hivemind_bus_client import AsyncHiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity

LOG.set_level("ERROR")


async def main():
    client = AsyncHiveMessageBusClient(identity=NodeIdentity(app_name="docs-sat"))
    await client.connect(handshake_max_retries=3)
    await client.emit_mycroft(Message("recognizer_loop:utterance",
                                      {"utterances": ["hello async hive"]},
                                      {"destination": "skills"}))
    reply = await client.wait_for_mycroft("speak", timeout=5)
    print(reply.msg_type, reply.payload.msg_type, reply.payload.data)
    await client.close()

asyncio.run(main())
```

```text
bus speak {'utterance': 'you said hello async hive'}
```

## Steps

These steps keep the hub state in one scratch folder, so they do not touch `~/.config`. The hub uses port 15678 and its OVOS bus uses port 18181, so they do not collide with a hub or a bus that already runs. A production hub listens on port 5678.

1. Make a virtual environment and install the client, the hub and an OVOS message bus:

   ```bash
   uv venv .venv && . .venv/bin/activate
   uv pip install --prerelease=allow "hivemind-bus-client[async]" "hivemind-core>=5.3.16a1" ovos-messagebus
   ```

2. Point the XDG folders at a scratch folder, and set the OVOS bus port:

   ```bash
   export J=$PWD/hm-demo
   export XDG_CONFIG_HOME=$J/config XDG_DATA_HOME=$J/data XDG_CACHE_HOME=$J/cache
   mkdir -p $J/config/mycroft
   echo '{"websocket": {"host": "127.0.0.1", "port": 18181}}' > $J/config/mycroft/mycroft.conf
   ```

3. Run `hivemind-core print-config` once. It writes `$J/config/hivemind-core/server.json`. In that file, set `agent_protocol` → `hivemind-ovos-agent-plugin` → `port` to `18181`, set `network_protocol` → `hivemind-websocket-plugin` → `host` to `127.0.0.1` and `port` to `15678`, and set `presence` → `enabled` to `false`.

4. Start the OVOS bus and the hub, each in its own terminal with the same environment:

   ```bash
   ovos-messagebus
   hivemind-core listen
   ```

   The hub log ends with `hivemind-core service ready!` and `ws listener started`. On the first start, the hub makes its own key pair in `$J/config/hivemind/hivemind-core/`. When the shared file `$J/config/hivemind/_identity.json` already exists, the hub uses the key of that file instead.

5. Register the client on the hub:

   ```bash
   hivemind-core add-client --name docs-sat --access-key docs-key-0123 \
       --password "correct-horse-battery-staple-docs" \
       --allow speak --allow recognizer_loop:utterance
   ```

   ```text
   Credentials added to database!

   Node ID: 1
   Admin Privileges: False
   Friendly Name: docs-sat
   Access Key: docs-key-0123
   Password: correct-horse-battery-staple-docs
   Allowed Message Types: speak, recognizer_loop:utterance
   ```

6. Store the credentials for the application `docs-sat`, then test them:

   ```bash
   hivemind-client --app docs-sat set-identity --key docs-key-0123 \
       --password "correct-horse-battery-staple-docs" \
       --host 127.0.0.1 --port 15678 --siteid kitchen
   hivemind-client --app docs-sat test-identity
   ```

   ```text
   identity saved: /home/user/hm-demo/config/hivemind/docs-sat/_identity.json
   == Identity successfully connected to HiveMind!
   ```

7. The demo hub has no skills, so nothing answers an utterance. Run this responder on the OVOS bus. It answers each utterance with a `speak` message, then marks the utterance as handled, which ends a [QUERY](routing-and-peers.md#query) answer:

   ```python
   from ovos_bus_client import MessageBusClient
   from ovos_utils import wait_for_exit_signal

   bus = MessageBusClient(port=18181)
   bus.run_in_thread()


   def answer(message):
       bus.emit(message.reply("speak", {"utterance": "you said " + message.data["utterances"][0]}))
       bus.emit(message.reply("ovos.utterance.handled"))


   bus.on("recognizer_loop:utterance", answer)
   wait_for_exit_signal()
   ```

8. Run the sync or the async example at the top of this page.

## The connect flow

`connect()` binds the protocol to the local bus, opens the WebSocket in a worker thread, and blocks until the handshake completes. [Security](security.md) explains the handshake messages.

```mermaid
sequenceDiagram
    participant App
    participant Client as HiveMessageBusClient
    participant Hub as hivemind-core
    App->>Client: HiveMessageBusClient(identity=NodeIdentity(app_name=...))
    Note over Client: read key, password, host, port and site_id from the identity
    App->>Client: connect(handshake_max_retries=3)
    Client->>Hub: open WebSocket ?authorization=base64(useragent:key)
    Hub-->>Client: HELLO (node_id, pubkey), cleartext
    Hub-->>Client: HANDSHAKE (max_protocol_version, Noise patterns and suites)
    Client->>Hub: HANDSHAKE (Noise message 1)
    Hub-->>Client: HANDSHAKE (Noise message 2)
    Client->>Hub: HANDSHAKE (Noise message 3, XXpsk2 only)
    Note over Client,Hub: session established, every later frame is Noise-encrypted
    Client-->>App: connect() returns
    App->>Client: emit_mycroft(Message)
    Client->>Hub: BUS
    Hub-->>Client: BUS (speak)
    Client-->>App: wait_for_mycroft("speak") returns the BUS message
```

No application message leaves the client before the handshake completes. A call to `emit()` on an open connection waits up to 10 seconds for the handshake, then raises `HandshakeNotComplete` (`hivemind_bus_client.exceptions`), which is a `RuntimeError` and a `ConnectionError`. The client did not send that message. The same rule applies after a reconnect. The sync client does not wait for the full time in two cases:

- On a thread that runs an event loop, it waits 0.05 seconds, because a longer wait stops the loop.
- In a callback on the receive thread, for example a `HELLO` handler, it raises at once, because that thread must process the handshake. When the callback does not catch the error, the client logs it and the connection continues.

## Reference

Constructor arguments of `HiveMessageBusClient` (`hivemind_bus_client/client.py`). A `None` credential comes from the identity.

| Argument | Default | Effect |
| :--- | :--- | :--- |
| `key` | `None` | Access key. Falls back to `identity.access_key`. |
| `password` | `None` | Password, the Noise PSK input. Falls back to `identity.password`. |
| `host` | `None` | `ws://host` or `wss://host`. Falls back to `identity.default_master`. |
| `port` | `None` | Falls back to `identity.default_port`. |
| `identity` | `None` | A `NodeIdentity`. Without it the client uses the shared file and logs a warning. |
| `useragent` | `""` | Name sent in the `authorization` query. Empty means `HiveMessageBusClientV0.0.1`. |
| `site_id` (on `connect`) | `None` | Site of this connection. Falls back to `identity.site_id`, then `"unknown"`. |
| `compress` | `True` | Compress binary frames. |
| `binarize` | `True` | Send binary frames when the hub also supports them. |
| `share_bus` | `False` | Forward the local OVOS bus to the hub as `SHARED_BUS`. |
| `internal_bus` | `None` | An OVOS bus client to use. Without it the client makes a `FakeBus`. |
| `max_protocol_version` | `3` | Highest protocol version to offer. Set `2` to force the legacy handshake. |
| `websocket_connect_timeout` | `WEBSOCKET_CONNECT_TIMEOUT` | Seconds before a stalled connection attempt is dropped. `None` or `0` disables it. |
| `websocket_ping_interval`, `websocket_ping_timeout` | `None` | WebSocket keepalive. |

`connect(bus=FakeBus(), protocol=None, site_id=None, handshake_max_retries=None)` retries the handshake forever when `handshake_max_retries` is `None`. Each retry waits 5 seconds.

When the server refuses the access key or the password, `HiveMessageBusClient` logs the reason and tries again after 60 to 90 seconds. It continues until you call `close()`. If you add the access key on the server later, the client connects without a restart. The result of `connect()` depends on `handshake_max_retries`:

- Without it, `connect()` waits until there is a session.
- With it, `connect()` raises `ConnectionRefusedError` with the reason after a few seconds. The client continues to try in the background. Wait for `client.handshake_event` to know when it has a session. Do not call `connect()` again before `close()`.

`connect()` can return before the server refuses the key of the client, for example after a reinstall ([issue #364, session reported too early](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/364)). The client then emits `auth_rejected` and tries again as above.

The client emits `auth_rejected` with the reason for each refusal. Register the handler before `connect()`. An application that must stop after a refusal closes the client there, and a `connect()` that still waits then raises `ConnectionRefusedError`:

```python
client.emitter.on("auth_rejected", lambda reason: client.close())
```

When you call `close()` at another time, a `connect()` that still waits raises `RuntimeError`.

`AsyncHiveMessageBusClient` and `HiveMindHTTPClient` do not try again after a refusal. Your application calls `connect()` again. [A wrong password](troubleshooting.md#a-wrong-password) gives the result for each client and the recovery steps.

The client adds two handlers to the bus that you give to `connect()`. `close()` removes them, and `shutdown()` or `disconnect()` on the HTTP client does the same. Your own handlers stay. A second `connect()` on a sync client that runs raises `RuntimeError` and changes nothing.

`AsyncHiveMessageBusClient` takes the same arguments except `websocket_connect_timeout`. It needs the `async` extra.

`await client.emit()` of the async client differs from the sync `emit()` in two ways:

- It does not start the QUERY timeout (`query_timeout`). After you send a `QUERY`, wait for the answer with `wait_for_response(..., timeout=...)`, because nothing else limits the wait.
- It ignores `HiveMessage.bin_type`. The sync client uses the `bin_type` of the message when `binary_type` is `UNDEFINED`. With the async client, give `binary_type=` each time you send a `BINARY` message.

---
[Home](index.md) · [Identity →](identity.md)
