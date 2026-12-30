# Install and connect
<!-- agent-hint
covers: how to install the client, start a local server, and do a sync and an async round trip
source: hivemind_bus_client/client.py:HiveMessageBusClient, hivemind_bus_client/async_client.py:AsyncHiveMessageBusClient, pyproject.toml
generated: no
verify: python3 docs/check_examples.py
see: identity.md
-->

This page installs the client, starts a server on one machine, and sends one utterance with the sync client and with the async client.

## Example

```python
import threading

from ovos_bus_client.message import Message
from hivemind_bus_client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity

answered = threading.Event()


def on_speak(message):
    print(message.data["utterance"])
    answered.set()


client = HiveMessageBusClient(identity=NodeIdentity(app_name="docs-sat"))
client.on_mycroft("speak", on_speak)
client.connect(handshake_max_retries=3)
client.emit_mycroft(Message("recognizer_loop:utterance",
                            {"utterances": ["hello"]}))
answered.wait(10)
client.close()
```

The async client has the same calls as coroutines. It needs the `async` extra:

```python
import asyncio

from ovos_bus_client.message import Message
from hivemind_bus_client import AsyncHiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessageType


async def main():
    client = AsyncHiveMessageBusClient(identity=NodeIdentity(app_name="docs-sat"))
    await client.connect(handshake_max_retries=3)
    reply = await client.wait_for_payload_response(
        Message("recognizer_loop:utterance", {"utterances": ["hello"]}),
        payload_type="speak", reply_type=HiveMessageType.BUS, timeout=10)
    if reply is not None:
        print(reply.payload.data["utterance"])
    await client.close()

asyncio.run(main())
```

The `wait_for_*` methods match the message type exactly. An OVOS server can also send the answer as `ovos.utterance.speak` ([issue #338, the waiters miss that name](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/338)).

## Steps

1. Make a virtual environment and install the client, the server and an OVOS message bus:

   ```bash
   uv venv .venv && . .venv/bin/activate
   uv pip install --prerelease=allow "hivemind-bus-client[async]" hivemind-core ovos-messagebus
   ```

2. Start the OVOS message bus and the server, each in its own terminal:

   ```bash
   ovos-messagebus
   hivemind-core listen
   ```

   By default the server connects to the bus on `127.0.0.1:8181`. It listens for WebSocket clients on port 5678, on all interfaces. The first start writes `~/.config/hivemind-core/server.json`. The log then holds `hivemind-core service ready!` and `ws listener started`.

3. Register the client on the server:

   ```bash
   hivemind-core add-client --name docs-sat --access-key docs-key-0123 \
       --password "correct-horse-battery-staple-docs" \
       --allow recognizer_loop:utterance
   ```

   A new client has an empty list of allowed message types, and the server denies each type that is not in the list. `--allow` adds one type.

4. Store the credentials for the application `docs-sat`, then test them:

   ```bash
   hivemind-client --app docs-sat set-identity --key docs-key-0123 \
       --password "correct-horse-battery-staple-docs" \
       --host 127.0.0.1 --port 5678 --siteid kitchen
   hivemind-client --app docs-sat test-identity
   ```

5. A server with no skills and no other agent does not answer an utterance. For a test, run this responder on the OVOS bus. It answers each utterance with a `speak` message, then marks the utterance as handled:

   ```python
   from ovos_bus_client import MessageBusClient
   from ovos_utils import wait_for_exit_signal

   bus = MessageBusClient(port=8181)
   bus.run_in_thread()


   def answer(message):
       bus.emit(message.reply("speak", {"utterance": "you said " + message.data["utterances"][0]}))
       bus.emit(message.reply("ovos.utterance.handled"))


   bus.on("recognizer_loop:utterance", answer)
   wait_for_exit_signal()
   ```

6. Run the sync or the async example at the top of this page.

## The connect flow

`connect()` binds the protocol to the bus that you give it, opens the WebSocket in a worker thread, and blocks until the handshake completes. [Security](security.md) explains the handshake messages.

```mermaid
sequenceDiagram
    participant App
    participant Client as HiveMessageBusClient
    participant Server as hivemind-core
    App->>Client: HiveMessageBusClient(identity=NodeIdentity(app_name=...))
    App->>Client: connect(handshake_max_retries=3)
    Note over Client: read key, password, host, port and site_id from the identity
    Client->>Server: open WebSocket ?authorization=base64(useragent:key)
    Server-->>Client: HELLO (node_id, pubkey), cleartext
    Server-->>Client: HANDSHAKE (max_protocol_version, Noise patterns and suites)
    Client->>Server: HANDSHAKE (Noise message 1)
    Server-->>Client: HANDSHAKE (Noise message 2)
    Client->>Server: HANDSHAKE (Noise message 3, XXpsk2 only)
    Note over Client,Server: session established, every later frame is Noise-encrypted
    Client-->>App: connect() returns
    App->>Client: emit_mycroft(Message)
    Client->>Server: BUS
    Server-->>Client: BUS (speak)
    Client-->>App: the on_mycroft handler gets the message
```

No application message leaves the client before the handshake completes. A call to `emit()` on an open connection waits up to 10 seconds for the handshake, then raises `HandshakeNotComplete` (`hivemind_bus_client.exceptions`), which is a `RuntimeError` and a `ConnectionError`. The client did not send that message. The same rule applies after a reconnect. The sync client does not wait for the full time in two cases:

- On a thread that runs an event loop, it waits 0.05 seconds, because a longer wait stops the loop.
- In a callback on the receive thread, for example a `HELLO` handler, it raises at once, because that thread must process the handshake.

## Reference

Constructor arguments of `HiveMessageBusClient` (`hivemind_bus_client/client.py`). A `None` credential comes from the identity.

| Argument | Default | Effect |
| :--- | :--- | :--- |
| `key` | `None` | Access key. Falls back to `identity.access_key`. |
| `password` | `None` | Password, the Noise PSK input. Falls back to `identity.password`. |
| `crypto_key` | `None` | Pre-shared key for the legacy handshake only |
| `host` | `None` | `ws://host` or `wss://host`. Falls back to `identity.default_master`. |
| `port` | `None` | Falls back to `identity.default_port`. |
| `useragent` | `""` | Name sent in the `authorization` query. Empty means `HiveMessageBusClientV0.0.1`. |
| `self_signed` | `True` | Do not verify the TLS certificate of a `wss://` server. See [Security](security.md#tls). |
| `share_bus` | `False` | Forward the local OVOS bus to the server as `SHARED_BUS`. It does not forward ([issue #368](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/368)). |
| `compress` | `True` | Compress binary frames. |
| `binarize` | `True` | Send binary frames when the server also supports them. |
| `identity` | `None` | A `NodeIdentity`. Without it the client uses the shared file and logs a warning. |
| `internal_bus` | `None` | An OVOS bus client to use. Without it the client makes a `FakeBus`. |
| `bin_callbacks` | `BinaryDataCallbacks()` | Receivers for TTS audio and files. See [Messages](messages.md#binary-payloads). |
| `websocket_ping_interval` | `None` | Seconds between keepalive pings. `None` reads the environment, else 25. `0` turns pings off. |
| `websocket_ping_timeout` | `None` | Seconds to wait for a pong. `None` reads the environment, else 10. |
| `max_protocol_version` | `3` | Highest protocol version to offer. Set `2` to force the legacy handshake. |
| `websocket_connect_timeout` | `30.0` | Seconds before the client drops a stalled connection attempt. `None` or `0` turns the limit off. |

The environment variables of the keepalive are `HIVEMIND_WEBSOCKET_CLIENT_PING_INTERVAL` and `HIVEMIND_WEBSOCKET_CLIENT_PING_TIMEOUT`. The client also reads them without `CLIENT_`. `connect()` takes `site_id`. Without it, the client keeps the site that is set on the object, else `identity.site_id`.

`connect(bus=FakeBus(), protocol=None, site_id=None, handshake_max_retries=None)` retries the handshake with no limit when `handshake_max_retries` is `None`. Each retry waits 5 to 10 seconds. With `handshake_max_retries`, a server that does not answer raises `RuntimeError`. The client then continues to try in the background. Call `close()` before you call `connect()` again.

When the server refuses the access key or the password, `HiveMessageBusClient` logs the reason and tries again after 60 to 90 seconds. It continues until you call `close()`. If you add the access key on the server later, the client connects without a restart. The result of `connect()` depends on `handshake_max_retries`:

- Without it, `connect()` waits until there is a session.
- With it, `connect()` raises `ConnectionRefusedError` with the reason after a few seconds. The client continues to try in the background. Wait for `client.handshake_event` to know when it has a session. Do not call `connect()` again before `close()`.

`connect()` can return before the server refuses the key of the client, for example after a reinstall ([issue #364, session reported too early](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/364)). The client then emits `auth_rejected` and tries again as above.

The client emits `auth_rejected` with the reason for each refusal. Register the handler before `connect()`. An application that must stop after a refusal closes the client there, and a `connect()` that still waits then raises `ConnectionRefusedError`:

```python
client.emitter.on("auth_rejected", lambda reason: client.close())
```

When you call `close()` at another time, a `connect()` that still waits raises an exception a few seconds later. It raises `ConnectionRefusedError` if the last attempt ended in a refusal, by the server or by the client. If not, it raises `RuntimeError`.

`AsyncHiveMessageBusClient` and `HiveMindHTTPClient` do not try again after a refusal. Your application calls `connect()` again. [A wrong password](troubleshooting.md#a-wrong-password) gives the result for each client and the recovery steps.

`close()` stops the reconnect worker and removes the handlers that the client put on the bus of `connect()`. On the HTTP client, `shutdown()` or `disconnect()` removes them. Your own handlers stay. A second `connect()` on a sync client that runs raises `RuntimeError`.

`AsyncHiveMessageBusClient` takes the same arguments except `websocket_connect_timeout`. It has no background reconnect. Its `emit()` differs from the sync `emit()`:

- It does not start the QUERY timeout (`query_timeout`). After you send a `QUERY`, wait for the answer with `wait_for_response(..., timeout=...)`.
- It ignores `HiveMessage.bin_type`. The sync client uses it when `binary_type` is `UNDEFINED`. With the async client, give `binary_type=` each time you send a `BINARY` message.
- It does not split a long message into chunks, so a message of more than about 65 kB fails ([issue #463](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/463)).
- It does not send back the session state that the server returned, such as `response_mode` and `intent_context` ([issue #435](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/435)).
- On a closed connection, it waits up to 10 seconds for the connection. The sync client waits 0.05 seconds.

---
[Home](index.md) · [Identity →](identity.md)
