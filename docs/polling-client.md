# HTTP client
<!-- agent-hint
covers: HiveMindHTTPClient, the client for a server that runs the HTTP network protocol
source: hivemind_bus_client/http_client.py:HiveMindHTTPClient
generated: no
verify: python3 docs/check_examples.py
see: troubleshooting.md
-->

`HiveMindHTTPClient` talks to a HiveMind server with HTTP requests in place of a WebSocket. Use it where a WebSocket cannot stay open. It runs the same handshake and the same Noise session as the WebSocket client.

## Example

The server runs the `hivemind-http-plugin` network protocol on port 5679. The identity and the responder are the ones from [Install and connect](install-and-connect.md).

```python
import threading

from ovos_bus_client.message import Message
from hivemind_bus_client.http_client import HiveMindHTTPClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType

answered = threading.Event()
client = HiveMindHTTPClient(host="http://127.0.0.1", port=5679,
                            identity=NodeIdentity(app_name="docs-sat"))
client.on_mycroft("speak", lambda m: (print(m.data["utterance"]), answered.set()))
client.connect()
client.emit(HiveMessage(HiveMessageType.BUS,
                        Message("recognizer_loop:utterance",
                                {"utterances": ["hello over http"]})))
answered.wait(10)
client.disconnect()
client.shutdown()
```

## Steps

1. On the server, install the HTTP protocol and enable it next to the WebSocket protocol:

   ```bash
   uv pip install --prerelease=allow hivemind-http-protocol
   ```

   In `~/.config/hivemind-core/server.json`, make sure that `network_protocol` holds `hivemind-http-plugin` with its `host` and `port`. The default port is 5679. The first start of the server enables only the transports that are installed. Then restart `hivemind-core listen`.

2. Build the client with `host` and `port`. The constructor starts a polling thread at once.
3. Call `connect()`. It posts to `/connect` and waits for the handshake. An HTTP error or an `error` field in the answer raises `ConnectionRefusedError` ([issue #429, the error has no reason](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/429)).
4. Send with `emit()`, and listen with `on()` and `on_mycroft()`.
5. Call `disconnect()` to end the session, and `shutdown()` to stop the polling thread. A thread that `shutdown()` stopped does not start again, so build a new client after it.

## How it works

The polling thread waits for a live session. Then, once a second, it gets `/get_messages` and `/get_binary_messages` and dispatches each message. A server error ends the session. A network error leaves the session in place, and the next poll tries again. An unexpected answer to a poll can end the polling thread ([issue #468](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/468)).

Each request carries `authorization=base64(useragent:key)` as a query parameter. The client changes a `ws://` host to `http://`, and a `wss://` host to `https://`.

The HTTP client has no `once()` and no method that waits for a message, such as `wait_for_message`. So the payload decorators do not work with it.

## Reference

| Argument | Default | Effect |
| :--- | :--- | :--- |
| `key`, `password`, `host`, `port` | `None` | Credentials. Each falls back to the identity. |
| `identity` | `None` | A `NodeIdentity`. Without it the client uses the shared file and logs a warning. |
| `useragent` | `"HiveMindHTTPClientV1.0"` | Name sent with the access key |
| `self_signed` | `True` | Not used by this client |
| `http_timeout` | `30` | Seconds for each HTTP request (`HTTP_TIMEOUT`) |
| `max_protocol_version` | `3` | Set `2` to force the legacy handshake |
| `compress`, `binarize`, `share_bus`, `bin_callbacks` | as the WebSocket client | See [Install and connect](install-and-connect.md#reference) |
| `internal_bus` | `None` | Only its session ID is used. No message goes on this bus. Give the bus to `connect(bus=...)`. |

`connect(bus=None, protocol=None, site_id=None, handshake_max_retries=5)` raises `ConnectionRefusedError` when the handshake does not complete after 5 retries. The WebSocket client retries with no limit by default.

When the handshake times out, or when a retry cannot be sent, `connect()` posts to `/disconnect` before it raises. The next `connect()` can then start a new session. For a retry that cannot be sent, `connect()` raises the error of that request, for example `requests.ConnectionError`. The request to `/disconnect` has two effects:

- The server keeps one session for each access key. A `connect()` that fails in this way also ends the live session of another HTTP client with the same access key, and that client does not reconnect by itself. Give each client its own access key.
- `connect()` can take up to `http_timeout` seconds more when the server does not answer.

| Endpoint | Method | Use |
| :--- | :--- | :--- |
| `/connect` | POST | Opens a session |
| `/disconnect` | POST | Ends the session |
| `/send_message` | POST | Sends one frame in the `message` form field. A Noise frame is base64, with `binary=1`. |
| `/get_messages` | GET | Text frames that wait for this client |
| `/get_binary_messages` | GET | Binary frames, base64 in `b64_messages` |

---
[← Security](security.md) · [Home](index.md) · [Troubleshooting →](troubleshooting.md)
