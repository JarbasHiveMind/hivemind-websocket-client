# Security
<!-- agent-hint
covers: the Noise XXpsk2 and KKpsk0 handshakes, server key pinning, forget-server, and the Noise PSK cache
source: hivemind_bus_client/noise.py, hivemind_bus_client/protocol.py:HiveMindSlaveProtocol, hivemind_bus_client/identity.py:pin_noise_key, hivemind_bus_client/scripts.py:forget_server
generated: no
verify: python -c "import hivemind_bus_client.noise as n; assert (n.NOISE_PATTERN_XX, n.NOISE_PATTERN_KK, n.NOISE_PSK_CACHE_SUFFIX, n.CHUNK_SIZE, n._MAX_CACHE_ENTRIES) == ('XXpsk2', 'KKpsk0', '_psks.json', 65000, 32); assert n.NOISE_SUITES[0] == '25519_ChaChaPoly_SHA256'"
see: polling-client.md
-->

The Noise Protocol Framework secures a protocol-v3 session. The password is the pre-shared key, and each side has a static X25519 key. This page explains the two handshakes, how the client pins the hub's key, and how it caches the derived key.

## Example

The first connection to a hub runs `XXpsk2` and pins the hub's static key. The next connection has a pinned key and runs `KKpsk0`. The client log at `INFO` level shows the pattern:

```text
INFO - starting protocol v3 handshake: Noise_KKpsk0_25519_ChaChaPoly_SHA256
INFO - protocol v3 Noise session established (pattern=KKpsk0)
```

When the hub presents a key that is not the pinned key, the client refuses the session and stops:

```text
ConnectionRefusedError: HiveMind refused this identity: the server Noise static key for 127.0.0.1:15678 does not match the pinned key. Another machine may be answering at this address. Run 'hivemind-client --app docs-sat forget-server' only if the master was reinstalled or replaced
```

The sync client gives this error. With `handshake_max_retries=0` it can raise `RuntimeError: timed out waiting for handshake` first. The async client gives the pin error when hivemind-core does not know the key of the client, for example on the first connection after a reinstall. The next connections of the async client give the error in the table below.

The command contains `--app` when the identity has an application name. It does not contain the address. Add `--host` and `--port` when the client does not use the address in the identity ([issue #357, the command omits the address](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/357)).

After a key change, the async client and the HTTP client can also fail with an error that does not name the key or the command. A wrong password can give the same errors:

| Client | Error | Issue |
| :--- | :--- | :--- |
| async | `RuntimeError: timed out waiting for handshake`, or no return without `handshake_max_retries` | [#348, async timeout after a key change](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/348) |
| HTTP | `ConnectionRefusedError: HiveMind closed the session during the handshake` | [#361, HTTP error without the cause](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/361) |

When the password is correct and hivemind-core has a new key, `forget-server` repairs these clients too. [Forget a server key](#forget-a-server-key) shows how to select the pin.

## Steps

1. Give the client and hivemind-core the same password. hivemind-core stores it with `hivemind-core add-client --password`, and the client with `hivemind-client --app <name> set-identity --password`. The password never goes on the wire.
2. Connect once. The client trusts the hub key it sees and saves it in `pinned_noise_keys`.
3. When hivemind-core has a new key, for example after a reinstall, stop every application that uses the identity. On each client, run `hivemind-client --app <name> forget-server`. Wait one minute, then start the applications again. If the reinstall also removed the client database, first add the client again with `hivemind-core add-client`, with the same access key, password and permissions. For an identity that only an HTTP client uses, `forget-server` lists a `node_id` pin and does not remove it. [Forget a server key](#forget-a-server-key) shows how to name its key.
4. When you change the password, use `hivemind-client --app <name> set-identity --password`. It clears the PSK cache.

## The handshake

The hub sends `HELLO` and `HANDSHAKE` in cleartext. `HANDSHAKE` lists the hub's highest protocol version and its Noise patterns and suites. The client runs Noise when the hub offers protocol 3 or higher, the client's `max_protocol_version` is 3, the client has a password, and both sides share a pattern and a suite. Else it falls back to the legacy handshake.

```mermaid
flowchart TD
    A[HELLO and HANDSHAKE from the hub, cleartext] --> B{hub offers v3, client max_protocol_version is 3, password set?}
    B -- no --> L[legacy handshake]
    B -- yes --> C{key pinned for this server and hub offers KKpsk0?}
    C -- yes --> KK[KKpsk0: 2 messages]
    C -- no --> XX[XXpsk2: 3 messages]
    KK --> R{handshake verifies?}
    XX --> R
    R -- yes --> P{hub key equals the pin?}
    P -- "no pin yet" --> PIN[pin the hub key] --> S[session established]
    P -- yes --> S
    P -- no --> STOP[refuse and stop]
    R -- "no, after KKpsk0, sync client" --> RETRY[forget the cached PSK, retry once with XXpsk2, keep the pin]
    R -- "no, after KKpsk0, async or HTTP client" --> E[keep the pin, no session]
    R -- "no, after XXpsk2" --> F[no session: the sync client forgets the cached PSK and reconnects]
```

| Item | Value | Source |
| :--- | :--- | :--- |
| Patterns | `XXpsk2` (always), `KKpsk0` (when the hub key is pinned) | `noise.py` |
| Suites, in order of preference | `25519_ChaChaPoly_SHA256`, then `25519_AESGCM_SHA256` | `NOISE_SUITES` |
| PSK | argon2id of the password, salted with SHA-256 of the hub's `node_id` | `start_noise_handshake` |
| Prologue | the hub's `HELLO` and `HANDSHAKE` payloads and the protocol name | `build_prologue` |
| Static key | `NodeIdentity.noise_key`, made on first use | `identity.py` |

The prologue binds the cleartext negotiation into the handshake. A change to `HELLO` or `HANDSHAKE` on the way makes the handshake fail. A wrong password makes it fail too.

After the handshake, the Noise transport encrypts every frame with sequential nonces, `HELLO` included. Set `max_protocol_version=2` on the client to force the legacy handshake.

A `wss://` host adds TLS around the WebSocket. Noise gives the session its encryption and authentication with `ws://` and with `wss://`.

## Server key pinning

The sync client and the async client pin the server key under `host:port`, for example `127.0.0.1:15678`. A `ws://` or `wss://` scheme is not part of the id. The HTTP client pins it under the `node_id` from the server `HELLO`. A hivemind-core `node_id` is its RSA public key. One identity can hold both pins for one server:

```text
"pinned_noise_keys": {
    "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQE...": "553e1edb05949a98197c2d21bab0bda3...",
    "127.0.0.1:15678": "553e1edb05949a98197c2d21bab0bda3..."
}
```

Older async clients also pinned under `node_id`, or under `unknown` when the server sent no `node_id`. The async client checks that pin when no `host:port` pin exists. After Noise verifies the same key, the client copies the pin to `host:port`. The `host:port` pin always takes precedence, because `HELLO` is not authenticated. The sync client does not read a `node_id` pin.

The pins are in the identity file, `~/.config/hivemind/<app>/_identity.json` for an application with a name.

### When the server moves

For an application with its own identity file, stop the application and store the new address with `hivemind-client --app <name> set-identity --host <address>`. Add `--port` when the port changes too. An application that reads the shared file as a fallback also needs `--key` and `--password`, because the command makes a file for that application.

For the sync client and the async client, a new address is a new first contact. A different IP address, host name or port has no `host:port` pin. The client trusts the key that it sees and pins it under the new address. It does not compare that key with the pin of the old address, which stays in the file. An IP address and a host name of one server are two addresses.

The Noise handshake fails when the other machine does not know the password. The pin is the protection against a machine that knows the password. A server that offers only protocol 2 gets the legacy handshake, and the client does not check the pin there ([issue #362, a protocol 2 offer avoids the pin](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/362)).

After the first connection to the new address, compare the two entries in `pinned_noise_keys`. The same key under both addresses means the same server. A different key means that the server has a new key, or that another machine answers. If you did not reinstall the server, stop the client and find out which machine has that address. A machine that completes the Noise handshake knows the password or the PSK that comes from it. If that machine is not yours, change the password and forget the pin of the new address.

An async client that has a `node_id` pin for the server and no `host:port` pin for the new address checks the `node_id` pin. The HTTP client uses only the `node_id` pin, so its pin follows the server to the new address. A server with a new `node_id` is a new first contact for it.

### What removes a pin

A connection never removes or replaces a pin. Only `forget-server` does. When `KKpsk0` fails, for example because hivemind-core no longer has this node's key, the sync client retries once with `XXpsk2`. That retry must show the pinned hivemind-core key too. A different key stops the client, and the client does not reconnect.

### Forget a server key

Stop every client that uses the identity before you run `forget-server`. A client holds a copy of the identity in memory. When it saves that copy, it can write the old pin again ([issue #358, a running client restores a removed pin](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/358)).

`forget-server` removes the pin for one `host:port`. The defaults come from the identity. For a WebSocket client that connects to a different address, add `--host` and `--port`:

```bash
hivemind-client --app docs-sat forget-server
```

```text
forgot pinned key for 127.0.0.1:15678
forgot the same key under the server node_id, where the HTTP client pins it
the next connection will trust and pin the key it sees
```

The second line appears when a `node_id` pin holds the same key. Only the server has the private half of that key, so both pins belong to one server. The HTTP client then also trusts the next key that it sees.

The identity file does not record the address of a `node_id` pin. When its key differs from the `host:port` pin, or when no `host:port` pin exists, `forget-server` keeps the pin and lists it:

```text
no pinned key for 127.0.0.1:15678
pinned servers: none
these pins are stored under a server node_id, which does not tell the address. To forget one, name its key:
  --pinned-key 553e1edb05949a98...  (node_id: '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQE...\n-----END PUBLIC KEY-----')
```

Name the key to remove that pin. When the async client or the HTTP client refuses a key that contradicts a `node_id` pin, its log can contain this command:

```bash
hivemind-client --app docs-sat forget-server --pinned-key <key>
```

`--pinned-key` needs the full key, which the output of `forget-server` contains. The example above shows a short form. `--pinned-key` never removes a `host:port` pin. An empty key is an error.

When `forget-server` removes a `host:port` pin and still lists a `node_id` pin, that pin can hold the old key or the current key of the server. The async client and the HTTP client accept only the key in the pin. Name that key only when one of these clients refuses the server.

Use `forget-server` only when you know that hivemind-core changed its key. A changed key with no reinstall can mean that another machine answers at that address.

If the client is refused again after `forget-server`, check these causes:

- A client of this identity was not stopped, and it wrote the old pin again.
- The first line of the output names a different address. Add the `--host` and `--port` of the WebSocket listener. An HTTP address has no pin of its own.
- hivemind-core refuses an access key for a short time after 5 failed handshakes in 60 seconds. Failures before the repair count, and so do failures of other clients with the same access key. The client then raises `ConnectionRefusedError` with `too many failed handshakes`. An async client that has a pin and an HTTP client give the errors of the [table](#example) instead. Stop these clients, wait one minute, and start them again before you remove another pin.
- The output lists a `node_id` pin, and the refused client is an async client or an HTTP client. Name the key of that pin.

An application that reads the shared file as a fallback keeps its pins in the shared file. `forget-server` says so:

```text
<app> has no identity file of its own: this pin is in the shared <path>, checked by every application on this box
```

## The PSK cache

argon2id runs with `time_cost=3` and `memory_cost=64 MiB`. On a small board it takes seconds. The result changes only when the password or the hub's `node_id` changes, so the client stores it next to the static key:

```text
unnamed-node_noise.key
unnamed-node_noise_psks.json
```

- The file name is the static key file name with `_psks.json` in place of the extension.
- Each entry name is the hub `node_id`, with a 16-hex-digit SHA-256 tag of the access key in front. The file never holds the access key or the password.
- The file holds at most 32 entries. A new entry pushes out the oldest.
- The client ignores a cache file with any group or other permission bit set, a file larger than 1 MiB, and a damaged file. It then derives the key again.
- When the hub rejects a cached key, the client removes that entry. The next attempt derives from the current password.
- `set-identity --password` with a changed password deletes the whole file. Without this step, the first connection to each hub fails once before the client removes the stale entry.

---
[← Wire format](wire-format.md) · [Home](index.md) · [HTTP client →](polling-client.md)
