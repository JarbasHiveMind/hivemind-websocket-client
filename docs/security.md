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

The command contains `--app` when the identity has an application name. For a `host:port` pin, it contains `--host` and `--port` when the client does not use the address in the identity. For a `node_id` pin, it contains `--pinned-key`. Copy the whole command, because without the address it can remove the pin of another server.

After a key change, the async client and the HTTP client can also fail with an error that does not name the key or the command. A wrong password can give the same errors:

| Client | Error | Issue |
| :--- | :--- | :--- |
| async | `RuntimeError: timed out waiting for handshake`, or no return without `handshake_max_retries` | [#348, async timeout after a key change](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/348) |
| HTTP | `ConnectionRefusedError: HiveMind closed the session during the handshake` | [#361, HTTP error without the cause](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/361) |

When the password is correct and hivemind-core has a new key, `forget-server` repairs these clients too. [Forget a server key](#forget-a-server-key) shows how to select the pin.

## Steps

1. Give the client and hivemind-core the same password. hivemind-core stores it with `hivemind-core add-client --password`, and the client with `hivemind-client --app <name> set-identity --password`. The password never goes on the wire.
2. Connect once. The client trusts the hub key it sees and saves it in `pinned_noise_keys`.
3. When hivemind-core has a new key, for example after a reinstall, repair each client:
   1. If the reinstall also removed the client database, add the client again with `hivemind-core add-client`. Use the same access key, password and permissions. Step 4 shows how to set the permissions.
   2. Stop every application that uses the identity.
   3. Run `hivemind-client --app <name> forget-server`. If the application does not use the address in the identity, add `--host <address>` and `--port <port>`.
   4. If only an HTTP client uses the identity, the command lists the `node_id` pins and removes none. Run `hivemind-client --app <name> forget-server --pinned-key <key>` for the pin of this server, without `--host` and `--port`. [Forget a server key](#forget-a-server-key) shows an example.
   5. Wait one minute, then start the applications again.
4. To change the password, change it on the server first, then on the client. hivemind-core has no command that changes a password, and `add-client` refuses an access key that exists:
   1. On the client, stop every application that uses the identity.
   2. On the server, run `hivemind-core list-clients`. Write down the ID and the access key of the client. Write down its permissions and its `blacklist-*` settings too, because this list does not show them and the next command removes them.
   3. Run `hivemind-core delete-client <ID>`. Then run `hivemind-core add-client` with the same access key, the new password, and `--allow` for each message type. Add `--admin true` and `--metadata '<json>'` if the client had them. Then repeat the `blacklist-*` commands of this client, because `add-client` does not restore blocked rights. Give these commands the access key in place of the ID, because the client has a different ID.
   4. On the client, run `hivemind-client --app <name> set-identity --password <password>`. It also clears the PSK cache. For an application that reads the shared file, write `--shared` in place of `--app <name>`. If the application passes the password to the client itself, change it there and do not run this command.
   5. Wait one minute, then start the applications again. Without the wait, hivemind-core can refuse the access key if an application used the wrong password before you stopped it.

## The handshake

hivemind-core sends `HELLO` and `HANDSHAKE` in cleartext. `HANDSHAKE` lists its highest protocol version and its Noise patterns and suites. The client runs Noise when hivemind-core offers protocol 3 or higher, the client's `max_protocol_version` is 3, the client has a password, and both sides share a pattern and a suite. Else the pin decides. A client that finds no pin for the server falls back to the legacy handshake. A client that finds a pin sends nothing and stops ([A pinned server without protocol 3](#a-pinned-server-without-protocol-3)).

In the legacy handshake, the client checks an envelope that the server makes from the password. If the envelope does not agree with the password, the client logs an error and closes the connection. Make sure that the server stores the same password for the access key of the client. The client also refuses a password that is too weak. This check is weaker than the Noise handshake. Use a server with protocol 3 when the client must authenticate the server.

```mermaid
flowchart TD
    A[HELLO and HANDSHAKE from the hub, cleartext] --> B{hub offers v3, client max_protocol_version is 3, password set?}
    B -- no --> LP{pin found for this server?}
    LP -- no --> L[legacy handshake]
    LP -- yes --> STOP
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
    R -- "no, after KKpsk0, HTTP client" --> E[forget the cached PSK, keep the pin, no session]
    R -- "no, after KKpsk0, async client" --> G["keep the pin, no session: close() forgets the cached PSK"]
    R -- "no, after XXpsk2" --> F[forget the cached PSK, no session: the sync client reconnects]
```

| Item | Value | Source |
| :--- | :--- | :--- |
| Patterns | `XXpsk2` (always), `KKpsk0` (when the hub key is pinned) | `noise.py` |
| Suites, in order of preference | `25519_ChaChaPoly_SHA256`, then `25519_AESGCM_SHA256` | `NOISE_SUITES` |
| PSK | argon2id of the password, salted with SHA-256 of the hub's `node_id` | `start_noise_handshake` |
| Prologue | the hub's `HELLO` and `HANDSHAKE` payloads and the protocol name | `build_prologue` |
| Static key | `NodeIdentity.noise_key`, made on first use | `identity.py` |

The prologue binds the cleartext negotiation into the handshake. A change to `HELLO` or `HANDSHAKE` on the way makes the handshake fail. A wrong password makes it fail too.

Before the session exists, the client accepts only `HELLO` and `HANDSHAKE`. On any other frame, or on a frame that it cannot read, it logs an error and closes the connection.

After the handshake, the Noise transport encrypts every frame with sequential nonces, `HELLO` included. `max_protocol_version=2` on the client forbids the Noise handshake. A client that finds a pin for the server then refuses the server. hivemind-core 5 or later refuses the legacy handshake, so a client with no pin cannot connect to it either.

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

For an application with its own identity file:

1. Stop the application.
2. Store the new address with `hivemind-client --app <name> set-identity --host <address>`. Add `--port` when the port changes too. When the server uses TLS, write `--host wss://<address>`, because the command stores an address without a scheme as `ws://`. If the application passes the address to the client itself, change it there.
3. Start the application again.

For an application that reads the shared file as a fallback, stop every application that reads that file. Run `hivemind-client --shared set-identity --host <address>` once, with `wss://` and `--port` as in step 2. Then start them again. The command changes the address for all of them.

Do not use `--app` with the same access key for such an application. That command makes a separate identity, which gets its own Noise key. hivemind-core refuses a second Noise key for one access key. To give the application its own identity, first add a client with a new access key on the server. Then run `hivemind-client --app <name> set-identity` with `--key`, `--password`, `--host`, `--port` and `--siteid`. A server with TLS needs `wss://` here too.

For the sync client and the async client, a new address is a new first contact. A different IP address, host name or port has no `host:port` pin. The client trusts the key that it sees and pins it under the new address. It does not compare that key with the pin of the old address, which stays in the file. An IP address and a host name of one server are two addresses.

The Noise handshake fails when the other machine does not know the password. The pin is the protection against a machine that knows the password. At a new address a client finds no `host:port` pin, so a server that offers only protocol 2 can get the legacy handshake, which has no server key to check.

After the first connection to the new address, compare the two entries in `pinned_noise_keys`. The same key under both addresses means the same server. A different key means that the server has a new key, or that another machine answers. If you did not reinstall the server, stop the client and find out which machine has that address. A machine that completes the Noise handshake knows the password or the PSK that comes from it. If that machine is not yours, keep the client stopped and forget the pin of the new address. Then change the password on the server and on the client ([Steps](#steps), step 4).

An async client that has a `node_id` pin for the server and no `host:port` pin for the new address checks the `node_id` pin. The HTTP client uses only the `node_id` pin, so its pin follows the server to the new address. A server with a new `node_id` is a new first contact for it.

### A pinned server without protocol 3

Only the Noise handshake can check a pin. When the client finds a pin and the server offers no Noise handshake that the client can use, the client sends no handshake and stops:

```text
ConnectionRefusedError: HiveMind refused this identity: the server at 127.0.0.1:15678 offers no handshake that can check its pinned key. Another machine may be answering at this address. Run 'hivemind-client --app docs-sat forget-server' only if this server now has a release without protocol 3
```

There are two possible causes:

- Another machine answers at the address of the server. Do not remove the pin. Find out which machine has that address, for example in the device list of your router.
- The server has an older hivemind-core, for example 4.0.0, which has no protocol 3. Upgrade it with `uv pip install -U --prerelease=allow hivemind-core`. Without `--prerelease=allow`, the command can select 4.0.0. If you must keep the older release, stop every client that uses the identity and run the whole command in the error, with its `--host` and `--port` when it has them. Then start the clients again. They check only the password of the server, not its key, and they pin no key. After a later upgrade of the server, they trust the first key that they see.

The client also stops when its own settings prevent the Noise handshake. The error then contains `its settings prevent the protocol 3 handshake that checks the key`. Set a password, and keep `max_protocol_version` at 3.

The client does not connect again by itself. When the server changes while an application runs, the log of a WebSocket client has the same reason in a line that ends with `Not reconnecting.` After you correct the cause, start the application again.

Only a `host:port` pin gives this protection against each machine at the address. A client that uses a `node_id` pin finds it with the `node_id` that the server announces, and nothing authenticates that value. A machine that announces a different `node_id`, or none, can get the legacy handshake:

- The HTTP client uses only `node_id` pins ([issue #336, the HTTP client pins under `node_id`](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/336)). hivemind-core 4.0.0 announces a different `node_id` from a release with protocol 3. After such a downgrade, the HTTP client connects with the legacy handshake and gives no warning.
- An async client can find only a `node_id` pin. An older release of the async client wrote it, or an HTTP client that uses the same identity. The next Noise connection of the async client adds the `host:port` pin. Before that connection, the async client also accepts such a downgrade with no warning.

When the HTTP client does refuse the server, it raises `ConnectionRefusedError: HiveMind closed the session during the handshake`, and only its log has the reason, after the words `refusing the legacy handshake:` ([issue #361, HTTP error without the cause](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/361)).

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

Use `forget-server` only when you know that hivemind-core changed its key, when you keep [a release without protocol 3](#a-pinned-server-without-protocol-3), or when the pin belongs to a machine that is not your server. A changed key with no reinstall can mean that another machine answers at that address.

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

argon2id runs with `time_cost=3` and `memory_cost=64 MiB`. On a small board it takes seconds. The result changes only when the password or the server's `node_id` changes, so the client derives it once and keeps it. The source of the password decides where:

| Password | Where the derived key is |
| :--- | :--- |
| Stored in `_identity.json`, for example by `set-identity --password` | In a file next to the static key. A restart does not derive again. |
| Passed by the caller, and not equal to the stored password | In memory only. A reconnect does not derive again. A restart does. |

For one server, the derived key is as good as the password. `_identity.json` already holds the stored password in clear, with the same owner and the same folder, so the file next to it exposes nothing more. A passed password is on no disk, so its derived key is not on disk either. To keep both off the disk, pass the password to the client and do not store it with `set-identity`.

`KKpsk0` does not remove the need for the derived key. It mixes the key into the first message.

The client compares the password with the one in the identity file. A password that an application sets on the `NodeIdentity` object without `save()` is not in the file, so it counts as a passed password.

The file is next to the static key:

```text
unnamed-node_noise.key
unnamed-node_noise_psks.json
```

- The file name is the static key file name with `_psks.json` in place of the extension.
- Each entry name is the hub `node_id`, with a 16-hex-digit SHA-256 tag of the access key in front. The file never holds the access key or the password.
- The file holds at most 32 entries. A new entry pushes out the oldest.
- The client ignores a cache file with any group or other permission bit set, a file larger than 1 MiB, and a damaged file. It then derives the key again.
- When the hub rejects a cached key, the client removes that entry. After a failed `KKpsk0`, the async client removes it in `close()`. The next attempt derives from the current password.
- A connection with a passed password does not read the entry for that server and access key, and removes it.
- When the client must remove an entry from a file that it ignores, it deletes the whole file.
- `set-identity --password` with a changed password deletes the whole file. Without this step, the first connection to each hub fails once before the client removes the stale entry.

---
[← Wire format](wire-format.md) · [Home](index.md) · [HTTP client →](polling-client.md)
