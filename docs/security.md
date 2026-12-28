# Security
<!-- agent-hint
covers: the Noise XXpsk2 and KKpsk0 handshakes, server key pinning, forget-server, TLS, and the Noise PSK cache
source: hivemind_bus_client/noise.py, hivemind_bus_client/protocol.py:HiveMindSlaveProtocol, hivemind_bus_client/identity.py:pin_noise_key, hivemind_bus_client/scripts.py:forget_server
generated: no
verify: python3 docs/check_examples.py
see: polling-client.md
-->

The Noise Protocol Framework secures a protocol-v3 session. The password is the pre-shared key, and each side has a static X25519 key. This page explains the two handshakes, how the client pins the server key, how it treats TLS, and how it caches the derived key.

## Example

The first connection to a server runs `XXpsk2` and pins the server static key. The next connection has a pinned key and runs `KKpsk0`. At log level `INFO`, the client logs these lines:

```text
starting protocol v3 handshake: Noise_KKpsk0_25519_ChaChaPoly_SHA256
protocol v3 Noise session established (pattern=KKpsk0)
```

When the server presents a key that is not the pinned key, the client refuses the session and stops. The sync client and the async client raise:

```text
ConnectionRefusedError: HiveMind refused this identity: the server Noise static key for <host>:<port> does not match the pinned key. Another machine may be answering at this address. Run 'hivemind-client --app <name> forget-server' only if the master was reinstalled or replaced
```

With `handshake_max_retries=0` the sync client can raise `RuntimeError: timed out waiting for handshake` first.

The command in the message contains `--app` when the identity has an application name. It does not contain the address. Add `--host` and `--port` when the client does not use the address in the identity ([issue #357, the command omits the address](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/357)).

After a key change, the HTTP client can also fail with `ConnectionRefusedError: HiveMind closed the session during the handshake`, which does not name the key or the command. A wrong password can give the same error ([issue #361, the HTTP client gives no cause](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/361)).

When the password is correct and hivemind-core has a new key, `forget-server` repairs this client too. [Forget a server key](#forget-a-server-key) shows how to select the pin.

## Steps

1. Give the client and hivemind-core the same password. hivemind-core stores it with `hivemind-core add-client --password`, and the client with `hivemind-client --app <name> set-identity --password`. The password never goes on the wire.
2. Connect once. The client trusts the server key that it sees and saves it in `pinned_noise_keys`.
3. When hivemind-core has a new key, for example after a reinstall, repair each client:
   1. If the reinstall also removed the client database, add the client again with `hivemind-core add-client`. Use the same access key, password and permissions. Step 4 shows how to set the permissions.
   2. Stop every application that uses the identity.
   3. Run `hivemind-client --app <name> forget-server`. If the identity stores no address, add `--host <address>` and `--port <port>`.
   4. If only an HTTP client uses the identity, the command lists the `node_id` pins and removes none. Run `hivemind-client --app <name> forget-server --pinned-key <key>` for the pin of this server, without `--host` and `--port`. See [Forget a server key](#forget-a-server-key).
   5. Wait one minute, then start the applications again.
4. To change the password, change it on the server first, then on the client. The version of hivemind-core on the server decides the steps. `pip show hivemind-core` shows the version, or `uv pip show hivemind-core` in an environment that uv made. From 4.0.0 to 4.13.20a1, `add-client` replaces the password of a client that exists: do [the steps for the legacy handshake](troubleshooting.md#the-client-refuses-the-legacy-handshake) instead. 4.13.21a1 and later refuse an access key that exists, so do these steps:
   1. Make a long random password, for example with `python3 -c "import secrets; print(secrets.token_hex(16))"`. `add-client` refuses a weak password.
   2. On the client, stop every application that uses the identity.
   3. On the server, run `hivemind-core export-clients`. Write down the ID, the name, the administrator status and the full access key of the client. `list-clients` shortens the key in a terminal of 80 columns.
   4. Write down the permissions, the metadata and the `blacklist-*` settings of the client, because step 6 removes them. `export-clients` does not show them, but the client database in the folder `~/.local/share/hivemind-core/` contains them. If that folder has `clients.json` and no `clients.db`, read that text file, and find the block whose `api_key` is the access key. Else run `sqlite3 -readonly -line ~/.local/share/hivemind-core/clients.db "select * from clients where api_key='<access key>'"`. In both files:
      - `allowed_types` has the message types.
      - `can_broadcast`, `can_escalate` or `can_propagate` with the value `0` or `false` means `blacklist-broadcast`, `blacklist-escalate` or `blacklist-propagate`.
      - The blocked skills and intents can be in `metadata`, also when `skill_blacklist` and `intent_blacklist` are empty or absent. `--metadata` with the complete value restores these blocks in step 7.
   5. Stop hivemind-core.
   6. Run `hivemind-core delete-client <ID>`. If it asks for a confirmation, answer `y`.
   7. Run `hivemind-core add-client` with the same `--name` and `--access-key`, and the new `--password`. In the same command, add `--admin true` and `--metadata '<json>'` if the client had them. On hivemind-core 5.2.4a2 and later, also add `--allow <type>` for each message type.
   8. On a version before 5.2.4a2, run `hivemind-core allow-msg <type> <access key>` for each message type.
   9. Repeat the `blacklist-*` commands of this client, because `add-client` restores only the blocks in `--metadata`. Give these commands the access key in place of the ID, because the client has a different ID. The skill or the intent comes first, for example `blacklist-skill <skill> <access key>`. When `--metadata` restored a block, the command answers that the client `already has` it.
   10. Start hivemind-core.
   11. If the application passes `crypto_key` to the client, remove `crypto_key` from the application. The server does not have that key after step 6, so it refuses an application that uses it. A client that has a password does not need it.
   12. On the client, run `hivemind-client --app <name> set-identity --password <password>`. It also clears the PSK cache. For an application that reads the shared file, write `--shared` in place of `--app <name>`. If the application passes the password to the client itself, change it there and do not run this command.
   13. Wait one minute, then start the applications again. Without the wait, hivemind-core can refuse the access key if an application used the wrong password before you stopped it.

## The handshake

The server sends `HELLO` and `HANDSHAKE` in cleartext. `HANDSHAKE` lists the highest protocol version of the server and its Noise patterns and suites. The client runs Noise when the server offers protocol 3 or higher, the client's `max_protocol_version` is 3, the client has a password, and both sides share a pattern and a suite. Else it falls back to the legacy handshake.

In the legacy handshake, the client and the server each send an envelope: a random number and a hash of the password with that number. The client logs an error and closes the connection when the envelope of the server does not agree with the password, also when the server stores no password for the access key. It also refuses to start with a password of less than 40 bits of strength, unless the environment variable `HIVEMIND_DISABLE_PASSWORD_STRENGTH_CHECK` is `1`, `true`, `yes` or `on`. [Troubleshooting: the client refuses the legacy handshake](troubleshooting.md#the-client-refuses-the-legacy-handshake) has the messages and the repair.

The sync, async and HTTP clients of `hivemind-bus-client` 1.3.7a1 and later refuse a server that stores no password for the access key. With the same exception, they also refuse the legacy handshake when the password is weak. Do not rely on these checks in an earlier version. For example, a client of version 0.4.4 or 1.3.6a1 can connect with a weak password, and a client of version 1.3.6a1 can connect to a server that stores no password.

The legacy handshake does not authenticate the server:

- The client can report a session with a server that does not know the password. That server cannot read the messages, but the messages do not reach the correct server.
- A server that receives the envelope of the client can try passwords against it, and so can a person who reads the traffic of a `ws://` or `http://` connection. With the password, they can read the messages. A long random password prevents this.
- The client does not compare the server with its pin in this handshake. The server selects the protocol before the client can authenticate it, and no client setting refuses the legacy handshake. A correct server with protocol 3 thus does not prevent the legacy handshake with another machine that answers at the same address ([issue #362, a protocol 2 offer avoids the pin](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/362)).

```mermaid
flowchart TD
    A[HELLO and HANDSHAKE from the server, cleartext] --> B{server offers v3, client max_protocol_version is 3, password set?}
    B -- no --> L[legacy handshake]
    B -- yes --> C{key pinned for this server and server offers KKpsk0?}
    C -- yes --> KK[KKpsk0: 2 messages]
    C -- no --> XX[XXpsk2: 3 messages]
    KK --> R{handshake verifies?}
    XX --> R
    R -- yes --> P{server key equals the pin?}
    P -- "no pin yet" --> PIN[pin the server key] --> S[session established]
    P -- yes --> S
    P -- no --> STOP[refuse and stop]
    R -- "no, after KKpsk0, sync or async client" --> RETRY[forget the cached PSK, retry once with XXpsk2, keep the pin]
    R -- "no, after KKpsk0, HTTP client" --> E[forget the cached PSK, keep the pin, no session]
    R -- "no, after XXpsk2" --> F[forget the cached PSK, no session: the sync client reconnects]
```

| Item | Value | Source |
| :--- | :--- | :--- |
| Patterns | `XXpsk2` (always), `KKpsk0` (when the server key is pinned) | `noise.py` |
| Suites, in order of preference | `25519_ChaChaPoly_SHA256`, then `25519_AESGCM_SHA256` | `NOISE_SUITES` |
| PSK | argon2id of the password, salted with SHA-256 of the server `node_id` | `start_noise_handshake` |
| Prologue | the `HELLO` and `HANDSHAKE` payloads of the server and the protocol name | `build_prologue` |
| Static key | `NodeIdentity.noise_key`, made on first use | `identity.py` |

The prologue binds the cleartext negotiation into the handshake. A change to `HELLO` or `HANDSHAKE` on the way makes the handshake fail. A wrong password makes it fail too.

Before the session exists, the client accepts only `HELLO` and `HANDSHAKE`. On any other frame, or on a frame that it cannot read, it logs an error and closes the connection.

After the handshake, the Noise transport encrypts every frame with sequential nonces, `HELLO` included. Set `max_protocol_version=2` on the client to force the legacy handshake.

## TLS

A `wss://` host adds TLS around the WebSocket. With `self_signed=True`, the default, the sync client and the async client do not verify the server certificate. Pass `self_signed=False` to verify it. The HTTP client verifies the certificate of an `https://` or `wss://` server, and it does not use `self_signed`. Noise gives the session its encryption and authentication with `ws://` and with `wss://`.

## Server key pinning

The sync client and the async client pin the server key under `host:port`, for example `127.0.0.1:15678`. A `ws://` or `wss://` scheme is not part of the id. The HTTP client pins it under the `node_id` from the server `HELLO`. A hivemind-core `node_id` is its RSA public key. One identity can hold both pins for one server, in `pinned_noise_keys`.

When no `host:port` pin exists, the async client also checks a pin under the `node_id`, or under `unknown` when the server sends no `node_id`. After Noise verifies the same key, the client copies the pin to `host:port`. The `host:port` pin always takes precedence, because `HELLO` is not authenticated. The sync client does not read a `node_id` pin.

The pins are in the identity file, `~/.config/hivemind/<app>/_identity.json` for an application with a name.

### When the server moves

For an application with its own identity file:

1. Stop the application.
2. Store the new address with `hivemind-client --app <name> set-identity --host <address>`. Add `--port` when the port changes too. When the server uses TLS, write `--host wss://<address>`, because the command stores an address without a scheme as `ws://`. If the application passes the address to the client itself, change it there.
3. Start the application again.

For an application that reads the shared file as a fallback, stop every application that reads that file. Run `hivemind-client --shared set-identity --host <address>` once, with `wss://` and `--port` as in step 2. Then start them again. The command changes the address for all of them.

To change the address for only one of these applications, stop it and run `hivemind-client --app <name> set-identity --host <address>`, with `wss://` and `--port` as in step 2. The command gives the application its own file with the credentials and the pinned server keys of the shared identity, and a copy of its Noise key. So hivemind-core accepts the application. The shared file does not change. Then start the application again. When the shared identity did not connect yet, the command stops before it writes.

To give the application its own access key, first add a client with a new access key on the server. Then run `hivemind-client --app <name> set-identity` with `--key`, `--password`, `--host`, `--port` and `--siteid`. A server with TLS needs `wss://` here too.

For the sync client and the async client, a new address is a new first contact. A different IP address, host name or port has no `host:port` pin. The client trusts the key that it sees and pins it under the new address. It does not compare that key with the pin of the old address, which stays in the file. An IP address and a host name of one server are two addresses.

The Noise handshake fails when the other machine does not know the password. The pin is the protection against a machine that knows the password. The client checks the pin only in a protocol-v3 session.

After the first connection to the new address, compare the two entries in `pinned_noise_keys`. The same key under both addresses means the same server. A different key means that the server has a new key, or that another machine answers. If you did not reinstall the server, stop the client and find out which machine has that address. A machine that completes the Noise handshake knows the password or the PSK that comes from it. If that machine is not yours, keep the client stopped and forget the pin of the new address. Then change the password on the server and on the client ([Steps](#steps), step 4).

An async client that has a `node_id` pin for the server and no `host:port` pin for the new address checks the `node_id` pin. The HTTP client uses only the `node_id` pin, so its pin follows the server to the new address. A server with a new `node_id` is a new first contact for it.

### What removes a pin

A connection never removes or replaces a pin. Only `forget-server` does. When `KKpsk0` fails, for example because hivemind-core does not have the key of this node, the sync client and the async client retry once with `XXpsk2` on a new connection. That retry must show the pinned hivemind-core key too. A different key stops the client, and the client does not reconnect.

### Forget a server key

Stop every client that uses the identity before you run `forget-server`. A client holds a copy of the identity in memory. When it saves that copy, it can write the old pin again ([issue #358, a running client restores a removed pin](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/358)).

`forget-server` removes the pin for one `host:port`. The defaults come from the identity. For a WebSocket client that connects to a different address, add `--host` and `--port`:

```bash
hivemind-client --app <name> forget-server
```

The command prints `forgot pinned key for <host>:<port>`. When a `node_id` pin holds the same key, it also prints that it forgot the same key under the server `node_id`. Only the server has the private half of that key, so both pins belong to one server. The HTTP client then also trusts the next key that it sees.

The identity file does not record the address of a `node_id` pin. When its key differs from the `host:port` pin, or when no `host:port` pin exists, `forget-server` keeps the pin and lists it with the text `--pinned-key <key>  (node_id: ...)`.

Name the key to remove that pin. When the async client or the HTTP client refuses a key that contradicts a `node_id` pin, its log can contain this command:

```bash
hivemind-client --app docs-sat forget-server --pinned-key <key>
```

`--pinned-key` needs the full key, which the output of `forget-server` contains. `--pinned-key` never removes a `host:port` pin. An empty key is an error.

When `forget-server` removes a `host:port` pin and still lists a `node_id` pin, that pin can hold the old key or the current key of the server. The async client and the HTTP client accept only the key in the pin. Name that key only when one of these clients refuses the server.

Use `forget-server` only when you know that hivemind-core changed its key. A changed key with no reinstall can mean that another machine answers at that address.

If the client is refused again after `forget-server`, check these causes:

- A client of this identity was not stopped, and it wrote the old pin again.
- The first line of the output names a different address. Add the `--host` and `--port` of the WebSocket listener. An HTTP address has no pin of its own.
- hivemind-core 5.3.15a1 or later refuses an access key for a short time after 5 failed handshakes in 60 seconds. Failures before the repair count, and so do failures of other clients with the same access key. The client then raises `ConnectionRefusedError` with `too many failed handshakes`. An HTTP client raises `ConnectionRefusedError: HiveMind closed the session during the handshake` instead. Stop these clients, wait one minute, and start them again before you remove another pin.
- The output lists a `node_id` pin, and the refused client is an async client or an HTTP client. Name the key of that pin.

An application that reads the shared file as a fallback keeps its pins in the shared file. `forget-server` says so:

```text
<app> has no identity file of its own: this pin is in the shared <path>, checked by every application on this box
```

## The PSK cache

argon2id runs with `time_cost=3` and `memory_cost=64 MiB`. On a small board it takes seconds. The result changes only when the password or the server `node_id` changes, so the client derives it once and keeps it. The source of the password decides where:

| Password | Where the derived key is |
| :--- | :--- |
| Stored in `_identity.json`, for example by `set-identity --password` | In a file next to the static key. A restart does not derive again. |
| Passed by the caller, and not equal to the stored password | In memory only. A reconnect does not derive again. A restart does. |

For one server, the derived key is as good as the password. `_identity.json` already holds the stored password in clear, with the same owner and the same folder, so the file next to it exposes nothing more. A passed password is on no disk, so its derived key is not on disk either. To keep both off the disk, pass the password to the client and do not store it with `set-identity`.

`KKpsk0` does not remove the need for the derived key. It mixes the key into the first message.

The client compares the password with the one in the identity file. A password that an application sets on the `NodeIdentity` object without `save()` is not in the file, so it counts as a passed password.

The file is next to the static key. With the default name, the key is `unnamed-node_noise.key` and the cache is `unnamed-node_noise_psks.json`.

- The file name is the static key file name with `_psks.json` in place of the extension.
- Each entry name is the server `node_id`, with a 16-hex-digit SHA-256 tag of the access key in front. The file never holds the access key or the password.
- The file holds at most 32 entries. When the file is full, a new entry removes one of the other entries.
- The client ignores a cache file with any group or other permission bit set, a file larger than 1 MiB, and a damaged file. It then derives the key again.
- When the server rejects a cached key, the client removes that entry. The next attempt derives from the current password.
- A connection with a passed password does not read the entry for that server and access key, and removes it.
- When the client must remove an entry from a file that it ignores, it deletes the whole file.
- `set-identity --password` with a changed password deletes the whole file. Without this step, the first connection to each server fails once before the client removes the stale entry.

### A slow device

The client derives the key on a separate thread, so it answers keepalive pings during the derivation. A device can need more than one minute for the key and still connect with the default keepalive.

- The salt comes from the `node_id` in the server HELLO, so the first derivation starts after the connection opens.
- One derivation runs at a time. It does not stop when its connection closes or when you call `close()`, because argon2id has no way to stop. The thread is a daemon thread, so it does not delay the end of the process. A derivation of a closed connection that did not start yet does not run.
- The process keeps the derived key in memory. When the connection closes during the derivation, the next connection uses the same key.
- A handshake message goes only to the connection that it was made for.
- `handshake_max_retries` does not count the time of the derivation.

---
[← Wire format](wire-format.md) · [Home](index.md) · [HTTP client →](polling-client.md)
