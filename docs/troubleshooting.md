# Troubleshooting
<!-- agent-hint
covers: the errors a user of the client or the CLI can see, their causes, and the fixes
source: hivemind_bus_client/scripts.py:test_identity, hivemind_bus_client/client.py, hivemind_bus_client/identity.py, hivemind_bus_client/protocol.py
generated: no
verify: python3 docs/check_examples.py
see: contributing.md
-->

This page lists the errors that you can see when you connect, with the cause of each one and the fix. Start with `hivemind-client --app <name> test-identity`, because it reports one error line and then stops.

## Example

```bash
hivemind-client --app docs-wrong test-identity --timeout 10
```

A refused access key gives this error:

```text
Error: HiveMind refused this identity: invalid api key
Check the access key and password with 'hivemind-client set-identity', and confirm the client is registered on the server with 'hivemind-core list-clients'.
```

## Steps

1. Run `test-identity` with `--app <name>` before the subcommand.
2. Find the error line in the sections below.
3. Apply the fix, then run `test-identity` again.

## The server refuses the access key

The server closed the connection with code 1008. The access key is not in the database of hivemind-core, or the operator revoked it. `HiveMessageBusClient` tries again after 60 to 90 seconds and logs the reason each time:

```text
ERROR - HiveMind refused this identity: invalid api key. Check that the client is registered on the server (hivemind-core list-clients) and that it uses the same access key (hivemind-client set-identity). The client keeps trying slowly
```

If you add the key on the server, the application connects without a restart. If you reinstalled hivemind-core, the application then refuses the new key of the server: follow [The server key changed](#the-server-key-changed). In Python, `HiveMessageBusClient.connect()` waits for that. With `handshake_max_retries` it raises `ConnectionRefusedError`. The async client does not try again: call `connect()` again.

Fix: run `hivemind-core list-clients` on the server and look for the access key of the client.

- The key is in the list: wait up to 90 seconds.
- The client is not in the list: add it on the server with `hivemind-core add-client --access-key <key> --password <password> --allow <type>`, with the access key and password of the client. Both are in `~/.config/hivemind/<name>/_identity.json` on the client. Repeat `--allow` for each message type that the client sends, for example `--allow recognizer_loop:utterance`. Without `--allow` the client connects, but the server denies each message that it sends.
- The client is in the list with a different key: run `hivemind-client --app <name> set-identity --key <key>` on the client. Then start the application again.

A 1008 close on a session that was already established is a protocol error, not a refusal. The client logs a warning. The sync client then reconnects after a few seconds. The async client does not, so call `connect()` again.

## The server pinned another key for this client

This error is in the log of the application. `test-identity` can report success for it ([issue #376, success for a refused client](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/376)).

```text
ERROR - HiveMind refused this identity: client Noise static key contradicts the pinned key. If this client was reinstalled or moved, run 'hivemind-core reset-noise-pin <client id>' on the server. If not, another device uses its access key. The client keeps trying slowly
```

hivemind-core stores the Noise key of each client at the first connection. A client that you reinstall makes a new key.

Fix: on the server, run `hivemind-core list-clients`, and find the row with the access key of the client. Then run `hivemind-core reset-noise-pin <client id>` on the server with the ID of that row. The client connects by itself in 2 minutes or less. If its log has a new `HiveMind refused this identity` line after that time, compare the ID with the access key again. If you did not reinstall or move the client, find the other device that uses its access key first.

hivemind-websocket-protocol before 1.0.16a1 can close with another reason for the same cause, because it reads the next message of the client before it closes:

```text
ERROR - HiveMind refused this identity: invalid message. The server can have another Noise key pinned for this client. If this client was reinstalled or moved, run 'hivemind-core reset-noise-pin <client id>' on the server. If not, look for the reason in the log of the server. The client keeps trying slowly
```

The access key and the password are correct in this case. The fix is the same. If you did not reinstall or move the client, read the log of hivemind-core for the reason.

## A wrong password

```text
Error: HiveMind refused this identity: the password is wrong: the server rejected the Noise PSK derived from it
```

With protocol v3, the client and the server each make the same secret key, the Noise PSK, from the password. When the passwords differ, the keys differ and the handshake fails.

Fix:

1. Stop the program that uses the identity, because each of its attempts counts as a failed handshake.
2. On the server, run `hivemind-core list-clients`. Find the row that has the access key of this client, and read its password.
3. On the client, run `hivemind-client --app <name> set-identity --password <password>`. This command also deletes the stored PSKs, and the client makes them again.
4. If the error is `too many failed handshakes`, wait 60 seconds. The access key is correct, so do not change it.
5. Run `hivemind-client --app <name> test-identity`. When it prints `== Identity successfully connected to HiveMind!`, start the program.

hivemind-core 5.3.15a1 or later refuses an access key after 5 failed handshakes in 60 seconds. The error is `HiveMind refused this identity: too many failed handshakes`, also with the correct password. `handshake_failures_per_key` and `handshake_failure_window` in the hivemind-core configuration set the two limits.

hivemind-core also blocks an IP address after 20 failed handshakes in 60 seconds (`handshake_failures_per_ip`). Ten or more refused satellites behind one address can reach that limit when they start together. More than ten can also reach it later, because each one keeps trying. A refusal with `invalid api key` does not count. While the server blocks the address, a satellite with the correct password gets the same error. Stop the refused satellites, or correct them. The other satellites connect by themselves.

In Python, a wrong password has these results:

| Call | Result |
| :--- | :--- |
| `HiveMessageBusClient.connect(handshake_max_retries=3)` | Raises `ConnectionRefusedError` with the reason `the password is wrong`. The client continues to try in the background, after 60 to 90 seconds each time. |
| `HiveMessageBusClient.connect()` | Waits, and tries again after 60 to 90 seconds each time. The log has the reason. |
| `AsyncHiveMessageBusClient.connect()`, with or without `handshake_max_retries` | Raises `ConnectionRefusedError` with the reason `the password is wrong`. |

When the server already blocks the access key, `HiveMessageBusClient.connect(handshake_max_retries=3)` raises `ConnectionRefusedError` with the reason `too many failed handshakes`. The client waits by itself, and its attempt during the block does not count as a failed handshake. With the async client, wait 60 seconds and connect with a new client.

The background reconnect of `HiveMessageBusClient` stops only when you call `close()`. `AsyncHiveMessageBusClient` has no background reconnect. To use another password after an error, call `close()`, or `await client.close()` for the async client. Then make a new client with the correct password. If you correct the password on the server, `HiveMessageBusClient` connects by itself.

## The server does not answer

```text
Error: could not reach HiveMind within 10s. Check the host and port in the identity file, and that hivemind-core is listening.
```

Nothing listens at that host and port. Check `default_master` and `default_port` in the identity, and check that `hivemind-core listen` runs. In Python, `HiveMessageBusClient.connect()` with no `handshake_max_retries` retries with no limit. Pass a number to get `RuntimeError("timed out waiting for handshake")`. The client then continues to try in the background until you call `close()`. `AsyncHiveMessageBusClient.connect()` does not retry: it raises the `OSError` of the failed connection at once. `HiveMindHTTPClient.connect()` raises `requests.exceptions.ConnectionError`.

A `wss://` address of a server with no TLS makes `HiveMessageBusClient.connect()` with no `handshake_max_retries` wait with no end ([issue #418](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/418)). The CLI reports it after 10 seconds at most. Use `ws://`.

## The server key changed

```text
Error: HiveMind refused this identity: the server Noise static key for <host>:<port> does not match the pinned key. Another machine may be answering at this address. Only if the master was reinstalled or replaced, stop the satellite, run 'hivemind-client --app <name> forget-server', then start it again
```

The server shows a Noise key that is not the pinned key.

The log of an application has the same reason after `HiveMind connection refused:`. `HiveMessageBusClient` refuses that server each time and checks again after 60 to 90 seconds.

Fix: if you reinstalled or restored hivemind-core, stop every application that uses the identity. If ten or more satellites share one address, stop them all before you repair the first one. An application that runs keeps the old key in memory, so `forget-server` alone does not help it. If the client is not in `hivemind-core list-clients`, [add it again](#the-server-refuses-the-access-key). Run `hivemind-client --app <name> forget-server`. For an identity that only an HTTP client uses, the command lists the pin and does not remove it, so run it again with `--pinned-key <key>`, without `--host` and `--port`. Wait one minute, then start the applications again. If the client is refused again, [Forget a server key](security.md#forget-a-server-key) lists the causes.

If you did not reinstall or restore it, find out which machine answers at that address before you trust it. [Security](security.md#server-key-pinning) has the details.

## The client refuses to create the shared file

The error is `SharedIdentityRefused`, a `ValueError`. Its message starts with `refusing to create`, `refusing to write a private key beside` or `refusing to pin a server key in`, and names the shared file. The identity has no `app_name`, and no shared file exists.

Fix: put `--app <name>` before the subcommand, or pass `NodeIdentity(app_name="<name>")`. To make the shared file on purpose, run `hivemind-client --shared set-identity ...`. [Identity](identity.md#the-refusal) gives the details.

## The server closes the handshake with 1011

The close reason is `internal error handling shake`. hivemind-core failed while it handled the handshake. One cause is a server with no node identity. The server log then holds `could not generate a node public key` at start. hivemind-core before 5.3.16a1 reads the shared identity file, and the library does not create that file without `--shared`.

Fix: upgrade to hivemind-core 5.3.16a1 or later, which makes its own key in `~/.config/hivemind/hivemind-core/` on the first start. On an older server, as the user that runs hivemind-core, run `hivemind-client --shared set-identity --siteid <site>`, then restart `hivemind-core listen`.

## The identity file does not parse

The error is `IdentityFileCorrupted`. Restore `_identity.json` from a backup. [Identity](identity.md#a-damaged-identity-file) explains what happens when you delete it.

## The async client does not import

```text
ImportError: The 'websockets' package is required for AsyncHiveMessageBusClient. Install it with: pip install hivemind-bus-client[async]
```

Fix: `uv pip install --prerelease=allow "hivemind-bus-client[async]"`.

## The client needs credentials

```text
RuntimeError: NodeIdentity not set, please pass key and password or call 'hivemind-client set-identity'
RuntimeError: host not set, please pass host and port or call 'hivemind-client set-identity'
```

The constructor found no access key, no password or no host in its arguments or in the identity. Check that `app_name` names the identity that you wrote with `set-identity`.

---
[← HTTP client](polling-client.md) · [Home](index.md) · [Contributing →](contributing.md)
