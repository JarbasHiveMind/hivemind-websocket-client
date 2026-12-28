# Troubleshooting
<!-- agent-hint
covers: the errors a user of the client or the CLI can see, their causes, and the fixes
source: hivemind_bus_client/scripts.py:test_identity, hivemind_bus_client/client.py, hivemind_bus_client/identity.py, hivemind_bus_client/protocol.py
generated: no
verify: python3 docs/check_examples.py
see: contributing.md
-->

This page lists the errors that you can see when you connect, with the cause of each one and the fix. Start with `hivemind-client --app <name> test-identity`, because it reports one error line in place of a reconnect loop.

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

An application with no file `~/.config/hivemind/<name>/_identity.json` reads the shared identity file `~/.config/hivemind/_identity.json`, if that file exists. Only in that case, write `--shared` in place of `--app <name>` in the `set-identity` commands that correct a key or a password. The correction then applies to each application that reads the shared file.

If the application passes the value that you correct, the access key or the password, to the client itself, change it there and do not run `set-identity` for that value.

## The server refuses the access key

The server closed the connection with code 1008 and the reason `invalid api key`. The access key is not in the server database, or the server revoked it. The client does not reconnect, because the same key fails each time. In Python, `connect()` raises `ConnectionRefusedError`.

Fix: run `hivemind-core export-clients` on the server. It prints the full access keys, which `list-clients` shortens in a terminal of 80 columns. Then store the right key with `hivemind-client --app <name> set-identity --key <key>`. For an application that reads the shared file, write `--shared` in place of `--app <name>`. With `--app <name>`, such an application gets its own file with the new key, but with no password and no host.

A 1008 close on a session that was already established is a protocol error, not a refusal. The client logs a warning. The sync client then reconnects. The async client does not, so call `connect()` again.

## A wrong password

```text
Error: HiveMind refused this identity: the password is wrong: the server rejected the Noise PSK derived from it
```

With protocol v3, the client and the server each make the same secret key, the Noise PSK, from the password. When the passwords differ, the keys differ and the handshake fails.

Fix:

1. Stop the program that uses the identity, because each of its attempts counts as a failed handshake.
2. On the server, run `hivemind-core export-clients`. Find the line that has the access key of this client, and read its password. `list-clients` shortens both in a terminal of 80 columns.
3. On the client, run `hivemind-client --app <name> set-identity --password <password>`. This command also deletes the stored PSKs, and the client makes them again.
4. If the error is `too many failed handshakes`, wait 60 seconds. The access key is correct, so do not change it.
5. Run `hivemind-client --app <name> test-identity`. When it prints `== Identity successfully connected to HiveMind!`, start the program.

hivemind-core 5.3.15a1 or later refuses an access key after 5 failed handshakes in 60 seconds. The error is `HiveMind refused this identity: too many failed handshakes`, also with the correct password. `handshake_failures_per_key` and `handshake_failure_window` in the hivemind-core configuration set the two limits.

In Python, a wrong password has these results:

| Call | Result |
| :--- | :--- |
| `HiveMessageBusClient.connect(handshake_max_retries=3)` | Raises `ConnectionRefusedError` with the reason `the password is wrong`. The client continues to reconnect in the background. |
| `HiveMessageBusClient.connect()` | Reconnects until the server refuses the access key, then raises `ConnectionRefusedError` with the reason `too many failed handshakes`. |
| `AsyncHiveMessageBusClient.connect()`, with or without `handshake_max_retries` | Raises `ConnectionRefusedError` with the reason `the password is wrong`. |

The background reconnect of `HiveMessageBusClient` stops when you call `close()` or when the server refuses the access key. It does not start again by itself. `AsyncHiveMessageBusClient` has no background reconnect. When you catch the error, call `close()`, or `await client.close()` for the async client. Then make a new client with the correct password. `HiveMessageBusClient` keeps the reason of an earlier refusal, and a second `connect()` on the same client can raise it ([issue #399](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/399)).

## The client refuses the legacy handshake

A server without protocol 3, for example hivemind-core 4.0.0, uses the legacy handshake. hivemind-core 5.0.0a1 and later always uses protocol 3. The client log shows one of two messages. The first one is about the password that the server stores:

```text
refusing the legacy handshake: password verification failed. The server did not prove that it knows the password of this client. Check the host and port of this client, and that the server stores the same password for its access key
```

The server stores a different password for the access key, or no password. It is also possible that a different server answers at that address. The second message is about the password of the client:

```text
refusing the legacy handshake: the password of this client is too weak for a server with protocol 2. Set a longer random password for the access key on the server, and the same one on this client
```

A password is too weak when the `zxcvbn` library estimates less than 40 bits. `Password123!` has 15 bits, and a random password of 32 hexadecimal digits has about 105 bits.

First check that the client has the correct host and port. Then do these steps, for both messages. On hivemind-core 4.13.21a1 and later, `add-client` refuses an access key that exists: do step 4 of [Security: steps](security.md#steps) in place of steps 2 to 7.

1. After the second message, or to change the password, make a new password. After the first message, you can keep the password of the client:

   ```bash
   python3 -c "import secrets; print(secrets.token_hex(16))"
   ```

2. On the server, show the name, the administrator status (`is_admin`) and the full access key of the client:

   ```bash
   hivemind-core export-clients
   ```

   Do not copy the key from `list-clients`. In a terminal of 80 columns, that command shortens the key, and `add-client` with the short key makes a second client.

3. Stop hivemind-core. A server that runs can write the old password back.
4. Store the password on the server. From hivemind-core 4.0.0 to 4.13.20a1, `add-client` with the access key of a registered client replaces its password. It also removes the administrator status, so add `--admin true` when `is_admin` was `True`:

   ```bash
   hivemind-core add-client --name <client name> --access-key <key> --password <password>
   ```

   This command also replaces the name and the encryption key of the client. A client that connects with a password does not need the encryption key, unless the application also passes `crypto_key` to the client. For such an application, add `--crypto-key <key>` with the value that the application passes. Without it, `add-client` makes a new key, and the application can fail to connect.

   The command keeps the permitted message types and the blacklists.

5. Start hivemind-core.
6. Store the same password on the client. If the application passes the password to the client itself, change it there and do not run this command:

   ```bash
   hivemind-client --app <name> set-identity --password <password>
   ```

   Write `--shared` in place of `--app <name>` only when the file `~/.config/hivemind/<name>/_identity.json` does not exist and the shared file `~/.config/hivemind/_identity.json` exists.

7. Restart the client application.

`connect()` does not give the reason. The result is the same for both messages. Set `handshake_max_retries` on the async client, because `connect()` does not return without it:

| Client | Default arguments | With `handshake_max_retries` |
| :--- | :--- | :--- |
| sync | Reconnects and logs the message each time. `connect()` does not return before a handshake completes. | `RuntimeError: timed out waiting for handshake` |
| async | Closes the connection and does not reconnect. `connect()` does not return. | `RuntimeError: timed out waiting for handshake` |
| HTTP | `ConnectionRefusedError: HiveMind closed the session during the handshake` | `ConnectionRefusedError: HiveMind closed the session during the handshake` |

[Security: the handshake](security.md#the-handshake) tells what the legacy handshake does not protect against.

## The server does not answer

```text
Error: could not reach HiveMind within 10s. Check the host and port in the identity file, and that hivemind-core is listening.
```

Nothing listens at that host and port. Check `default_master` and `default_port` in the identity, and check that `hivemind-core listen` runs. In Python, `HiveMessageBusClient.connect()` with no `handshake_max_retries` retries with no limit. Pass a number to get `RuntimeError("timed out waiting for handshake")`. `AsyncHiveMessageBusClient.connect()` does not retry: it raises the `OSError` of the failed connection at once. `HiveMindHTTPClient.connect()` raises `requests.exceptions.ConnectionError`.

A `wss://` address of a server with no TLS makes `HiveMessageBusClient.connect()` with no `handshake_max_retries` wait with no end ([issue #418](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/418)). The CLI reports it after 10 seconds at most. Use `ws://`.

## The server key changed

```text
Error: HiveMind refused this identity: the server Noise static key for <host>:<port> does not match the pinned key. Another machine may be answering at this address. Run 'hivemind-client --app <name> forget-server' only if the master was reinstalled or replaced
```

The server shows a Noise key that is not the pinned key.

Fix: if you reinstalled or restored hivemind-core, stop every application that uses the identity. Run `hivemind-client --app <name> forget-server`. For an identity that only an HTTP client uses, the command lists the pin and does not remove it, so run it again with `--pinned-key <key>`, without `--host` and `--port`. Wait one minute, then start the applications again. If the client is refused again, [Forget a server key](security.md#forget-a-server-key) lists the causes.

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
