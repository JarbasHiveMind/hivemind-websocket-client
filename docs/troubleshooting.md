# Troubleshooting
<!-- agent-hint
covers: each error a user of the client or the CLI can see, its cause, and the fix
source: hivemind_bus_client/scripts.py:test_identity, hivemind_bus_client/client.py:on_close, hivemind_bus_client/identity.py, hivemind_bus_client/protocol.py
generated: no
verify: for s in 'could not reach HiveMind within' 'HiveMind refused this identity' 'Check the access key and password' 'does not match "' 'Refusing to mint a new identity' 'refusing to {verb} the shared' 'refusing the legacy handshake: ' 'password verification failed. The server did not prove ' 'the password of this client is too weak for a server '; do grep -rqF "$s" hivemind_bus_client/ || exit 1; done
see: contributing.md
-->

This page lists the errors that you can see when you connect, with the cause of each one and the fix. Start with `hivemind-client --app <name> test-identity`, because it reports one error line in place of a reconnect loop.

## Example

```bash
hivemind-client --app docs-wrong test-identity --timeout 10
```

```text
2026-11-27 04:15:18,069 - ERROR - Connection closed (code 1008): invalid api key - goodbye
Error: HiveMind refused this identity: invalid api key
Check the access key and password with 'hivemind-client set-identity', and confirm the client is registered on the server with 'hivemind-core list-clients'.
```

## Steps

1. Run `test-identity` with `--app <name>` before the subcommand.
2. Find the error line in the sections below.
3. Apply the fix, then run `test-identity` again.

An application with no file `~/.config/hivemind/<name>/_identity.json` reads the shared identity file `~/.config/hivemind/_identity.json`, if that file exists. Only in that case, write `--shared` in place of `--app <name>` in the `set-identity` commands that correct a key or a password. For such an application, `set-identity --password` with `--app <name>` makes a file that has no access key and no host, and the application cannot connect.

If the application passes the value that you correct, the access key or the password, to the client itself, change it there and do not run `set-identity` for that value.

## The hub refuses the access key

```text
Error: HiveMind refused this identity: invalid api key
```

The hub closed the connection with code 1008. The access key is not in the hub database, or the hub revoked it. The client does not reconnect, because the same key fails each time. In Python, `connect()` raises `ConnectionRefusedError`.

Fix: run `hivemind-core export-clients` on the hub. It prints the full access keys, which `list-clients` shortens in a terminal of 80 columns. Then store the right key with `hivemind-client --app <name> set-identity --key <key>`.

A 1008 close on a session that was already established is a protocol error, not a refusal. The client logs a warning and reconnects.

## A wrong password

```text
Error: HiveMind refused this identity: the password is wrong: the server rejected the Noise PSK derived from it
Check the access key and password with 'hivemind-client set-identity', and confirm the client is registered on the server with 'hivemind-core list-clients'.
```

With protocol v3, the client and the server each make the same secret key, the Noise PSK, from the password. When the passwords differ, the keys differ and the handshake fails.

Fix:

1. Stop the program that uses the identity, because each of its attempts counts as a failed handshake.
2. On the server, run `hivemind-core export-clients`. Find the line that has the access key of this client, and read its password. `list-clients` shortens both in a terminal of 80 columns.
3. On the client, run `hivemind-client --app <name> set-identity --password <password>`. This command also deletes the stored PSKs, and the client makes them again.
4. If the error is `too many failed handshakes`, wait 60 seconds. The access key is correct, so do not change it.
5. Run `hivemind-client --app <name> test-identity`. When it prints `== Identity successfully connected to HiveMind!`, start the program.

After 5 failed handshakes in 60 seconds, hivemind-core 5.3.15a1 or later refuses the access key. The error is `HiveMind refused this identity: too many failed handshakes`, also with the correct password. An attempt during the wait does not make the wait longer. `handshake_failures_per_key` and `handshake_failure_window` in the hivemind-core configuration set the two limits.

In Python, a wrong password has these results:

| Call | Result |
| :--- | :--- |
| `HiveMessageBusClient.connect(handshake_max_retries=3)` | Raises `ConnectionRefusedError` with the reason `the password is wrong`. The client continues to reconnect in the background. |
| `HiveMessageBusClient.connect()` | Reconnects until the server refuses the access key, then raises `ConnectionRefusedError` with the reason `too many failed handshakes`. |
| `AsyncHiveMessageBusClient.connect(handshake_max_retries=3)` | Raises `RuntimeError("timed out waiting for handshake")`, which is also the error of a slow server. `test-identity` finds the cause. |
| `AsyncHiveMessageBusClient.connect()` | Does not return. Pass `handshake_max_retries`. |

When the server already refuses the access key, both `HiveMessageBusClient` calls raise `ConnectionRefusedError` with the reason `too many failed handshakes`. The two `AsyncHiveMessageBusClient` calls do the same only when the identity has no [pinned key](security.md#server-key-pinning) for this server. An identity that connected before has one. The async calls then give the results of the table, also with the correct password ([#348](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/348)). After `too many failed handshakes`, wait 60 seconds and connect with a new client.

The background reconnect of `HiveMessageBusClient` stops when you call `close()` or when the server refuses the access key. It does not start again by itself. `AsyncHiveMessageBusClient` has no background reconnect. When you catch the error, call `close()`, or `await client.close()` for the async client. Then make a new client with the correct password. `HiveMessageBusClient` keeps the reason of an earlier refusal. A second `connect()` on the same client raises that old reason when the handshake takes more than 5 seconds ([#399](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/399)).

## The client refuses the legacy handshake

A server without protocol 3, for example hivemind-core 4.0.0, uses the legacy handshake. hivemind-core 5.0.0a1 and later always uses protocol 3. The client log shows one of two messages. The first one is about the password that the server stores:

```text
ERROR - refusing the legacy handshake: password verification failed. The server did not prove that it knows the password of this client. Check the host and port of this client, and that the server stores the same password for its access key
```

The server stores a different password for the access key, or no password. It is also possible that a different server answers at that address. The second message is about the password of the client:

```text
ERROR - refusing the legacy handshake: the password of this client is too weak for a server with protocol 2. Set a longer random password for the access key on the server, and the same one on this client
```

A password is too weak when the `zxcvbn` library estimates less than 40 bits. `Password123!` has 15 bits, and a random password of 32 hexadecimal digits has about 105 bits.

First check that the client has the correct host and port. Then do these steps, for both messages:

1. After the second message, make a new password. After the first message, you can keep the password of the client:

   ```bash
   python3 -c "import secrets; print(secrets.token_hex(16))"
   ```

2. On the server, show the name, the administrator status (`is_admin`), the full access key and the encryption key (`crypto_key`) of the client:

   ```bash
   hivemind-core export-clients
   ```

   Do not copy the key from `list-clients`. In a terminal of 80 columns, that command shortens the key, and `add-client` with the short key makes a second client.

3. Stop hivemind-core. A server that runs can write the old password back.
4. Store the password on the server. On hivemind-core 4.0.0, `add-client` with the access key of a registered client replaces its password:

   ```bash
   hivemind-core add-client --name <client name> --access-key <key> --password <password>
   ```

   This command also replaces the name and the encryption key of the client. A client that connects with a password does not need the encryption key, unless the application also passes `crypto_key` to the client. For such an application, add `--crypto-key <key>` with the value of `crypto_key` from `export-clients`. Without it, `add-client` makes a new key, and the application cannot connect when it uses the async client or the HTTP client.

   The command also removes the administrator status, so add `--admin True` when `is_admin` was `True`. It keeps the permitted message types and the blacklists.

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

## The hub does not answer

```text
2026-11-27 04:15:51,652 - ERROR - [Errno 111] Connection refused - goodbye
Error: could not reach HiveMind within 5s. Check the host and port in the identity file, and that hivemind-core is listening.
```

Nothing listens at that host and port. Check `default_master` and `default_port` in the identity, and check that `hivemind-core listen` runs. In Python, `connect()` with no `handshake_max_retries` retries forever. Pass a number to get `RuntimeError("timed out waiting for handshake")`.

## The server key changed

```text
Error: HiveMind refused this identity: the server Noise static key for 127.0.0.1:15678 does not match the pinned key. Another machine may be answering at this address. Run 'hivemind-client --app docs-sat forget-server' only if the master was reinstalled or replaced
```

The server shows a Noise key that is not the pinned key. `test-identity` prints only the `forget-server` advice for this refusal.

Fix: if you reinstalled or restored hivemind-core, stop every application that uses the identity. Run `hivemind-client --app <name> forget-server`. For an identity that only an HTTP client uses, the command lists the pin and does not remove it, so run it again with `--pinned-key <key>`, without `--host` and `--port`. Wait one minute, then start the applications again. If the client is refused again, [Forget a server key](security.md#forget-a-server-key) lists the causes.

If you did not reinstall or restore it, find out which machine answers at that address before you trust it. [Security](security.md#server-key-pinning) has the details.

## The client refuses to create the shared file

```text
ValueError: refusing to write a private key beside the shared /home/user/.config/hivemind/_identity.json: HIVEMIND-CRYPTO-1 §2 forbids ...
```

The identity has no `app_name`, and no shared file exists.

Fix: put `--app <name>` before the subcommand, or pass `NodeIdentity(app_name="<name>")`. To make the shared file on purpose, run `hivemind-client --shared set-identity ...`. [Identity](identity.md#the-refusal) has the full message.

## The hub closes the handshake with 1011

```text
ERROR - Connection closed (code 1011): internal error handling shake - goodbye
```

The hub failed while it handled the handshake. One cause is a hivemind-core hub with no node identity. The hub log then shows `could not generate a node public key` at start, and `AttributeError: 'NoneType' object has no attribute 'encode'` for each handshake. hivemind-core before 5.3.16a1 reads the shared identity file, and the library does not create that file without `--shared`.

Fix: upgrade the hub to hivemind-core 5.3.16a1 or later, which makes its own key in `~/.config/hivemind/hivemind-core/` on the first start. On an older hub, as the user that runs hivemind-core, run `hivemind-client --shared set-identity --siteid <site>`, then restart `hivemind-core listen`.

## The identity file does not parse

```text
hivemind_bus_client.exceptions.IdentityFileCorrupted: identity file ... exists but could not be parsed. Refusing to mint a new identity — restore it from a backup or delete it to start over as a new node.
```

Fix: restore `_identity.json` from a backup. [Identity](identity.md#a-damaged-identity-file) explains what happens when you delete it.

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
