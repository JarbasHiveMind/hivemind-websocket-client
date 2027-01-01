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

## The server refuses the access key

The server closed the connection with code 1008 and the reason `invalid api key`. The access key is not in the server database, or the server revoked it. The client does not reconnect, because the same key fails each time. In Python, `connect()` raises `ConnectionRefusedError`.

Fix: run `hivemind-core list-clients` on the server. Then store the right key with `hivemind-client --app <name> set-identity --key <key>`.

A 1008 close on a session that was already established is a protocol error, not a refusal. The client logs a warning. The sync client then reconnects. The async client does not, so call `connect()` again.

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

In Python, a wrong password has these results:

| Call | Result |
| :--- | :--- |
| `HiveMessageBusClient.connect(handshake_max_retries=3)` | Raises `ConnectionRefusedError` with the reason `the password is wrong`. The client continues to reconnect in the background. |
| `HiveMessageBusClient.connect()` | Reconnects until the server refuses the access key, then raises `ConnectionRefusedError` with the reason `too many failed handshakes`. |
| `AsyncHiveMessageBusClient.connect()`, with or without `handshake_max_retries` | Raises `ConnectionRefusedError` with the reason `the password is wrong`. |

The background reconnect of `HiveMessageBusClient` stops when you call `close()`, when the server refuses the access key, or when the client refuses the server because of a [pinned key](security.md#server-key-pinning). It does not start again by itself. `AsyncHiveMessageBusClient` has no background reconnect. When you catch the error, call `close()`, or `await client.close()` for the async client. Then make a new client with the correct password. `HiveMessageBusClient` keeps the reason of an earlier refusal, and a second `connect()` on the same client can raise it ([issue #399](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/399)).

## The server does not answer

```text
Error: could not reach HiveMind within 10s. Check the host and port in the identity file, and that hivemind-core is listening.
```

Nothing listens at that host and port. Check `default_master` and `default_port` in the identity, and check that `hivemind-core listen` runs. In Python, `HiveMessageBusClient.connect()` with no `handshake_max_retries` retries with no limit. Pass a number to get `RuntimeError("timed out waiting for handshake")`. `AsyncHiveMessageBusClient.connect()` does not retry: it raises the `OSError` of the failed connection at once. `HiveMindHTTPClient.connect()` raises `requests.exceptions.ConnectionError`.

A `wss://` address of a server with no TLS makes `HiveMessageBusClient.connect()` with no `handshake_max_retries` wait with no end ([issue #418](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/418)). The CLI reports it after 10 seconds at most. Use `ws://`.

## The server key changed

```text
Error: HiveMind refused this identity: the server Noise static key for <host>:<port> does not match the pinned key. Another machine may be answering at this address. Run 'hivemind-client --app <name> forget-server --host <host> --port <port>' only if the master was reinstalled or replaced
```

The server shows a Noise key that is not the pinned key.

Fix: if you reinstalled or restored hivemind-core, stop every application that uses the identity. Run the whole command in the error: `hivemind-client --app <name> forget-server --host <address> --port <port>`. Without the address, the command can remove the pin of another server. For an identity that only an HTTP client uses, run `hivemind-client --app <name> forget-server`, which lists the pin and does not remove it. If the identity stores no address, add `--host <address>` and `--port <port>`. Then run `hivemind-client --app <name> forget-server --pinned-key <key>`, without `--host` and `--port`. Wait one minute, then start the applications again. If the client is refused again, [Forget a server key](security.md#forget-a-server-key) lists the causes.

If you did not reinstall or restore it, find out which machine answers at that address before you trust it. [Security](security.md#server-key-pinning) has the details.

## The pinned server offers no protocol 3

```text
ConnectionRefusedError: HiveMind refused this identity: the server at <host>:<port> offers no handshake that can check its pinned key. Another machine may be answering at this address. Run 'hivemind-client --app <name> forget-server --host <host> --port <port>' only if this server must keep a release without protocol 3
```

The client used the encrypted handshake of protocol 3 with this server before, and stored (pinned) the key of the server. The machine that answers does not offer protocol 3, so the client cannot check the key.

Find the case that applies:

- You installed an older hivemind-core by accident, for example 4.0.0, or you installed hivemind-core again without `--prerelease=allow`, which can select 4.0.0. Do not run the command in the error. In the Python environment of hivemind-core on the server, run `uv pip show hivemind-core` to see the version. Upgrade it with `uv pip install -U --prerelease=allow hivemind-core`. If the server uses `hivemind-http-protocol`, add that name to the command. Then restart hivemind-core and the application. If the error then says that the key does not match the pinned key, follow [The server key changed](#the-server-key-changed).
- You must keep the older release. Follow [A pinned server without protocol 3](security.md#a-pinned-server-without-protocol-3).
- Your server has a new address, and another machine has the old one. Follow [When the server moves](security.md#when-the-server-moves). Do not remove the pin.
- You did not change the server. Find out which machine answers at that address, for example in the device list of your router, and keep the pin. If it is your server, look at the version of hivemind-core as in the first case.

If the error contains `its settings prevent the protocol 3 handshake`, the server is not the cause. Set a password, and set `max_protocol_version` to 3 in the application. Do not remove the pin.

[A pinned server without protocol 3](security.md#a-pinned-server-without-protocol-3) has the details.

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
