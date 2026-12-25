# CLI reference
<!-- agent-hint
covers: every hivemind-client command, its options, and its real output
source: hivemind_bus_client/scripts.py, pyproject.toml:[project.scripts]
generated: no
verify: diff <(hivemind-client --help 2>/dev/null | sed -n '/^Commands:/,$p') <(awk '/^Commands:/{f=1} f&&/^```/{exit} f' docs/cli.md)
see: messages.md
-->

`hivemind-client` stores a node identity and sends single messages to a hub from the shell. This page lists each command with its options and the output of a real run.

## Example

```bash
hivemind-client --app docs-sat test-identity
```

```text
== Identity successfully connected to HiveMind!
```

## Steps

1. Choose the identity with a group option before the subcommand: `--app <name>` for the application's own file, or `--shared` for the shared file. With neither, the CLI reads the shared file when it exists. When it does not exist, the commands that connect use the file of the application `hivemind-client`, and `set-identity` refuses to create the shared file. [Identity](identity.md) explains the three cases.
2. Store the credentials once with `set-identity`.
3. Run the other commands. Each one reads the key, password, host, port and site from the identity. An option on the command line takes precedence over the identity.

## Group options

```text
Usage: hivemind-client [OPTIONS] COMMAND [ARGS]...

Options:
  --app TEXT  application name: use the identity in ~/.config/hivemind/<app>/
              instead of the shared ~/.config/hivemind/_identity.json
  --shared    use the shared ~/.config/hivemind/_identity.json, and create it
              if it does not exist. Sharing one identity across applications
              is a provisioning choice a deployer makes explicitly (HIVEMIND-
              CRYPTO-1 §2); without this flag and without --app, an existing
              shared file is read but a new one is never created
  --help      Show this message and exit.

Commands:
  escalate       escalate a single mycroft message
  forget-server  forget the pinned encryption key of a hivemind-core
  ping           Send a PING and display the reachable hive map.
  propagate      propagate a single mycroft message
  reset-pgp      recreate the private RSA key for inter-node communication
  send-mycroft   send a single mycroft message
  set-identity   persist node identity / credentials
  terminal       simple cli interface to inject utterances and print speech
  test-identity  test if Identity file can connect to HiveMind
```

When you give both `--app` and `--shared`, `--app` wins.

## set-identity

Writes the credentials to the identity file. It needs at least one option. The first run makes an RSA key pair and prints the public key.

| Option | Effect |
| :--- | :--- |
| `--key TEXT` | Access key |
| `--password TEXT` | Password. It must be valid UTF-8 text. A changed password also clears the Noise PSK cache. |
| `--host TEXT` | Hub host. `ws://` is added when the scheme is missing. |
| `--port INTEGER` | Hub port. Without it, the stored port, then 5678. |
| `--siteid TEXT` | Site identifier |

```bash
hivemind-client --app docs-sat set-identity --key docs-key-0123 \
    --password "correct-horse-battery-staple-docs" \
    --host 127.0.0.1 --port 15678 --siteid kitchen
```

```text
PUBKEY: -----BEGIN PUBLIC KEY-----
...
-----END PUBLIC KEY-----
identity saved: /home/user/hm-demo/config/hivemind/docs-sat/_identity.json
```

With `--app`, the write always goes to the application's own file, also when the application reads the shared file as a fallback. In that case, the command first copies the credentials, the pinned server keys and the Noise key of the shared file, so the application connects as before. The shared file does not change. With a new access key in `--key`, the command copies nothing.

hivemind-core accepts one Noise key for each access key, and an identity gets its Noise key at its first connection. When the shared identity did not connect yet, the command stops before it writes. Connect one time first, or give the application its own access key, with `--key`, `--password` and `--host`.

## test-identity

Connects with the stored identity and reports the result. `--timeout FLOAT` (default 30) bounds the wait. The command retries the handshake `max(1, timeout // 5)` times.

```text
== Identity successfully connected to HiveMind!
```

A refused access key exits with an error that names the fix:

```text
Error: HiveMind refused this identity: invalid api key
Check the access key and password with 'hivemind-client set-identity', and confirm the client is registered on the server with 'hivemind-core list-clients'.
```

[Troubleshooting](troubleshooting.md) lists the other failures.

## send-mycroft

Connects, sends one OVOS message in a `BUS` envelope, and disconnects. `--msg` is the message type and `--payload` is the `message.data` as JSON. Both are needed.

```bash
hivemind-client --app docs-sat send-mycroft --msg recognizer_loop:utterance \
    --payload '{"utterances": ["hi"]}'
```

```text
== connected to HiveMind
```

When hivemind-core denies the message or ends the connection, the command prints the reason and stops with exit code 1. The same applies to `escalate` and `propagate`. All the commands print `== connected to HiveMind` only after the server accepted the identity.

## escalate and propagate

Each sends one OVOS message, wrapped as `ESCALATE(BUS(message))` or `PROPAGATE(BUS(message))`. They take the same options as `send-mycroft`. `--siteid` sets `target_site_id` on the outer envelope. A node delivers the inner `BUS` message to its bus only when its site matches, so pass the site of the target. The hub must allow the client to send these types (`hivemind-core allow-escalate`, `hivemind-core allow-propagate`).

## ping

Sends a `PING` flood inside a `PROPAGATE` envelope, collects the answers for `--timeout` seconds (default 5), and prints the hive map. `--json` prints the map as JSON.

```bash
hivemind-client --app docs-sat ping --timeout 3
```

```text
== connected to HiveMind, sending PING (timeout=3.0s)
  PING from -----BEGIN PUBLIC KEY-----
...
-----END PUBLIC KEY-----  site=hub

== Hive Map ==
[self] unnamed-node::fbb8b36d
└── key:3c5bff6b9445  site=hub  latency=0ms
```

## terminal

Opens an interactive prompt. Each line you type goes to the hub as `recognizer_loop:utterance`, and each `speak` answer prints with `> `. Press Ctrl+C to stop. It takes the connection options of `send-mycroft` without `--msg` and `--payload`.

The command prints one line for each fault:

| Fault | Result |
| :--- | :--- |
| hivemind-core denied the message type | Prints the `hivemind-core allow-msg` command for that type, once for each type. Get the client ID from `hivemind-core list-clients`. |
| No connection when you press Enter | Prints `not sent`. Type the question again after the line `== connected to HiveMind again`. |
| The connection is lost | Prints the reason, when the server gave one. The client tries to connect again. |
| `client Noise static key contradicts the pinned key` | hivemind-core accepts only the identity that used the access key first. Stops with exit code 1. Use a new access key for this application, or run `hivemind-core reset-noise-pin <client id>` on the server. |
| The server closes two connections in a row with code 1008 | Prints each reason and stops with exit code 1. The cause can be another application that uses the same access key, also when the reason is `invalid message`. |
| No server at the address | Prints `no connection to <host>:<port> yet` and continues to try. |
| hivemind-core refused the access key or the password | Prints the reason and stops with exit code 1. |
| `too many failed handshakes` | Stops with exit code 1. Correct the password, or give the application its own access key. Then wait 60 seconds, which is the default of `handshake_failure_window` in hivemind-core. |
| `wss://` address of a server with no TLS | Stops with exit code 1 after 10 seconds at most. Use `ws://`. |

When the connection is lost and hivemind-core refuses the client later, the command prints the reason at once and stops after you press Enter.

## forget-server

Drops the pinned Noise key of a hub, so that the next connection trusts the key it sees. `--host` and `--port` default to the identity. [Security](security.md#forget-a-server-key) tells you when to use it.

```bash
hivemind-client --app docs-sat forget-server
```

```text
forgot pinned key for 127.0.0.1:15678
the next connection will trust and pin the key it sees
```

It also removes a pin with the same key under the server `node_id`, where the HTTP client pins it, and prints that. When no pin exists for that host and port, it removes nothing and lists the pins that do exist:

```text
no pinned key for 127.0.0.1:15678
pinned servers: none
these pins are stored under a server node_id, which does not tell the address. To forget one, name its key:
  --pinned-key 553e1edb05949a98...  (node_id: '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQE...\n-----END PUBLIC KEY-----')
```

`--pinned-key <key>` removes the `node_id` pin that holds that key. An empty key is an error, and the option cannot be combined with `--host` or `--port`.

## reset-pgp

Makes a new RSA key pair, prints the public key and saves the identity. With `--app`, the key goes to the application's own folder. [set-identity](#set-identity) tells what the command copies when the application reads the shared file. Peers that trust the old public key for INTERCOM must get the new one.

## Connection options

`terminal`, `send-mycroft`, `escalate`, `propagate` and `ping` share these options:

| Option | Default |
| :--- | :--- |
| `--key TEXT` | `access_key` of the identity |
| `--password TEXT` | `password` of the identity |
| `--host TEXT` | `default_master` of the identity |
| `--port INTEGER` | `default_port` of the identity, then 5678 |
| `--siteid TEXT` | `site_id` of the identity, then `unknown` |

Without a key, a password or a host, these commands print `Error: NodeIdentity not set, please pass key/password/host or call 'hivemind-client set-identity'` and stop with exit code 1. An empty host in the identity counts as no host.

---
[← Identity](identity.md) · [Home](index.md) · [Messages →](messages.md)
