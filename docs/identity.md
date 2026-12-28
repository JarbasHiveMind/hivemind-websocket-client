# Identity
<!-- agent-hint
covers: where a node keeps its credentials and keys, NodeIdentity(app_name=...), the shared file, --app and --shared, and the refusal to create the shared file
source: hivemind_bus_client/identity.py:NodeIdentity, hivemind_bus_client/scripts.py:_node_identity
generated: no
verify: python3 docs/check_examples.py
see: cli.md
-->

A node identity holds the credentials that reach a server and the keys that prove who the node is. This page tells you where each application keeps its identity, and what to do when the library refuses to write one.

## Example

Give each application its own name. The identity then lives in `~/.config/hivemind/<app_name>/`:

```bash
hivemind-client --app docs-sat set-identity --key docs-key-0123 \
    --password "correct-horse-battery-staple-docs" \
    --host 192.168.1.10 --port 5678 --siteid kitchen
```

The first run makes an RSA key pair and prints the public key. Each run prints `identity saved:` with the path of the file.

The application reads the same file in Python:

```python
from hivemind_bus_client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity

client = HiveMessageBusClient(identity=NodeIdentity(app_name="docs-sat"))
```

## Steps

1. Pick an application name. It is one path segment: letters, digits, `.`, `_` or `-`, starts with a letter or a digit, and has at most 64 characters. Another name raises:

   ```text
   ValueError: app_name must be letters, digits, '.', '_' or '-', start with a letter or digit, and be at most 64 characters: 'bad/name'
   ```

2. Write the identity with `hivemind-client --app <name> set-identity`. Put `--app` before the subcommand, because it is an option of the command group.

3. Pass `NodeIdentity(app_name="<name>")` to the client.

4. Optional: run `hivemind-client --app <name> test-identity` to check the credentials against the server.

## The identity folder

After a first connection, the folder of `docs-sat` holds these files:

```text
~/.config/hivemind/docs-sat/
├── _identity.json                 credentials, public key, pinned server keys
├── HiveMindComs.pem               RSA private key, made by set-identity or reset-pgp
├── unnamed-node_noise.key         Noise static X25519 private key
└── unnamed-node_noise_psks.json   Noise PSK cache of the stored password, see security.md
```

The Noise key file is named after `name` in the identity. With no `name`, the name is `unnamed-node`. `XDG_CONFIG_HOME` moves the base folder.

`_identity.json` holds these keys:

| Key | Set by | Use |
| :--- | :--- | :--- |
| `access_key` | `set-identity --key` | Identifies the client to the server |
| `password` | `set-identity --password` | Input of the Noise PSK |
| `default_master` | `set-identity --host` | Server URL, `ws://` is added when the scheme is missing |
| `default_port` | `set-identity --port` | Server port, 5678 when not given |
| `site_id` | `set-identity --siteid` | Site of the node in `message.context` |
| `public_key`, `secret_key` | `set-identity`, `reset-pgp` | RSA key pair for INTERCOM. The client sends the public key to the server |
| `name` | your code | Node label, and the stem of the Noise key file name |
| `noise_key` | your code | Path of the Noise static key, when not the default |
| `pinned_noise_keys` | first handshake | Server Noise keys, see [Security](security.md#server-key-pinning) |
| `trusted_keys` | `add_trusted_key()` | Peers whose INTERCOM messages reach the bus |

The client reads the credentials from the identity only as a fallback. It never writes the credentials that you pass back to the identity, and it keeps the Noise PSK of a passed password in memory only.

## The shared file

The shared file is `~/.config/hivemind/_identity.json`. HIVEMIND-CRYPTO-1 §2 says that two applications of one user must not present one identifier and one static key. So the library treats the shared file as a choice that a deployer makes, never as a default:

| How you build the identity | Own file exists | Shared file exists | Result |
| :--- | :--- | :--- | :--- |
| `NodeIdentity(app_name="x")` | yes | any | Uses the own file. |
| `NodeIdentity(app_name="x")` | no | yes | Reads the shared file and logs a warning. `uses_shared_fallback` is `True`. |
| `NodeIdentity(app_name="x")` | no | no | Uses the own file, which `save()` creates. |
| `NodeIdentity(app_name="x", shared_fallback=False)` | any | any | Always uses the own file. |
| `NodeIdentity()` | not applicable | yes | Reads the shared file and logs a warning. |
| `NodeIdentity()` | not applicable | no | Refuses to create the shared file. |

`identity_file=` takes a storage object such as `JsonConfigXDG`, not a path string ([issue #443](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/443)). Do not pass `app_name` with it, because that raises `ValueError`.

The first `save()` of an application that reads the shared file gives it its own file and leaves the shared file as it is. The new file has the shared values and the changes of the application, and it names the same Noise key file, because hivemind-core accepts one Noise key for each access key. With another access key, the application gets another Noise key. `create_keys()` writes the RSA key to the folder of the application and changes the identity in memory, so call `save()` after it. A server key that the client pins goes to the shared file until the application has its own file.

After that save, `hivemind-client --shared set-identity` does not change the values of the application. Change its values with `hivemind-client --app <name> set-identity`.

A client built without `identity=` uses the shared file and logs a warning.

### Provision the shared file

`--shared` makes the CLI write the shared file, and create it when it does not exist. Use it when one identity for all applications is what you want. hivemind-core before 5.3.16a1 reads this file. From 5.3.16a1, hivemind-core uses `NodeIdentity(app_name="hivemind-core")` and makes its own key.

```bash
hivemind-client --shared set-identity --siteid server
```

`--shared` is in `hivemind-bus-client` 1.3.0a1 and later. Like `--app`, it goes before the subcommand.

### The command line without `--app`

When there is no `--app`, no `--shared` and no shared file, each `hivemind-client` command that connects uses `NodeIdentity(app_name="hivemind-client")`. So a first command with `--key`, `--password` and `--host` works on a new machine. When a shared file exists, the command reads that file.

## The refusal

With no `app_name` and no shared file, `save()`, `create_keys()` and `connect()` raise `ValueError` before they write anything. The error is `SharedIdentityRefused`, a subclass of `ValueError`. Its message starts with `refusing to create`, `refusing to write a private key beside` or `refusing to pin a server key in`, and names the shared file. To fix it, do one of these:

- Give the application a name: `NodeIdentity(app_name="<your-app>")`, and `hivemind-client --app <your-app> set-identity ...`.
- Make the shared file on purpose: `hivemind-client --shared set-identity ...`.

## A damaged identity file

An identity file that exists but does not parse stops the node. The library does not make a new identity in its place. A new identity has no credentials and no pinned server keys. It can also have another Noise key, and each server that pinned the old key then refuses the node. The error is `IdentityFileCorrupted`, and its message ends with `restore it from a backup or delete it to start over as a new node.`

Restore the file from a backup. If you delete it, the node loses its credentials, its pinned server keys and its trusted keys. The Noise key is in a separate file. The node uses that file again when the deleted identity had no `name` and no `noise_key`. When the identity had one of these values, set it again in the new file. If the node gets another Noise key, run `hivemind-core reset-noise-pin` on the server, because the server pinned the old key.

---
[← Install and connect](install-and-connect.md) · [Home](index.md) · [CLI reference →](cli.md)
