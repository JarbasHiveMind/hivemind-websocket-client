# HiveMind Bus Client
<!-- agent-hint
covers: what the library does, how to install it, one quickstart, and the links into docs/
source: pyproject.toml, hivemind_bus_client/client.py, hivemind_bus_client/scripts.py
generated: no
verify: python3 docs/check_examples.py
see: docs/index.md
-->

`hivemind-bus-client` is a Python library and command line client for [hivemind-core](https://github.com/JarbasHiveMind/HiveMind-core). A program uses it to exchange OVOS bus messages with a HiveMind server over an encrypted session. It adds a Noise handshake and the HiveMind message types to the OVOS bus client.

## Install

```bash
uv pip install --prerelease=allow hivemind-bus-client
```

The `--prerelease=allow` flag is necessary, because the stable release 0.4.4 does not have the Noise handshake or the async client.

`AsyncHiveMessageBusClient` needs the `async` extra, which adds `websockets`:

```bash
uv pip install --prerelease=allow "hivemind-bus-client[async]"
```

## Quickstart

The server is hivemind-core. Its stable release 4.0.0 needs a `hivemind-bus-client` below 1.0.0, so install a prerelease of hivemind-core too.

On the server, register the client:

```bash
hivemind-core add-client --name docs-sat --access-key docs-key-0123 \
    --password "correct-horse-battery-staple-docs" --allow recognizer_loop:utterance
```

On the satellite, store the credentials under an application name, then test them:

```bash
hivemind-client --app docs-sat set-identity --key docs-key-0123 \
    --password "correct-horse-battery-staple-docs" --host 192.168.1.10 --port 5678
hivemind-client --app docs-sat test-identity
```

The second command prints `== Identity successfully connected to HiveMind!`. Then send an utterance from Python. The program prints each `speak` answer:

```python
import time

from ovos_bus_client.message import Message
from hivemind_bus_client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity

client = HiveMessageBusClient(identity=NodeIdentity(app_name="docs-sat"))
client.on_mycroft("speak", lambda m: print(m.data["utterance"]))
client.connect(handshake_max_retries=3)
client.emit_mycroft(Message("recognizer_loop:utterance",
                            {"utterances": ["what time is it"]}))
time.sleep(10)
client.close()
```

## Documentation

| Page | What you get there |
| :--- | :--- |
| [Docs index](docs/index.md) | The reading order and the wire size of each encoding |
| [Install and connect](docs/install-and-connect.md) | A local server, then a sync and an async round trip |
| [Identity](docs/identity.md) | Where credentials and keys live, and the shared-file refusal |
| [CLI reference](docs/cli.md) | Every `hivemind-client` command and option |
| [Messages](docs/messages.md) | Message types, payload rules, serialization and decorators |
| [Routing and peers](docs/routing-and-peers.md) | INTERCOM, trusted keys, QUERY, CASCADE and the hive map |
| [Wire format](docs/wire-format.md) | The bit layout of a binary frame |
| [Security](docs/security.md) | Noise XXpsk2 and KKpsk0, key pinning, TLS and the PSK cache |
| [HTTP client](docs/polling-client.md) | `HiveMindHTTPClient` for a server that serves HTTP |
| [Troubleshooting](docs/troubleshooting.md) | Each error message, its cause and the fix |
| [Contributing](docs/contributing.md) | Setup, tests and the rules for a change |
| [Client library guide](https://jarbashivemind.github.io/HiveMind-community-docs/developers/client-library/) | The guide to this library in the HiveMind community docs |

## License

Apache-2.0. See [LICENSE.md](LICENSE.md).
