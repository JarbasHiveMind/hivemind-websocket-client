# HiveMind Bus Client documentation
<!-- agent-hint
covers: the reading order of the docs and one line for each page
source: docs/, docs/img/encoding-sizes-results.json
generated: no
verify: python3 docs/check_examples.py
see: ../README.md
-->

`hivemind-bus-client` connects a Python program to a HiveMind server over an encrypted session and carries OVOS bus messages in both directions.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/encoding-sizes-dark.svg">
  <img alt="Wire size of one BUS message: the compressed binary frame is 119 bytes, JSON text is 276 bytes, and the legacy JSON-HEX encoding is 658 bytes, the largest." src="img/encoding-sizes.svg">
</picture>

`img/measure_encoding_sizes.py` writes `img/encoding-sizes-results.json`, and `img/plot_encoding_sizes.py` makes this figure from it. [Messages](messages.md#serialization) explains each encoding.

## Quickstart

Register the client on the server first, as [Install and connect](install-and-connect.md#steps) shows. Then run these commands on the satellite:

```bash
uv pip install --prerelease=allow hivemind-bus-client
hivemind-client --app docs-sat set-identity --key docs-key-0123 \
    --password "correct-horse-battery-staple-docs" --host 192.168.1.10 --port 5678
hivemind-client --app docs-sat test-identity
```

The last command prints `== Identity successfully connected to HiveMind!` when the server accepts the identity.

## Pages

| Page | What you get there |
| :--- | :--- |
| [Install and connect](install-and-connect.md) | A local server, then a sync and an async round trip, with the connect flow |
| [Identity](identity.md) | `NodeIdentity(app_name=...)`, the shared file, `--app` and `--shared`, and the refusal |
| [CLI reference](cli.md) | Every `hivemind-client` command and its options |
| [Messages](messages.md) | `HiveMessage` types, payload rules, binary payloads, encodings and decorators |
| [Routing and peers](routing-and-peers.md) | INTERCOM to one peer, the trusted keys, QUERY, CASCADE and the PING map |
| [Wire format](wire-format.md) | The bit layout of a binary frame and the rules for an encoder in another language |
| [Security](security.md) | The Noise XXpsk2 and KKpsk0 handshakes, key pinning, TLS and the PSK cache |
| [HTTP client](polling-client.md) | `HiveMindHTTPClient` for a server that runs the HTTP network protocol |
| [Troubleshooting](troubleshooting.md) | Each error you can see, what causes it and what to do |
| [Contributing](contributing.md) | Development setup, the test suites and the repository rules |
