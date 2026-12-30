# AGENTS.md: hivemind-websocket-client

## Purpose

`hivemind-websocket-client` (PyPI `hivemind-bus-client`, module `hivemind_bus_client`) is a Python client of the HiveMind wire protocol, with a command line client. It adds the Noise handshake, encrypted frames and the HiveMind message types to the OVOS bus client. hivemind-core and the satellites import it, so a wire-format change must stay compatible with them.

## Repository map

| Path | Content |
| :--- | :--- |
| `hivemind_bus_client/client.py` | `HiveMessageBusClient`, the sync WebSocket client |
| `hivemind_bus_client/async_client.py` | `AsyncHiveMessageBusClient` (needs the `async` extra) |
| `hivemind_bus_client/http_client.py` | `HiveMindHTTPClient` |
| `hivemind_bus_client/protocol.py` | `HiveMindSlaveProtocol`: handshake, routing handlers, key pinning |
| `hivemind_bus_client/noise.py` | Noise XXpsk2 and KKpsk0, transport framing, PSK cache |
| `hivemind_bus_client/message.py` | `HiveMessage`, `HiveMessageType`, payload rules |
| `hivemind_bus_client/serialization.py` | Binary frame encode and decode |
| `hivemind_bus_client/encryption.py` | Legacy ciphers, JSON encodings, INTERCOM encryption |
| `hivemind_bus_client/identity.py` | `NodeIdentity` and the shared-file rules |
| `hivemind_bus_client/scripts.py` | The `hivemind-client` CLI |
| `tests/`, `tests/e2e/` | Unit tests, and end-to-end tests with servers in the test process (hivescope) |
| `docs/` | User docs, start at `docs/index.md`. `docs/img/` holds the figure scripts. |

## Setup, tests and lint

```bash
uv venv .venv
uv pip install --python .venv/bin/python --prerelease=allow -e ".[test,e2e]"
.venv/bin/python -m pytest tests --ignore=tests/e2e -q   # unit suite
.venv/bin/python -m pytest tests/e2e -q                  # e2e, no running server needed
ruff check .                                             # .github/workflows/lint.yml
python3 docs/check_examples.py                           # docs tables against the source
```

`.github/workflows/build-tests.yml` runs `tests/` with the `test,e2e` extras. Never install into a shared venv.

## Rules that the code and the tests enforce

- A change to `protocol.py`, `message.py`, `serialization.py`, `encryption.py` or `noise.py` stays compatible with deployed servers and satellites.
- `connect()` on the sync and async clients takes `handshake_max_retries` and passes it to `wait_for_handshake()`. Keep this bound.
- A refusal never stops the sync client. After close code `AUTH_REJECTED_CLOSE_CODE = 1008`, a failed Noise password or a changed server key, it logs the reason and tries again after `REFUSED_RETRY_INTERVAL` or more. Keep that interval at 60 seconds or more. In 60 seconds, hivemind-core blocks an access key after 5 failed handshakes and an IP address after 20, and one refusal can cost two (`KKpsk0`, then `XXpsk2`).
- A 1008 on an established session is not a refusal: the sync client reconnects with the short delay, and the async client only emits `close`. After `XXpsk2`, a session is established when the first frame of the server arrives (`NoiseTransport.peer_confirmed`).
- A pinned server key never changes by itself. The client refuses a server with another key each time. `hivemind-client forget-server` or `NodeIdentity.forget_noise_key()` removes it.
- `NodeIdentity` without `app_name` never creates `~/.config/hivemind/_identity.json`. Only an explicit `identity_file=` or `hivemind-client --shared` does (HIVEMIND-CRYPTO-1 §2).
- `NodeIdentity` refuses an identity file that exists but does not parse (`IdentityFileCorrupted`).
- A regression test fails before the fix and passes after it.

## Conventions

- Draft pull requests into `dev`. Conventional commits, `feat:` only for a capability that users see.
- Floor pins in `pyproject.toml`, no lockfiles. License Apache-2.0, checked by `.github/workflows/license_check.yml`.
- Each pull request, issue and comment that an agent writes starts with an AI disclosure that names the model.
