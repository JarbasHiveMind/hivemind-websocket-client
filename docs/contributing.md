# Contributing
<!-- agent-hint
covers: the development setup, the unit and e2e test suites, the docs figure, and the rules for a change
source: pyproject.toml, tests/, tests/e2e/conftest.py, .github/workflows/build-tests.yml, .github/workflows/lint.yml, docs/img/
generated: no
verify: python3 docs/check_examples.py
see: index.md
-->

This page sets up a development environment, runs the tests, and lists the rules that a change must keep.

## Example

```bash
git clone https://github.com/JarbasHiveMind/hivemind-websocket-client
cd hivemind-websocket-client
uv venv .venv
uv pip install --python .venv/bin/python --prerelease=allow -e ".[test,e2e]"
.venv/bin/python -m pytest tests --ignore=tests/e2e -q
```

## Steps

1. Make a virtual environment in the clone, and install the package in editable mode with the `test` extra. Add `e2e` for the end-to-end suite.
2. Run the unit suite: `python -m pytest tests --ignore=tests/e2e -q`.
3. Run the end-to-end suite: `python -m pytest tests/e2e -q`. It starts real hivemind-core masters in the test process through hivescope, so it needs no running server. `tests/e2e/conftest.py` points the XDG folders at a temporary folder, so the tests do not touch your `~/.config/hivemind`. The `e2e` extra can accept a hivemind-core version that fails these tests ([issue #466](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/466)).
4. Run `ruff check .`, the command of the lint workflow.
5. Open a pull request against `dev`. CI runs `tests/` with the `test` and `e2e` extras on the Python versions that `.github/workflows/build-tests.yml` lists.

## Extras

| Extra | Contents | Use |
| :--- | :--- | :--- |
| `async` | `websockets` | `AsyncHiveMessageBusClient` |
| `test` | `pytest`, `pytest-asyncio`, `pytest-cov`, `websockets` | The unit suite |
| `dev` | `pytest`, `pytest-asyncio`, `pytest-cov`, `websockets` | The unit suite |
| `e2e` | `hivescope`, `hivemind-core`, `hivemind-http-protocol`, `hivemind-websocket-protocol` | The end-to-end suite |
| `benchmark` | `websockets`, `psutil` | The scripts in `benchmarks/` |

## Test without a server

`hivemind_bus_client.fakebus.AsyncFakeHiveMessageBus` has methods of `AsyncHiveMessageBusClient` with no network, and records what it sends in `emitted`. It has no `wait_for_payload_response`. Use it in a unit test of code that takes an async client.

## The docs figure

The size figure on [Messages](messages.md#serialization) comes from two scripts. Run them from the repository root after a change to the serialization or the encodings:

```bash
.venv/bin/python docs/img/measure_encoding_sizes.py
uv pip install --python .venv/bin/python matplotlib
.venv/bin/python docs/img/plot_encoding_sizes.py
```

The first script writes `docs/img/encoding-sizes-results.json`. The second writes `encoding-sizes.json`, `encoding-sizes.svg` and `encoding-sizes-dark.svg`. Commit all of them.

## Rules for a change

- This library is the reference client of the HiveMind wire protocol. A change to `protocol.py`, `message.py`, `serialization.py`, `encryption.py` or `noise.py` must stay compatible with deployed servers and satellites.
- A refusal does not stop the sync client. It waits `REFUSED_RETRY_INTERVAL` seconds or more before the next attempt. Do not make this interval shorter than 60 seconds, because in 60 seconds hivemind-core blocks an access key after 5 failed handshakes and an IP address after 20. One refusal can cost two failed handshakes. A 1008 close on an established session is not a refusal, and the client reconnects after a few seconds.
- `connect()` keeps its `handshake_max_retries` argument. Do not remove the bound.
- `NodeIdentity` refuses an identity file that does not parse. Do not relax that check: a silent fallback loses the credentials, the pinned server keys and the trusted keys. When the lost file held a `name` or a `noise_key`, it also changes the Noise key. Every peer that pinned the old key then refuses the node.
- A regression test fails before the fix and passes after it.
- Dependencies use floor pins in `pyproject.toml`. Do not add lockfiles.
- `docs/check_examples.py` compares the tables of these pages with the source. Run it after a change to a documented name or default.

---
[← Troubleshooting](troubleshooting.md) · [Home](index.md)
