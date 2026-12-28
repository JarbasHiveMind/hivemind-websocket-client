# Routing and peers
<!-- agent-hint
covers: peer-to-peer INTERCOM, the trusted keys, BROADCAST and PROPAGATE delivery, QUERY, CASCADE with cascade_select_callback, and the PING map with HiveMapper and NodeInfo
source: hivemind_bus_client/client.py:emit_intercom, hivemind_bus_client/protocol.py:HiveMindSlaveProtocol, hivemind_bus_client/protocol.py:CascadeAggregator, hivemind_bus_client/identity.py:add_trusted_key, hivemind_bus_client/hive_map.py
generated: no
verify: python3 docs/check_examples.py
see: messages.md
-->

A node can send a message to one peer, ask the mesh a question, collect answers from many nodes, and map the nodes that it can reach. This page shows each of these operations.

## Before you start

Do steps 1 to 5 of [Install and connect](install-and-connect.md#steps). The responder of step 5 must run. Then register a second client, `docs-peer`, and store its identity:

```bash
hivemind-core add-client --name docs-peer --access-key docs-peer-key-0123 \
    --password "correct-horse-battery-staple-docs-peer" \
    --allow recognizer_loop:utterance
hivemind-client --app docs-peer set-identity --key docs-peer-key-0123 \
    --password "correct-horse-battery-staple-docs-peer" \
    --host 127.0.0.1 --port 5678 --siteid peer
```

`set-identity` also makes the RSA key pair of the node. INTERCOM and the PING map use this key.

## What reaches your bus

A message that the client accepts goes on the bus that you give to `connect(bus=...)`.

| Envelope | The `BUS` message goes on your bus when |
| :--- | :--- |
| `BUS` | It comes from the server |
| `BROADCAST` | `target_site_id` equals the site of the client |
| `PROPAGATE` | Not by default |
| `QUERY` | It is the answer to your question |
| `CASCADE` | It is the selected answer to your question |
| `INTERCOM` | The signature verifies, see [INTERCOM](#intercom) |

## INTERCOM

INTERCOM sends one message to one peer, end to end. `emit_intercom(message, pubkey)` encrypts the message with a random AES-256 key, encrypts that key with the RSA public key of the receiver, and signs the ciphertext with the private key of the sender. The client sends the result inside a `PROPAGATE`, so every node forwards it. Only the receiver can decrypt it. Give `pubkey` as a PEM string: with bytes or an `RsaKey`, the message carries no address, and a satellite drops it by default.

The receiver delivers the message to its bus only when the signature verifies against a key in its `trusted_keys`, or against the key of the server that it is connected to. The example trusts the sender and sends one message:

```python
import time

from ovos_bus_client.message import Message
from ovos_utils.fakebus import FakeBus
from hivemind_bus_client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType

sat_id = NodeIdentity(app_name="docs-sat")
peer_id = NodeIdentity(app_name="docs-peer")

# the receiver accepts INTERCOM only from a key it trusts
peer_id.add_trusted_key("docs-sat", sat_id.public_key)

peer_bus = FakeBus()
peer_bus.on("speak", lambda m: print("peer got:", m.data["utterance"]))

peer = HiveMessageBusClient(identity=peer_id)
peer.connect(bus=peer_bus, handshake_max_retries=3)
sat = HiveMessageBusClient(identity=sat_id)
sat.connect(handshake_max_retries=3)

secret = HiveMessage(HiveMessageType.BUS, Message("speak", {"utterance": "for your eyes only"}))
sat.emit_intercom(secret, peer_id.public_key)
time.sleep(2)

sat.close()
peer.close()
```

When the signature matches no trusted key, the receiver logs `dropping INTERCOM whose signature matches no trusted key` and drops the message.

## Trusted keys

`NodeIdentity` keeps the trusted peers as a map from an alias to a public key:

| Call | Result |
| :--- | :--- |
| `add_trusted_key(alias, pubkey)` | `True`, or `False` when the alias is already in the map |
| `remove_trusted_key(alias)` | `True`, or `False` when the alias is not in the map |
| `is_trusted_key(pubkey)` | `True` when the key is in the map |
| `get_trusted_alias(pubkey)` | The alias of the key, or `None` |
| `trusted_keys` | The full map. Set it to replace the map |

These calls change the identity in memory only. Call `identity.save()` to write the map to `_identity.json`. The trusted keys control which INTERCOM messages reach the bus of the node.

## QUERY

A `QUERY` asks the mesh one question and takes the first node that answers. hivemind-core gives the utterance to its agent. When the agent answers, the server sends each answer chunk back as a `QUERY` response that holds a `speak` message, then a `QUERY` that holds `hive.query.complete`. When the agent has no answer, the server sends the `QUERY` to its own master. A server with no master answers `hive.query.timeout`. The client needs `can_escalate`, which is on by default, and the grant for the utterance type.

```python
from ovos_bus_client.message import Message
from ovos_utils.fakebus import FakeBus
from hivemind_bus_client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType

bus = FakeBus()
bus.on("speak", lambda m: print("answer:", m.data["utterance"]))

client = HiveMessageBusClient(identity=NodeIdentity(app_name="docs-sat"))
client.connect(bus=bus, handshake_max_retries=3)

query = HiveMessage(HiveMessageType.QUERY,
                    HiveMessage(HiveMessageType.BUS,
                                Message("recognizer_loop:utterance",
                                        {"utterances": ["what time is it"]})))
answer = client.wait_for_response(query, reply_type=HiveMessageType.QUERY, timeout=10)
if answer is not None:
    print(answer.payload.payload.msg_type)
client.close()
```

A plain `on_mycroft` handler does not see a `QUERY` answer ([issue #343](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/343)). The client puts each answer chunk on the bus that you give to `connect(bus=...)`, as in the example.

The sync `emit()` of a `QUERY` starts a timer of `client.protocol.query_timeout` seconds (default 30). Each answer chunk starts the timer again, and `hive.query.complete` stops it. When the timer runs out, the client puts `hive.query.timeout` with `"error": "no_answer"` on its bus. Set `query_timeout` to `0` to wait with no limit.

## CASCADE

A `CASCADE` asks the mesh one question and collects the answers of all the nodes that answer. The client keeps the answers for `client.protocol.cascade_timeout` seconds (default 5) after the first one. Each question has its own list and its own wait. Then the client gives the list to `client.protocol.cascade_select_callback`. The callback returns one message of the list, and that message selects the node that sent it. Without a callback, the client picks one message at random. When the callback returns `None`, nothing goes on the bus. The client needs `can_propagate`, which is on by default.

`client.protocol.hive_mapper` is `None` until the application sets it, or until a `PING` arrives. With a `None` mapper, the client waits the full `cascade_timeout`. When the client receives a `PING`, it makes an empty mapper, and then the callback can get one answer at a time ([issue #414](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/414)).

A node can send its answer in parts, and each part is one message of the list. The client puts all the parts of the selected node on its bus, in order, also the parts that arrive after the selection. It ignores the answers of the other nodes.

```python
import time

from ovos_bus_client.message import Message
from ovos_utils.fakebus import FakeBus
from hivemind_bus_client import HiveMessageBusClient
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType


def pick_longest(responses):
    return max(responses, key=lambda r: len(str(r.payload.payload.data.get("utterance") or "")))


bus = FakeBus()
bus.on("speak", lambda m: print("selected:", m.data["utterance"]))

client = HiveMessageBusClient(identity=NodeIdentity(app_name="docs-sat"))
client.connect(bus=bus, handshake_max_retries=3)
client.protocol.cascade_select_callback = pick_longest
client.protocol.cascade_timeout = 2

client.emit(HiveMessage(HiveMessageType.CASCADE,
                        HiveMessage(HiveMessageType.BUS,
                                    Message("recognizer_loop:utterance",
                                            {"utterances": ["tell me a joke"]}))))
time.sleep(4)
client.close()
```

Each element of the list is a `CASCADE` `HiveMessage` whose `payload` is the `BUS` answer. Its `metadata["responder_peer"]` names the node. The `hive.query.complete` message of each node is not in the list.

### Answers from other clients

Another client can answer your question when it has the propagate or the escalate permission. Both are on by default. Its answer can hold any type of bus message. The callback selects a node. It does not filter the messages of that node. When a client labels its answer as a `QUERY`, the callback does not see the answer, and the messages go directly to your bus.

The client drops a `hive.send.upstream` or `hive.send.downstream` message that is the direct content of an answer to a `CASCADE` or a `QUERY`. This filter is not full protection. Do not trust an answer more than you trust every client that can send one.

- Remove the two permissions from each client that you do not trust, on the server that the client connects to. Each nested server has its own list of clients, and `hivemind-core list-clients` shows the ID of each one:

  ```bash
  hivemind-core blacklist-propagate <ID>
  hivemind-core blacklist-escalate <ID>
  ```

  Use both commands. A restart is not necessary. The `BUS` messages of the client, such as its voice requests, continue to work. The server disconnects a blocked client that sends a `PROPAGATE`, `CASCADE`, `ESCALATE` or `QUERY`, and a client replies to a `PING` automatically. To give the permissions back, use `allow-propagate` and `allow-escalate`.
- Give `connect(bus=...)` a `FakeBus` that no other component uses. Copy to other components only the message types that your application needs, for example `speak`.

When one client sends a `CASCADE` request, the server forwards it to the other clients. A satellite ignores the request of another client: it does not answer, and the message inside does not reach its bus. A handler that you register with `client.on(HiveMessageType.CASCADE, handler)` also gets these requests. Return from the handler when `message.metadata.get("is_response")` is not true. Each node that answers sends a `hive.query.complete` message after its last answer. So read `message.payload.payload.data["utterance"]` only when `message.payload.payload.msg_type` is `speak`.

## The hive map

A `PING` inside a `PROPAGATE` travels to every node. Each node answers with its own `PING` that has the same `flood_id`. `HiveMapper` collects these answers into `NodeInfo` records. `hivemind-client ping` does this from the command line ([CLI reference](cli.md#ping)). The same in Python:

```python
import time
import uuid

from hivemind_bus_client import HiveMessageBusClient
from hivemind_bus_client.hive_map import HiveMapper
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType

sat = HiveMessageBusClient(identity=NodeIdentity(app_name="docs-sat"))
sat.connect(handshake_max_retries=3)

mapper = HiveMapper()
flood_id = str(uuid.uuid4())
mapper.start_ping(flood_id)


def on_propagate(outer):
    inner = outer.payload
    if inner.msg_type == HiveMessageType.PING and inner.payload.get("flood_id") == flood_id:
        inner.replace_route(outer.route)
        mapper.on_ping(inner, received_at=time.time())


sat.on(HiveMessageType.PROPAGATE, on_propagate)
sat.emit(HiveMessage(HiveMessageType.PROPAGATE,
                     HiveMessage(HiveMessageType.PING,
                                 {"flood_id": flood_id, "timestamp": time.time(),
                                  "peer": "docs-sat", "site_id": "sat"})))
time.sleep(3)

for info in mapper.nodes.values():
    print(info.peer, info.site_id)

sat.close()
```

The `route` of the outer envelope gives the path. Copy it to the inner `PING` as the example does, or the map has no edges.

`NodeInfo` has these fields:

| Field | Content |
| :--- | :--- |
| `peer` | The label of the node. hivemind-core uses its node ID, a satellite uses `<name>::<session_id>` |
| `site_id` | The site that the node announced, or `None` |
| `timestamp` | The clock of the node when it sent the `PING` |
| `received_at` | The local clock when the `PING` arrived |
| `public_key` | The RSA public key that the node announced |
| `lang` | The language that the node announced |
| `trusted` | `True` after `mark_trusted_nodes()` finds `public_key` in the given map |

`latency_ms` is `received_at` minus `timestamp`, in milliseconds. It compares two different clocks, so it can be wrong or negative. `mapper.to_ascii()` draws the map as a tree, and `mapper.to_json()` gives it as JSON.

---
[← Messages](messages.md) · [Home](index.md) · [Wire format →](wire-format.md)
