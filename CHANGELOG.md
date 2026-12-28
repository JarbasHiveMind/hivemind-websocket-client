# Changelog

## [1.3.27a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.27a1) (2026-12-28)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.26a3...1.3.27a1)

**Closed issues:**

- HTTP client: a second connect\(\) can lose the offer of the server and gets no handshake [\#394](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/394)

**Merged pull requests:**

- fix: keep a poll of the old session out of a new HTTP connection [\#415](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/415) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.26a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.26a3) (2026-12-26)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.26a2...1.3.26a3)

**Merged pull requests:**

- docs: rewrite the README and add a docs folder [\#469](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/469) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.26a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.26a2) (2026-12-25)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.26a1...1.3.26a2)

**Closed issues:**

- CI: test\_a\_command\_that\_the\_server\_ends\_shows\_the\_reason fails with hivescope 0.10.0a1 [\#464](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/464)

**Merged pull requests:**

- test: remove the escalate permission in the stored client [\#465](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/465) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.26a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.26a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.25a1...1.3.26a1)

**Merged pull requests:**

- fix: hivemind-client works on a new machine and ends with clear errors [\#419](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/419) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.25a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.25a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.24a1...1.3.25a1)

**Fixed bugs:**

- async client: connect\(\) never returns after a failed KKpsk0, and never retries with XXpsk2 [\#348](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/348)

**Merged pull requests:**

- fix: name a wrong password in the async client [\#427](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/427) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.24a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.24a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.23a1...1.3.24a1)

**Closed issues:**

- NodeIdentity writes the keys of a named application into the shared identity file [\#448](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/448)

**Merged pull requests:**

- fix: keep a write of an application out of the shared identity [\#454](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/454) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.23a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.23a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.22a1...1.3.23a1)

**Closed issues:**

- async client: a failed send of a handshake message is not noticed [\#449](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/449)

**Merged pull requests:**

- fix: end a connection of the async client when a handshake message fails [\#455](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/455) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.22a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.22a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.21a1...1.3.22a1)

**Merged pull requests:**

- fix: let a slow device connect [\#400](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/400) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.21a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.21a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.20a2...1.3.21a1)

**Merged pull requests:**

- fix: keep the message order at the end of an async handshake [\#447](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/447) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.20a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.20a2) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.20a1...1.3.20a2)

**Closed issues:**

- flaky test: test\_run\_forever\_while\_the\_worker\_thread\_starts counts a second connection [\#417](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/417)

**Merged pull requests:**

- test: keep the worker alive until run\_forever\(\) joins it [\#446](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/446) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.20a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.20a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.19a1...1.3.20a1)

**Merged pull requests:**

- fix: keep the credentials of an application in reset-pgp [\#426](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/426) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.19a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.19a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.18a1...1.3.19a1)

**Merged pull requests:**

- fix: drop hive.send messages from CASCADE and QUERY answers [\#439](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/439) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.18a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.18a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.17a1...1.3.18a1)

**Closed issues:**

- a CASCADE request from any client puts its message on the bus of a satellite [\#406](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/406)

**Merged pull requests:**

- fix: ignore a CASCADE request on a satellite [\#408](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/408) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.17a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.17a1) (2026-12-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.16a1...1.3.17a1)

**Closed issues:**

- two CASCADE questions that overlap get one answer [\#423](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/423)
- a streamed answer to a CASCADE reaches the bus as one random part [\#422](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/422)

**Merged pull requests:**

- fix: deliver one whole answer to each CASCADE question [\#424](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/424) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.16a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.16a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.15a1...1.3.16a1)

**Closed issues:**

- A handshake retry during the key derivation starts a second handshake [\#381](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/381)
- test-identity reports a timeout for a wrong password, and key advice for a pin mismatch [\#326](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/326)

**Merged pull requests:**

- fix: report a wrong Noise password in test-identity [\#341](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/341) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.15a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.15a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.14a1...1.3.15a1)

**Closed issues:**

- docs/security.md does not say that a new server address is a new first contact [\#359](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/359)
- the forget-server command in a pinned-key refusal omits --app and removes nothing [\#356](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/356)
- async client ignores a legacy pin under "unknown" and accepts a changed server key [\#355](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/355)
- test\_pins\_of\_two\_clients fails at random: the helper does not wait for the HTTP client to stop [\#354](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/354)

**Merged pull requests:**

- fix: read a legacy unknown pin and name the app in the forget-server command [\#363](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/363) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.14a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.14a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.13a1...1.3.14a1)

**Merged pull requests:**

- fix: remove the listener of a request that is not sent [\#391](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/391) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.13a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.13a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.12a2...1.3.13a1)

**Fixed bugs:**

- a CASCADE with an unexpected payload disconnects the clients that receive it [\#367](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/367)

**Closed issues:**

- A BROADCAST or PROPAGATE with a payload that is not a HiveMessage disconnects the satellite [\#378](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/378)
- HiveMessage accepts a route that is not a list, and the receiver drops the connection [\#377](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/377)

**Merged pull requests:**

- fix: drop a message with a payload of a wrong type, not the connection [\#388](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/388) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.12a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.12a2) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.12a1...1.3.12a2)

**Merged pull requests:**

- test: build the encoding error directly [\#398](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/398) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.12a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.12a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.11a1...1.3.12a1)

**Closed issues:**

- Is the on-disk Noise PSK cache necessary? [\#322](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/322)

**Merged pull requests:**

- fix: keep a passed password's Noise PSK off disk [\#339](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/339) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.11a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.11a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.10a1...1.3.11a1)

**Closed issues:**

- The WebSocket client logs the whole password when it is not valid UTF-8 [\#379](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/379)

**Merged pull requests:**

- fix: refuse a password that is not valid UTF-8 [\#386](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/386) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.10a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.10a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.9a1...1.3.10a1)

**Merged pull requests:**

- fix: send the routing context of the HTTP client [\#387](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/387) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.9a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.9a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.8a1...1.3.9a1)

**Merged pull requests:**

- fix: send upstream messages of the local bus on the async client [\#373](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/373) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.8a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.8a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.7a1...1.3.8a1)

**Fixed bugs:**

- close\(\) leaves its handlers on the bus of the application [\#369](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/369)

**Merged pull requests:**

- fix: release the application bus on close\(\) [\#375](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/375) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.7a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.7a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.6a1...1.3.7a1)

**Merged pull requests:**

- fix: require the password proof in the legacy handshake [\#372](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/372) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.6a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.6a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.5a1...1.3.6a1)

**Merged pull requests:**

- fix: accept only HELLO and HANDSHAKE before the session [\#371](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/371) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.5a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.5a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.4a1...1.3.5a1)

**Merged pull requests:**

- fix: send no application message before the handshake completes [\#370](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/370) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.4a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.4a1) (2026-12-22)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.3a1...1.3.4a1)

**Closed issues:**

- PR \#335: unauthenticated HELLO moves the legacy Noise pin before verification [\#340](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/340)
- async client pins the hub key under node\_id, forget-server cannot remove it [\#325](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/325)

**Merged pull requests:**

- fix: async client pins the server key under host:port [\#335](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/335) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.3a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.3a1) (2026-12-22)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.2a3...1.3.3a1)

**Closed issues:**

- HTTP client connect does not refuse an identity that cannot persist [\#320](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/320)

**Merged pull requests:**

- fix: HTTP client connect refuses an identity that cannot persist [\#337](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/337) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.2a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.2a3) (2026-12-22)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.2a2...1.3.2a3)

**Merged pull requests:**

- docs: correct the no-host error of the connecting commands [\#344](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/344) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.2a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.2a2) (2026-12-22)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.2a1...1.3.2a2)

**Merged pull requests:**

- perf: start a large binary message with small Noise chunks [\#333](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/333) ([goldyfruit](https://github.com/goldyfruit))

## [1.3.2a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.2a1) (2026-12-22)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.1a1...1.3.2a1)

**Closed issues:**

- terminal, escalate and propagate crash with AttributeError when the identity has no host [\#327](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/327)

**Merged pull requests:**

- fix: report a missing host in connecting CLI commands [\#334](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/334) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.1a1) (2026-12-07)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.0a3...1.3.1a1)

**Closed issues:**

- bitstring 5.x has no BitStream, and the pin admits it [\#318](https://github.com/JarbasHiveMind/hivemind-websocket-client/issues/318)

**Merged pull requests:**

- fix: a BUS message from hivemind-core with no session id does not write the default session [\#330](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/330) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.0a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.0a3) (2026-11-27)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.0a2...1.3.0a3)

**Merged pull requests:**

- docs: README, docs index, navigation and agent hints [\#328](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/328) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.0a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.0a2) (2026-11-27)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.3.0a1...1.3.0a2)

**Merged pull requests:**

- refactor: drop history comments, long docstrings, per-message list build [\#323](https://github.com/JarbasHiveMind/hivemind-websocket-client/pull/323) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.3.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.3.0a1) (2026-11-27)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.15a1...1.3.0a1)

## [1.2.15a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.15a1) (2026-11-27)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.14a1...1.2.15a1)

## [1.2.14a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.14a1) (2026-11-13)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.13a1...1.2.14a1)

## [1.2.13a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.13a1) (2026-11-13)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.12a1...1.2.13a1)

## [1.2.12a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.12a1) (2026-10-20)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.11a2...1.2.12a1)

## [1.2.11a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.11a2) (2026-10-20)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.11a1...1.2.11a2)

## [1.2.11a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.11a1) (2026-10-01)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.10a1...1.2.11a1)

## [1.2.10a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.10a1) (2026-09-26)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.9a1...1.2.10a1)

## [1.2.9a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.9a1) (2026-09-26)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.8a1...1.2.9a1)

## [1.2.8a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.8a1) (2026-09-26)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.7a1...1.2.8a1)

## [1.2.7a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.7a1) (2026-09-26)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.6a1...1.2.7a1)

## [1.2.6a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.6a1) (2026-09-26)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.5a1...1.2.6a1)

## [1.2.5a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.5a1) (2026-09-25)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.4a1...1.2.5a1)

## [1.2.4a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.4a1) (2026-09-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.3a1...1.2.4a1)

## [1.2.3a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.3a1) (2026-09-19)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.2a1...1.2.3a1)

## [1.2.2a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.2a1) (2026-09-18)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.1a1...1.2.2a1)

## [1.2.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.1a1) (2026-09-18)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.2.0a1...1.2.1a1)

## [1.2.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.2.0a1) (2026-09-18)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.22a1...1.2.0a1)

## [1.1.22a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.22a1) (2026-09-18)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.21a2...1.1.22a1)

## [1.1.21a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.21a2) (2026-09-17)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.21a1...1.1.21a2)

## [1.1.21a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.21a1) (2026-09-17)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.20a1...1.1.21a1)

## [1.1.20a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.20a1) (2026-09-17)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.19a1...1.1.20a1)

## [1.1.19a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.19a1) (2026-09-17)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.18a1...1.1.19a1)

## [1.1.18a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.18a1) (2026-09-17)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.17a1...1.1.18a1)

## [1.1.17a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.17a1) (2026-09-17)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.16a1...1.1.17a1)

## [1.1.16a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.16a1) (2026-09-17)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.15a1...1.1.16a1)

## [1.1.15a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.15a1) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.14a2...1.1.15a1)

## [1.1.14a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.14a2) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.14a1...1.1.14a2)

## [1.1.14a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.14a1) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.13a1...1.1.14a1)

## [1.1.13a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.13a1) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.12a1...1.1.13a1)

## [1.1.12a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.12a1) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.11a1...1.1.12a1)

## [1.1.11a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.11a1) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.10a1...1.1.11a1)

## [1.1.10a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.10a1) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.9a2...1.1.10a1)

## [1.1.9a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.9a2) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.9a1...1.1.9a2)

## [1.1.9a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.9a1) (2026-09-13)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.8a1...1.1.9a1)

## [1.1.8a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.8a1) (2026-09-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.7a1...1.1.8a1)

## [1.1.7a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.7a1) (2026-09-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.6a3...1.1.7a1)

## [1.1.6a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.6a3) (2026-09-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.6a2...1.1.6a3)

## [1.1.6a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.6a2) (2026-09-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.6a1...1.1.6a2)

## [1.1.6a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.6a1) (2026-09-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.5a1...1.1.6a1)

## [1.1.5a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.5a1) (2026-09-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.4a1...1.1.5a1)

## [1.1.4a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.4a1) (2026-09-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.3a2...1.1.4a1)

## [1.1.3a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.3a2) (2026-09-09)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.3a1...1.1.3a2)

## [1.1.3a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.3a1) (2026-09-09)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.2a1...1.1.3a1)

## [1.1.2a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.2a1) (2026-09-09)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.1a1...1.1.2a1)

## [1.1.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.1a1) (2026-09-04)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.1.0a1...1.1.1a1)

## [1.1.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.1.0a1) (2026-09-04)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.20a1...1.1.0a1)

## [1.0.20a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.20a1) (2026-09-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.19a1...1.0.20a1)

## [1.0.19a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.19a1) (2026-09-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.18a1...1.0.19a1)

## [1.0.18a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.18a1) (2026-09-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.17a1...1.0.18a1)

## [1.0.17a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.17a1) (2026-09-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.16a1...1.0.17a1)

## [1.0.16a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.16a1) (2026-09-01)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.15a2...1.0.16a1)

## [1.0.15a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.15a2) (2026-08-15)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.15a1...1.0.15a2)

## [1.0.15a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.15a1) (2026-08-14)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.14a1...1.0.15a1)

## [1.0.14a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.14a1) (2026-08-14)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.13a1...1.0.14a1)

## [1.0.13a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.13a1) (2026-08-13)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.12a1...1.0.13a1)

## [1.0.12a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.12a1) (2026-08-13)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.11a1...1.0.12a1)

## [1.0.11a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.11a1) (2026-08-13)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.10a1...1.0.11a1)

## [1.0.10a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.10a1) (2026-08-13)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.9a1...1.0.10a1)

## [1.0.9a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.9a1) (2026-08-13)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.8a1...1.0.9a1)

## [1.0.8a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.8a1) (2026-08-12)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.7a1...1.0.8a1)

## [1.0.7a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.7a1) (2026-08-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.6a3...1.0.7a1)

## [1.0.6a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.6a3) (2026-08-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.6a2...1.0.6a3)

## [1.0.6a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.6a2) (2026-08-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.6a1...1.0.6a2)

## [1.0.6a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.6a1) (2026-08-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.5a1...1.0.6a1)

## [1.0.5a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.5a1) (2026-08-10)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.4a1...1.0.5a1)

## [1.0.4a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.4a1) (2026-08-04)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.3a1...1.0.4a1)

## [1.0.3a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.3a1) (2026-08-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.2a1...1.0.3a1)

## [1.0.2a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.2a1) (2026-08-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.1a1...1.0.2a1)

## [1.0.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.1a1) (2026-08-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/1.0.0a1...1.0.1a1)

## [1.0.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/1.0.0a1) (2026-08-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.11.1a1...1.0.0a1)

## [0.11.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.11.1a1) (2026-08-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.11.0a1...0.11.1a1)

## [0.11.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.11.0a1) (2026-08-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.6a2...0.11.0a1)

## [0.10.6a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.6a2) (2026-08-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.6a1...0.10.6a2)

## [0.10.6a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.6a1) (2026-08-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.5a2...0.10.6a1)

## [0.10.5a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.5a2) (2026-08-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.5a1...0.10.5a2)

## [0.10.5a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.5a1) (2026-08-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.4a1...0.10.5a1)

## [0.10.4a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.4a1) (2026-08-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.3a1...0.10.4a1)

## [0.10.3a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.3a1) (2026-08-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.2a3...0.10.3a1)

## [0.10.2a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.2a3) (2026-07-31)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.2a2...0.10.2a3)

## [0.10.2a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.2a2) (2026-07-06)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.2a1...0.10.2a2)

## [0.10.2a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.2a1) (2026-07-04)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.1a1...0.10.2a1)

## [0.10.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.1a1) (2026-07-04)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.10.0a1...0.10.1a1)

## [0.10.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.10.0a1) (2026-07-04)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.9.2a1...0.10.0a1)

## [0.9.2a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.9.2a1) (2026-06-06)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.9.1a1...0.9.2a1)

## [0.9.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.9.1a1) (2026-06-05)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.9.0a4...0.9.1a1)

## [0.9.0a4](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.9.0a4) (2026-06-05)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.9.0a3...0.9.0a4)

## [0.9.0a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.9.0a3) (2026-06-05)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.9.0a2...0.9.0a3)

## [0.9.0a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.9.0a2) (2026-06-05)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.9.0a1...0.9.0a2)

## [0.9.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.9.0a1) (2026-05-18)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.8.0a1...0.9.0a1)

## [0.8.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.8.0a1) (2026-05-18)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.7.0a2...0.8.0a1)

## [0.7.0a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.7.0a2) (2026-05-07)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.7.0a1...0.7.0a2)

## [0.7.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.7.0a1) (2026-05-07)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.6.1a1...0.7.0a1)

## [0.6.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.6.1a1) (2026-05-07)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.6.0a1...0.6.1a1)

## [0.6.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.6.0a1) (2026-03-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.5.0a6...0.6.0a1)

## [0.5.0a6](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.5.0a6) (2026-03-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.5.0a5...0.5.0a6)

## [0.5.0a5](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.5.0a5) (2026-03-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.5.0a4...0.5.0a5)

## [0.5.0a4](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.5.0a4) (2026-03-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.5.0a3...0.5.0a4)

## [0.5.0a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.5.0a3) (2026-03-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.5.0a2...0.5.0a3)

## [0.5.0a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.5.0a2) (2026-03-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.5.0a1...0.5.0a2)

## [0.5.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.5.0a1) (2026-03-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.6a3...0.5.0a1)

## [0.4.6a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.6a3) (2026-03-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.6a2...0.4.6a3)

## [0.4.6a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.6a2) (2026-03-21)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.6a1...0.4.6a2)

## [0.4.6a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.6a1) (2026-01-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.5a3...0.4.6a1)

## [0.4.5a3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.5a3) (2026-01-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.5a2...0.4.5a3)

## [0.4.5a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.5a2) (2025-12-19)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.5a1...0.4.5a2)

## [0.4.5a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.5a1) (2025-12-18)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.4...0.4.5a1)

## [0.4.4](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.4) (2025-12-18)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.4a1...0.4.4)

## [0.4.4a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.4a1) (2025-12-18)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.3...0.4.4a1)

## [0.4.3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.3) (2025-02-07)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.2...0.4.3)

## [0.4.2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.2) (2025-01-08)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.2a1...0.4.2)

## [0.4.2a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.2a1) (2025-01-08)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.1a2...0.4.2a1)

## [0.4.1a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.1a2) (2025-01-08)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.1a1...0.4.1a2)

## [0.4.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.1a1) (2025-01-08)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.0...0.4.1a1)

## [0.4.0](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.0) (2025-01-08)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.4.0a1...0.4.0)

## [0.4.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.4.0a1) (2025-01-08)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.3.0a2...0.4.0a1)

## [0.3.0a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.3.0a2) (2025-01-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.3.0a1...0.3.0a2)

## [0.3.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.3.0a1) (2025-01-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.2.1...0.3.0a1)

## [0.2.1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.2.1) (2025-01-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.2.1a1...0.2.1)

## [0.2.1a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.2.1a1) (2025-01-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.2.0...0.2.1a1)

## [0.2.0](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.2.0) (2025-01-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.2.0a1...0.2.0)

## [0.2.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.2.0a1) (2025-01-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.6...0.2.0a1)

## [0.1.6](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.6) (2025-01-02)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.6a1...0.1.6)

## [0.1.6a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.6a1) (2025-01-01)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.5...0.1.6a1)

## [0.1.5](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.5) (2025-01-01)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.5a2...0.1.5)

## [0.1.5a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.5a2) (2025-01-01)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.5a1...0.1.5a2)

## [0.1.5a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.5a1) (2025-01-01)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.4...0.1.5a1)

## [0.1.4](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.4) (2024-12-30)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.4a1...0.1.4)

## [0.1.4a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.4a1) (2024-12-30)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.3...0.1.4a1)

## [0.1.3](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.3) (2024-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.3a2...0.1.3)

## [0.1.3a2](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.3a2) (2024-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.3a1...0.1.3a2)

## [0.1.3a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.3a1) (2024-12-21)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.2a1...0.1.3a1)

## [0.1.2a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.2a1) (2024-12-21)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.1...0.1.2a1)

## [0.1.1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.1) (2024-11-29)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.0...0.1.1)

## [0.1.0](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.0) (2024-10-30)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.1.0a1...0.1.0)

## [0.1.0a1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.1.0a1) (2024-10-30)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.0.4...0.1.0a1)

## [0.0.4](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.0.4) (2024-10-25)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.0.4a0...0.0.4)

## [0.0.4a0](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.0.4a0) (2024-10-25)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a29...0.0.4a0)

## [V0.0.4a29](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a29) (2024-10-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a28...V0.0.4a29)

## [V0.0.4a28](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a28) (2024-10-24)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a27...V0.0.4a28)

## [V0.0.4a27](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a27) (2024-07-12)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a26...V0.0.4a27)

## [V0.0.4a26](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a26) (2024-06-12)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a25...V0.0.4a26)

## [V0.0.4a25](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a25) (2024-06-05)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a24...V0.0.4a25)

## [V0.0.4a24](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a24) (2024-06-04)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a23...V0.0.4a24)

## [V0.0.4a23](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a23) (2024-05-30)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a22...V0.0.4a23)

## [V0.0.4a22](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a22) (2024-05-21)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a20...V0.0.4a22)

## [V0.0.4a20](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a20) (2024-05-20)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a21...V0.0.4a20)

## [V0.0.4a21](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a21) (2024-05-20)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a19...V0.0.4a21)

## [V0.0.4a19](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a19) (2024-04-21)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a18...V0.0.4a19)

## [V0.0.4a18](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a18) (2024-01-16)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a17...V0.0.4a18)

## [V0.0.4a17](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a17) (2023-11-21)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a16...V0.0.4a17)

## [V0.0.4a16](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a16) (2023-10-31)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a15...V0.0.4a16)

## [V0.0.4a15](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a15) (2023-10-31)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a14...V0.0.4a15)

## [V0.0.4a14](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a14) (2023-10-26)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a13...V0.0.4a14)

## [V0.0.4a13](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a13) (2023-10-26)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a12...V0.0.4a13)

## [V0.0.4a12](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a12) (2023-10-17)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a11...V0.0.4a12)

## [V0.0.4a11](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a11) (2023-09-29)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a10...V0.0.4a11)

## [V0.0.4a10](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a10) (2023-09-14)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a9...V0.0.4a10)

## [V0.0.4a9](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a9) (2023-09-14)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a8...V0.0.4a9)

## [V0.0.4a8](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a8) (2023-09-12)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a7...V0.0.4a8)

## [V0.0.4a7](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a7) (2023-09-06)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a6...V0.0.4a7)

## [V0.0.4a6](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a6) (2023-08-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a5...V0.0.4a6)

## [V0.0.4a5](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a5) (2023-08-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/V0.0.4a4...V0.0.4a5)

## [V0.0.4a4](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/V0.0.4a4) (2023-08-03)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/0.0.1...V0.0.4a4)

## [0.0.1](https://github.com/JarbasHiveMind/hivemind-websocket-client/tree/0.0.1) (2021-04-22)

[Full Changelog](https://github.com/JarbasHiveMind/hivemind-websocket-client/compare/50c474cc7afa10809e712839621b0f28a364d0f8...0.0.1)



\* *This Changelog was automatically generated by [github_changelog_generator](https://github.com/github-changelog-generator/github-changelog-generator)*
