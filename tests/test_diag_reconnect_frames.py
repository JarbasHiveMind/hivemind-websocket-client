"""Diagnostic, not for a merge: which layer loses or delays Noise message 3.

``test_a_reconnect_waits_for_its_own_handshake[_Async]`` fails now and then:
its server reads an encrypted frame where Noise message 3 must be. This test
repeats that reconnect and records each frame at every layer of the client and
of the server. It prints the record only for a repetition that failed.
"""
import asyncio
import hashlib
import json
import os
import shutil
import sys
import threading
import time
import warnings
import weakref

import websockets
import websockets.sync.server
from json_database import JsonStorage

import test_no_cleartext_before_handshake as base
from hivemind_bus_client import async_client
from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessageType
from hivemind_bus_client.protocol import HiveMindSlaveProtocol

SECONDS = float(os.environ.get("DIAG_SECONDS", 240))
STEP_LIMIT = 20
BUSY_THREADS = int(os.environ.get("DIAG_BUSY", 4))
MAX_FAILURES = 3

events = []


def _log(layer, *details):
    events.append((round(time.monotonic(), 4),
                   threading.current_thread().name, layer, *details))


def _name(data):
    raw = data.encode() if isinstance(data, str) else bytes(data)
    return (type(data).__name__, len(raw), hashlib.sha256(raw).hexdigest()[:10])


def _task():
    try:
        return id(asyncio.current_task())
    except RuntimeError:
        return None


class _Connection(base._Connection):
    """Goes on after a bad frame, and decodes it when the session exists."""

    def __init__(self, *args):
        super().__init__(*args)
        self.early = []

    def receive(self, frame):
        _log("server receive()", id(self), *_name(frame))
        super().receive(frame)

    def _step(self, frame):
        if self.transport is None and not isinstance(frame, str):
            _log("server EARLY FRAME", id(self), *_name(frame))
            self.early.append(frame)
            return
        super()._step(frame)
        if self.transport is not None:
            while self.early:
                late = self.early.pop(0)
                super()._step(late)
                _log("server decoded early frame", *_name(late),
                     str(self.messages[-1].msg_type))


class _Master(base._WebsocketMaster):
    def accept(self, send):
        connection = _Connection(self, send)
        self.connections.append(connection)
        return connection


def _outcome(task):
    if not task.done():
        return "pending"
    if task.cancelled():
        return "cancelled"
    return repr(task.exception() or "done")


def _patch(monkeypatch, tasks, keep_reference):
    connect = async_client.websockets.connect

    async def recorded_connect(*args, **kwargs):
        ws = await connect(*args, **kwargs)
        send, write = ws.send, ws.transport.write
        send_frame = ws.protocol.send_frame

        async def recorded_send(message, *a, **k):
            _log("client ws.send", id(ws), "task", _task(), *_name(message))
            try:
                await send(message, *a, **k)
            except BaseException as error:
                _log("client ws.send FAILED", id(ws), "task", _task(), repr(error))
                raise
            _log("client ws.send returned", id(ws), "task", _task())

        def recorded_send_frame(frame):
            _log("client send_frame", id(ws), frame.opcode.name, *_name(frame.data))
            send_frame(frame)

        def recorded_write(data):
            _log("client transport.write", id(ws), *_name(data),
                 "buffered", ws.transport.get_write_buffer_size())
            write(data)

        ws.send = recorded_send
        ws.protocol.send_frame = recorded_send_frame
        ws.transport.write = recorded_write
        return ws

    monkeypatch.setattr(async_client.websockets, "connect", recorded_connect)

    process_event = websockets.sync.server.ServerConnection.process_event

    def recorded_process_event(self, event):
        if hasattr(event, "opcode"):
            _log("server process_event", id(self), event.opcode.name,
                 "fin", event.fin, *_name(event.data))
        process_event(self, event)

    monkeypatch.setattr(websockets.sync.server.ServerConnection,
                        "process_event", recorded_process_event)

    def emit(self, message):  # HiveMindSlaveProtocol._emit, with its task recorded
        kind = str(message.msg_type)
        task = asyncio.ensure_future(self.hm.emit(message))
        number = id(task)
        _log("client protocol._emit", kind, "task", number)
        task.add_done_callback(
            lambda t: _log("client send task ended", kind, "task", number, _outcome(t)))
        weakref.finalize(task, _log, "client send task freed", kind, "task", number)
        if keep_reference:
            tasks.append((kind, number, task))

    monkeypatch.setattr(HiveMindSlaveProtocol, "_emit", emit)


def _record_emit(client):
    original = client.emit

    async def emit(message, *args, **kwargs):
        _log("client emit starts", str(getattr(message, "msg_type", "utterance")),
             "task", _task(), "ws", id(client._ws))
        await original(message, *args, **kwargs)

    client.emit = emit


def _reconnect(directory, monkeypatch, keep_reference):
    """One repetition. Returns its record when it failed, or None."""
    events.clear()
    tasks = []
    identity = NodeIdentity(identity_file=JsonStorage(
        str(directory / "_identity.json"), disable_lock=True))
    identity.noise_key = str(directory / "noise.key")
    identity.save()
    with monkeypatch.context() as patch:
        patch.setattr(base, "LIMIT", STEP_LIMIT)
        _patch(patch, tasks, keep_reference)
        master = _Master(str(directory / "master.key"))
        driver = base._Async(master, identity)
        _record_emit(driver.client)
        try:
            master.answer()
            driver.connect()
            base._wait(driver.client.handshake_event.is_set, "the first session")
            driver.emit(base._utterance())
            master.answering = False
            _log("test reconnect")
            driver.reconnect(master)
            connection = master.wait_for_message_1(connections=2)
            driver.client._EMIT_HANDSHAKE_TIMEOUT = 0.2
            base._failure(driver.emit, base._utterance())
            _log("test answer")
            master.answer()
            driver.client._EMIT_HANDSHAKE_TIMEOUT = STEP_LIMIT
            driver.emit(base._utterance())
            base._wait(lambda: HiveMessageType.BUS in connection.types(),
                       "the utterance")
        except Exception as error:  # noqa: BLE001 - reported with the record
            _log("test FAILED", repr(error))
        for kind, number, task in tasks:
            _log("state of send task", kind, "task", number, _outcome(task))
        record = list(events)
        for close in (driver.close, master.close):
            try:
                close()
            except Exception as error:  # noqa: BLE001
                record.append(("close failed", repr(error)))
    bad = any(e[2] in ("test FAILED", "server EARLY FRAME") for e in record
              if len(e) > 2)
    return record if bad else None


def test_record_the_frames_of_a_reconnect(tmp_path, monkeypatch):
    monkeypatch.setenv("HIVEMIND_DISABLE_PASSWORD_STRENGTH_CHECK", "1")
    identity = NodeIdentity(identity_file=JsonStorage(
        str(tmp_path / "_identity.json"), disable_lock=True))
    identity.private_key = str(tmp_path / "key.pem")
    identity.create_keys()
    identity.save()
    stop = threading.Event()

    def burn():
        while not stop.is_set():
            sum(range(200))

    for _ in range(BUSY_THREADS):
        threading.Thread(target=burn, daemon=True).start()
    failures, repetitions = 0, 0
    deadline = time.monotonic() + SECONDS
    try:
        while time.monotonic() < deadline and failures < MAX_FAILURES:
            keep = repetitions % 2 == 0
            # new Noise keys for each repetition; the slow RSA pair is shared
            directory = tmp_path / str(repetitions)
            directory.mkdir()
            shutil.copy(tmp_path / "_identity.json", directory)
            record = _reconnect(directory, monkeypatch, keep)
            repetitions += 1
            if record is not None:
                failures += 1
                print(f"\n=== repetition {repetitions}, reference kept: {keep}")
                for event in record:
                    print(json.dumps(event, default=str))
    finally:
        stop.set()
    summary = (f"{failures} of {repetitions} repetitions failed, Python "
               f"{sys.version.split()[0]}, websockets {websockets.__version__}")
    warnings.warn(summary)
    assert not failures, summary
