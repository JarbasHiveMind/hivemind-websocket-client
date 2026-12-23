"""`hivemind-client terminal` tells the user about each fault in one line.

The server is a real hivemind-core on the loopback interface. Only the
keyboard is replaced.
"""
import socket
import threading
import time

import pytest
from hivescope import TopologyBuilder

from hivemind_bus_client import scripts
from hivemind_bus_client.client import HiveMessageBusClient

KEY = "terminal-key"
PASSWORD = "terminal-horse-battery-staple-92"
QUESTION = "recognizer_loop:utterance"


@pytest.fixture
def hive():
    """Start a server on a free port, and stop it at the end."""
    builders = []

    def start(allowed=(QUESTION, "speak")):
        builder = TopologyBuilder()
        master = builder.add_master("M0", use_loopback=True)
        master.register_satellite(KEY, password=PASSWORD, allowed_types=list(allowed))
        builder.start_all()
        builders.append(builder)
        master.port = int(master.network_protocol.url.rstrip("/").rsplit(":", 1)[1])
        master.stop_server = lambda: (builders.remove(builder), builder.stop_all())
        return master

    yield start
    for builder in builders:
        builder.stop_all()


@pytest.fixture
def terminal(monkeypatch, capsys):
    """Run the command with typed lines. Returns the exit code and the output.

    A step is a line, or a function that runs before the next line. After the
    last step comes the end of the input (Ctrl+D).
    """
    made = []

    class Client(HiveMessageBusClient):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            made.append(self)

    monkeypatch.setattr(scripts, "HiveMessageBusClient", Client)

    def run(port, *steps, password=PASSWORD, scheme="ws", timeout=60):
        steps = iter(steps)
        exit_code = []

        def type_line(prompt=""):
            for step in steps:
                if isinstance(step, str):
                    return step
                step()
            raise EOFError

        def command():
            try:
                scripts.hmclient_cmds.main([
                    "--app", "terminal-test", "terminal", "--key", KEY,
                    "--password", password, "--host", f"{scheme}://127.0.0.1",
                    "--port", str(port)])
            except SystemExit as end:
                exit_code.append(end.code)

        monkeypatch.setattr("builtins.input", type_line)
        # a daemon thread, so that a command without an end fails the test
        thread = threading.Thread(target=command, daemon=True)
        thread.start()
        thread.join(timeout)
        shown = capsys.readouterr()
        assert not thread.is_alive(), f"the command did not end: {shown}"
        return exit_code[0], shown.out + shown.err

    run.clients = made
    yield run
    for client in made:
        client.close()


def _until(condition, timeout=15):
    end = time.monotonic() + timeout
    while not condition() and time.monotonic() < end:
        time.sleep(0.02)
    assert condition()


def test_a_denied_question_names_the_command_once(hive, terminal):
    master = hive(allowed=["speak"])
    denials = []

    def answered(count):
        def wait():
            terminal.clients[0].on_mycroft("hive.policy.denied", denials.append)
            _until(lambda: len(denials) >= count)
        return wait

    code, shown = terminal(master.port, "one", answered(0), "two", answered(1))
    assert code == 0
    assert denials
    assert shown.count("hivemind-core allow-msg recognizer_loop:utterance <client id>") == 1
    assert shown.count("HiveMind denied 'recognizer_loop:utterance'") == 1


def test_a_question_with_no_connection_does_not_stop_the_terminal(hive, terminal):
    master = hive()

    def stop():
        master.stop_server()
        _until(lambda: not terminal.clients[0].connected_event.is_set())

    code, shown = terminal(master.port, stop, "first", "second")
    assert code == 0  # the end of the input, not of the server
    assert shown.count("not sent: there is no connection to HiveMind") == 2
    assert "Traceback" not in shown


def test_a_refusal_during_the_session_ends_with_an_error(hive, terminal):
    master = hive()
    code, shown = terminal(
        master.port,
        lambda: terminal.clients[0].latch_refusal("invalid api key"), "question")
    assert code == 1
    assert "Error: invalid api key. Check the access key and the password." in shown
    assert "Traceback" not in shown


def test_a_refusal_for_failed_handshakes_says_how_long_to_wait(hive, terminal):
    master = hive()
    code, shown = terminal(master.port, password="other-horse-battery-staple-41",
                           timeout=150)
    assert code == 1
    assert "too many failed handshakes" in shown
    assert "wait 60 seconds" in shown
    assert "Traceback" not in shown
    assert len(shown.splitlines()) <= 2, shown


@pytest.mark.xfail(strict=True, reason="issue #326: the client reports a wrong "
                                       "password as a timeout")
def test_a_wrong_password_stops_at_the_first_attempt(hive, terminal):
    master = hive()
    opened = []

    class Counting(scripts.HiveMessageBusClient):
        def on_open(self, *args):
            opened.append(1)
            super().on_open(*args)

    scripts.HiveMessageBusClient = Counting  # undone by monkeypatch
    code, shown = terminal(master.port, password="other-horse-battery-staple-41",
                           timeout=150)
    assert code == 1
    assert "password" in shown
    # one more connection can open while the command still waits
    assert len(opened) <= 2


def test_a_server_with_no_tls_is_named(terminal, monkeypatch):
    monkeypatch.setattr(scripts, "TLS_TIMEOUT", 1, raising=False)
    # accepts the connection and never answers, as a server with no TLS does
    with socket.create_server(("127.0.0.1", 0)) as server:
        code, shown = terminal(server.getsockname()[1], scheme="wss", timeout=20)
    assert code == 1
    assert "no TLS connection to wss://127.0.0.1" in shown
    assert "use ws://" in shown
    assert len(shown.splitlines()) == 1
