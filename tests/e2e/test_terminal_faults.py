"""`hivemind-client terminal` tells the user about each fault in one line.

The server is a real hivemind-core on the loopback interface. Only the
keyboard is replaced.
"""
import itertools
import socket
import threading
import time

import pytest
from click.testing import CliRunner
from hivescope import TopologyBuilder
from json_database import JsonConfigXDG

from hivemind_bus_client import scripts

KEY = "terminal-key"
PASSWORD = "terminal-horse-battery-staple-92"
QUESTION = "recognizer_loop:utterance"


@pytest.fixture
def hive():
    """Start a server on a free port, and stop it at the end."""
    builders = []

    def start(allowed=(QUESTION, "speak"), port=None):
        builder = TopologyBuilder()
        master = builder.add_master("M0", use_loopback=True)
        master.register_satellite(KEY, password=PASSWORD, allowed_types=list(allowed))
        master.network_protocol.port = port or 0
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
    made, opened, accepted, retries = [], [], [], []

    class Client(scripts._Client):
        def on_open(self, *args):
            opened.append(1)
            super().on_open(*args)

        def server_answers(self):
            answers = super().server_answers()
            if answers:
                accepted.append(1)
            return answers

        def wait_for_handshake(self, *args, **kwargs):
            retries.append(kwargs.get("max_retries"))
            super().wait_for_handshake(*args, **kwargs)

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            made.append(self)

    monkeypatch.setattr(scripts, "_Client", Client)

    def run(port, *steps, password=PASSWORD, scheme="ws", timeout=60, app="terminal-test",
            command_line=None):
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
                scripts.hmclient_cmds.main(command_line or [
                    "--app", app, "terminal", "--key", KEY,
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

    run.clients, run.opened = made, opened
    run.accepted, run.retries = accepted, retries
    yield run
    for client in made:
        client.close()


@pytest.fixture
def config(tmp_path, monkeypatch):
    """An empty configuration folder of the user."""
    # conftest.py gives NodeIdentity one folder for the whole suite
    monkeypatch.setattr("hivemind_bus_client.identity.JsonConfigXDG", JsonConfigXDG)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))


def _until(condition, timeout=15):
    end = time.monotonic() + timeout
    while not condition() and time.monotonic() < end:
        time.sleep(0.02)
    assert condition()


def _check_identity(*credentials):
    for command in (["set-identity", "--key", KEY, *credentials], ["test-identity"]):
        result = CliRunner().invoke(scripts.hmclient_cmds, ["--app", "sat", *command])
    return result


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
    assert "Error: HiveMind refused this identity: invalid api key. Check" in shown
    assert "Traceback" not in shown


def test_a_wrong_password_stops_at_the_first_attempt_and_names_the_wait(hive, terminal):
    master = hive()
    for attempt in range(8):
        terminal.opened.clear()
        code, shown = terminal(master.port, password="other-horse-battery-staple-41")
        assert code == 1
        assert "Traceback" not in shown
        assert len(shown.splitlines()) == 1, shown
        if attempt and "too many failed handshakes" in shown:
            break
        assert "the password is wrong" in shown
        # the client can connect again before the command reads the cause
        assert len(terminal.opened) <= 2
    assert "wait 60 seconds" in shown
    # more retries would keep a user without a server waiting for its line
    assert set(terminal.retries) == {1}


def test_the_check_of_the_identity_names_a_server_with_no_tls(config, monkeypatch):
    monkeypatch.setattr(scripts, "TLS_TIMEOUT", 1)
    with socket.create_server(("127.0.0.1", 0)) as server:
        result = _check_identity("--password", PASSWORD, "--host", "wss://127.0.0.1",
                                 "--port", str(server.getsockname()[1]))
    assert result.exit_code == 1
    assert "no TLS connection to wss://127.0.0.1" in result.output


def test_the_check_of_the_identity_names_the_wait(hive, config):
    port = str(hive().port)
    for _ in range(8):
        result = _check_identity("--password", "other-horse-battery-staple-41",
                                 "--host", "ws://127.0.0.1", "--port", port)
        assert result.exit_code == 1
        if "too many failed handshakes" in result.output:
            break
    assert "wait 60 seconds" in result.output


def test_a_server_with_no_tls_is_named(terminal, monkeypatch):
    monkeypatch.setattr(scripts, "TLS_TIMEOUT", 1, raising=False)
    # accepts the connection and never answers, as a server with no TLS does
    with socket.create_server(("127.0.0.1", 0)) as server:
        code, shown = terminal(server.getsockname()[1], scheme="wss", timeout=20)
    assert code == 1
    assert "no TLS connection to wss://127.0.0.1" in shown
    assert "use ws://" in shown
    assert len(shown.splitlines()) == 1


def _close_each_session(master, code, *reasons):
    """Let the server close each connection at the end of its handshake.

    Returns a function that ends this.
    """
    protocol = master.hm_protocol
    finish = protocol._finish_noise_handshake
    reasons = itertools.cycle(reasons)
    protocol._finish_noise_handshake = lambda client: client.disconnect(code, next(reasons))
    return lambda: setattr(protocol, "_finish_noise_handshake", finish)


def test_a_second_identity_with_the_same_key_gets_the_reason_and_the_repair(
        hive, terminal, config):
    port = str(hive().port)
    credentials = ["--key", KEY, "--password", PASSWORD,
                   "--host", "ws://127.0.0.1", "--port", port]
    code, shown = terminal(port, command_line=["terminal", *credentials])
    assert (code, shown.splitlines()[0]) == (0, "== connected to HiveMind")
    CliRunner().invoke(scripts.hmclient_cmds, ["--shared", "set-identity", *credentials],
                       catch_exceptions=False)

    # the server gives other reasons from the second start: the client then
    # knows the key of the server, and starts with KKpsk0
    for start in range(4):
        terminal.opened.clear()
        code, shown = terminal(port, "question", command_line=["terminal"])
        assert code == 1
        assert "hivemind-core reset-noise-pin <client id>" in shown
        assert "a new access key" in shown
        assert len(shown.splitlines()) == 1, shown  # not "== connected"
        assert len(terminal.opened) <= 2
        if start == 0:
            assert "client Noise static key contradicts the pinned key" in shown
            assert "password" not in shown


def test_the_check_of_the_identity_names_another_application_each_time(
        hive, terminal, config):
    port = str(hive().port)
    credentials = ["--key", KEY, "--password", PASSWORD,
                   "--host", "ws://127.0.0.1", "--port", port]
    assert terminal(port, command_line=["--app", "first", "terminal", *credentials])[0] == 0
    for _ in range(4):
        checked = _check_identity(*credentials[2:])
        assert checked.exit_code == 1
        assert "hivemind-core reset-noise-pin <client id>" in checked.output


@pytest.mark.parametrize("reasons", [
    ["not on this server"], ["not on this server", "invalid message"], [""]])
def test_a_second_refusal_stops_the_terminal(hive, terminal, reasons):
    master = hive()
    _close_each_session(master, 1008, *reasons)
    code, shown = terminal(master.port, "question")
    assert code == 1
    assert "== connected" not in shown
    expected = "; ".join(reasons) or "the server gave no reason"
    assert f"Error: HiveMind refused this identity: {expected}. Check" in shown
    assert len(shown.splitlines()) == 1, shown
    assert len(terminal.opened) == 2


def test_a_reason_that_can_pass_is_shown_until_the_server_accepts(hive, terminal):
    master = hive()
    accept = _close_each_session(master, 1011, "client database unavailable")

    def repair():
        _until(lambda: len(terminal.opened) >= 2, 30)
        accept()

    threading.Thread(target=repair, daemon=True).start()
    code, shown = terminal(master.port)
    assert code == 0
    assert shown.count("HiveMind closed the connection: 'client database "
                       "unavailable'. The client tries to connect again.") == 1
    assert shown.count("== connected") == 1


@pytest.mark.parametrize("reason, line", [
    ("", "connection to HiveMind lost, the client tries to connect again."),
    ("maintenance", "HiveMind closed the connection: 'maintenance'. "
                    "The client tries to connect again."),
])
def test_a_lost_connection_and_the_new_one_are_shown(hive, terminal, reason, line):
    master = hive()
    heard = threading.Event()
    master.agent_protocol.bus.once(QUESTION, lambda message: heard.set())

    def drop():
        client = terminal.clients[0]
        client.retry = 0.1
        for connection in list(master.hm_protocol.clients.values()):
            connection.disconnect(1011, reason)
        _until(lambda: len(terminal.opened) == 2)
        _until(client.handshake_event.is_set)
        time.sleep(1)  # the line comes after the answer of the server

    code, shown = terminal(master.port, drop, "question", lambda: heard.wait(15))
    assert code == 0
    assert heard.is_set()
    assert shown.splitlines()[:3] == [
        "== connected to HiveMind", line, "== connected to HiveMind again"]


def test_a_refusal_counts_from_the_last_answer_of_the_server(hive, terminal):
    master = hive()
    heard = threading.Event()
    master.agent_protocol.bus.once(QUESTION, lambda message: heard.set())

    def drop():
        terminal.clients[0].retry = 0.1
        connections = len(terminal.accepted)
        for connection in list(master.hm_protocol.clients.values()):
            connection.disconnect(1008, "invalid message")
        _until(lambda: len(terminal.accepted) > connections)

    code, shown = terminal(master.port, drop, drop, "question", lambda: heard.wait(15))
    assert code == 0, shown
    assert heard.is_set()
    assert "refused" not in shown


def test_the_terminal_waits_for_a_server_that_starts_later(hive, terminal, monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as unused:
        port = unused.getsockname()[1]
    echo = scripts.click.echo

    def echo_and_start(text, **options):
        echo(text, **options)
        if text.startswith("no connection"):
            hive(port=port)

    monkeypatch.setattr(scripts.click, "echo", echo_and_start)
    code, shown = terminal(port)
    assert code == 0
    assert shown.count(f"no connection to ws://127.0.0.1:{port} yet") == 1
    assert "== connected to HiveMind\n" in shown


def test_a_key_that_the_server_removes_is_a_refusal(hive, terminal):
    master = hive()

    def remove():
        client = terminal.clients[0]
        client.retry = 0.1
        protocol = master.hm_protocol
        for connection in list(protocol.clients.values()):
            protocol.db.delete_client(connection.key)
            connection.disconnect(1000, "")
        _until(lambda: client._auth_rejected)
        time.sleep(0.5)

    code, shown = terminal(master.port, remove, "question")
    assert code == 1
    assert shown.splitlines()[1:3] == [
        "connection to HiveMind lost, the client tries to connect again.",
        "HiveMind refused this identity: invalid api key. Check the access key and "
        "the password. Press Enter to stop."]
    assert "'invalid api key'" not in shown


def _send_one(terminal, master, command):
    return terminal(master.port, command_line=[
        "--app", "terminal-test", command, "--key", KEY, "--password", PASSWORD,
        "--host", "ws://127.0.0.1", "--port", str(master.port), "--siteid", "kitchen",
        "--msg", QUESTION, "--payload", '{"utterances": ["one"]}'])


@pytest.mark.parametrize("command", ["send-mycroft", "escalate"])
def test_one_message_that_the_server_denies_is_an_error(hive, terminal, command):
    master = hive(allowed=["speak"])
    master.hm_protocol.identity.site_id = "kitchen"
    code, shown = _send_one(terminal, master, command)
    assert code == 1
    assert ("Error: HiveMind denied 'recognizer_loop:utterance': to allow it, run this on "
            "the server: hivemind-core allow-msg recognizer_loop:utterance") in shown


def test_a_command_that_the_server_ends_shows_the_reason(hive, terminal):
    master = hive()
    connected = master.hm_protocol._finish_noise_handshake

    def forbid(client):
        connected(client)
        client.resolve_user(master.hm_protocol.db).can_escalate = False

    master.hm_protocol._finish_noise_handshake = forbid
    code, shown = _send_one(terminal, master, "escalate")
    assert code == 1
    assert ("Error: HiveMind did not confirm the message: "
            "'ESCALATE is not allowed for this client'") in shown
