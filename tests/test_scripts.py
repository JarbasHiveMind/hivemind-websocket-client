"""Tests for the hivemind-client command line tools."""
import os
import tempfile
import unittest
import unittest.mock
from unittest.mock import patch

from click.testing import CliRunner

from hivemind_bus_client.scripts import forget_server


def _make_identity(tmpdir):
    from json_database import JsonStorage
    from hivemind_bus_client.identity import NodeIdentity
    store = JsonStorage(os.path.join(tmpdir, "identity.json"),
                        disable_lock=True)
    identity = NodeIdentity(identity_file=store)
    identity.default_master = "ws://hive.example"
    identity.default_port = 5678
    identity.pin_noise_key("hive.example:5678", "aa" * 32)
    identity.pin_noise_key("other.example:5678", "bb" * 32)
    identity.save()
    return identity


class TestForgetServer(unittest.TestCase):
    """Recovering from a reinstalled master must not need a text editor."""

    def test_forgets_only_the_named_server(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            with patch("hivemind_bus_client.scripts.NodeIdentity",
                       return_value=identity):
                result = CliRunner().invoke(
                    forget_server, ["--host", "hive.example", "--port", "5678"])

            self.assertEqual(result.exit_code, 0)
            self.assertIn("forgot pinned key for hive.example:5678",
                          result.output)
            self.assertEqual(identity.pinned_noise_keys,
                             {"other.example:5678": "bb" * 32})

    def test_defaults_to_the_master_in_the_identity_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            with patch("hivemind_bus_client.scripts.NodeIdentity",
                       return_value=identity):
                result = CliRunner().invoke(forget_server, [])

            self.assertEqual(result.exit_code, 0)
            self.assertNotIn("hive.example:5678", identity.pinned_noise_keys)

    def test_accepts_a_host_with_a_scheme(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            with patch("hivemind_bus_client.scripts.NodeIdentity",
                       return_value=identity):
                result = CliRunner().invoke(
                    forget_server,
                    ["--host", "ws://hive.example", "--port", "5678"])

            self.assertEqual(result.exit_code, 0)
            self.assertNotIn("hive.example:5678", identity.pinned_noise_keys)

    def test_unknown_server_lists_what_is_pinned(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            with patch("hivemind_bus_client.scripts.NodeIdentity",
                       return_value=identity):
                result = CliRunner().invoke(
                    forget_server, ["--host", "nowhere", "--port", "5678"])

            self.assertEqual(result.exit_code, 0)
            self.assertIn("no pinned key for nowhere:5678", result.output)
            self.assertIn("hive.example:5678", result.output)
            self.assertEqual(len(identity.pinned_noise_keys), 2)

    def test_removal_is_written_to_disk(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            from json_database import JsonStorage
            from hivemind_bus_client.identity import NodeIdentity
            identity = _make_identity(tmpdir)
            path = identity.IDENTITY_FILE.path
            with patch("hivemind_bus_client.scripts.NodeIdentity",
                       return_value=identity):
                CliRunner().invoke(
                    forget_server, ["--host", "hive.example", "--port", "5678"])

            reloaded = NodeIdentity(
                identity_file=JsonStorage(path, disable_lock=True))
            self.assertEqual(reloaded.pinned_noise_keys,
                             {"other.example:5678": "bb" * 32})

    def _run(self, identity, *args, exit_code=0):
        with patch("hivemind_bus_client.scripts.NodeIdentity",
                   return_value=identity):
            result = CliRunner().invoke(forget_server, args)
        self.assertEqual(result.exit_code, exit_code, result.output)
        return result.output

    def test_forgets_the_same_key_under_the_node_id(self):
        """The HTTP client pins the same server under its node_id."""
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            identity.pin_noise_key("same node", "aa" * 32)
            identity.pin_noise_key("other node", "bb" * 32)
            # the same server under a second name keeps its host:port pin
            identity.pin_noise_key("10.0.0.5:5678", "aa" * 32)

            output = self._run(identity)

            self.assertIn("under the server node_id, where the HTTP client", output)
            self.assertEqual(identity.pinned_noise_keys,
                             {"other.example:5678": "bb" * 32,
                              "other node": "bb" * 32,
                              "10.0.0.5:5678": "aa" * 32})
            self.assertIn(f"--pinned-key {'bb' * 32}  (node_id: 'other node')", output)
            self.assertNotIn("the next connection will trust", output)
            self.assertIn("the next connection of the sync client will trust", output)
            self.assertIn("If a pin below belongs to this server, the async "
                          "client and the HTTP client accept only its key", output)

    def test_a_host_with_an_invisible_character_is_reported_as_forgotten(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            identity.pin_noise_key("hive\u200b.example:5678", "cc" * 32)

            output = self._run(identity, "--host", "hive\u200b.example")

            self.assertIn("forgot pinned key for hive\u200b.example:5678", output)
            self.assertNotIn("node_id", output)
            self.assertEqual(len(identity.pinned_noise_keys), 2)

    def test_only_a_host_port_pin_says_nothing_about_the_http_client(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output = self._run(_make_identity(tmpdir))
            self.assertNotIn("node_id", output)
            self.assertIn("the next connection will trust and pin the key it sees", output)

    def test_a_node_id_pin_is_listed_and_never_guessed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            identity.forget_noise_key("hive.example:5678")
            identity.pin_noise_key("a\nnode", "cc" * 32)
            before = dict(identity.pinned_noise_keys)

            output = self._run(identity)

            self.assertIn("no pinned key for hive.example:5678", output)
            self.assertIn("pinned servers: other.example:5678\n", output)
            self.assertIn(f"--pinned-key {'cc' * 32}  (node_id: 'a\\nnode')", output)
            self.assertEqual(identity.pinned_noise_keys, before)

    def test_pinned_key_forgets_only_the_named_node_id_pin(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            identity.pin_noise_key("node a", "aa" * 32)
            identity.pin_noise_key("node b", "bb" * 32)

            output = self._run(identity, "--pinned-key", "aa" * 32)

            self.assertIn(f"forgot pinned key {'aa' * 32}", output)
            self.assertEqual(identity.pinned_noise_keys,
                             {"hive.example:5678": "aa" * 32,
                              "other.example:5678": "bb" * 32,
                              "node b": "bb" * 32})

            output = self._run(identity, "--pinned-key", "dd" * 32)
            self.assertIn("no pin under a server node_id has the key", output)
            self.assertEqual(len(identity.pinned_noise_keys), 3)

    def test_pinned_key_refuses_a_host(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            self._run(identity, "--pinned-key", "aa" * 32, "--host", "h", exit_code=2)
            self.assertEqual(len(identity.pinned_noise_keys), 2)

    def test_an_empty_pinned_key_removes_nothing(self):
        """An unset shell variable must not turn into a plain forget-server."""
        for value in ("", "  "):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmpdir:
                identity = _make_identity(tmpdir)
                identity.pin_noise_key("node a", "aa" * 32)
                before = dict(identity.pinned_noise_keys)

                output = self._run(identity, "--pinned-key", value, exit_code=2)

                self.assertIn("--pinned-key needs the key", output)
                self.assertEqual(identity.pinned_noise_keys, before)

    def test_a_node_id_cannot_send_control_characters_to_the_terminal(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            identity.pin_noise_key("evil\x1b[2J node", "cc" * 32)
            identity.pin_noise_key("evil\x1b[2J:5678", "dd" * 32)

            # no pin exists there, so the command prints both lists
            output = self._run(identity, "--host", "nowhere")

            self.assertNotIn("\x1b", output)
            self.assertIn("'evil\\x1b[2J node'", output)
            self.assertIn("'evil\\x1b[2J:5678'", output)


if __name__ == "__main__":
    unittest.main()


class TestARoutingCommandSendsAnEnvelope(unittest.TestCase):
    """HIVEMIND-MSG-1 §4: an ESCALATE or PROPAGATE payload IS a HiveMessage.

    Both commands passed the Layer-1 ``Message`` straight in. The constructor
    turns one into ``{"type", "data", "context"}``, which carries no
    ``msg_type`` and is therefore not the nested envelope §4 requires. The far
    end raises ``TypeError`` the moment it reads ``.payload``, so the frame is
    unusable and the sender is told nothing.
    """

    def _emitted(self, command):
        """Drive the real click command with the network stubbed out, and
        return the HiveMessage it emitted."""
        from hivemind_bus_client.message import HiveMessage

        sent = []

        class _Node:
            def __init__(self, *a, **kw):
                self.connected_event = unittest.mock.MagicMock()
                self.emitter = unittest.mock.MagicMock()

            def connect(self, *a, **kw):
                pass

            def wait_for_handshake(self, **kw):
                pass

            def server_answers(self):
                return True

            def on_mycroft(self, *a):
                pass

            def emit(self, message):
                sent.append(message)

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as tmpdir:
            identity = _make_identity(tmpdir)
            identity.password = "pw"
            identity.access_key = "key"
            identity.save()
            with patch("hivemind_bus_client.scripts._node_identity",
                       return_value=identity), \
                 patch("hivemind_bus_client.scripts._Client",
                       _Node):
                result = CliRunner().invoke(
                    command, ["--msg", "speak",
                              "--payload", '{"utterance": "hi"}',
                              # the flag under test in
                              # test_the_outer_envelope_carries_the_site_id
                              "--siteid", "test-site"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(len(sent), 1)
        self.assertIsInstance(sent[0], HiveMessage)
        return sent[0]

    def test_escalate_wraps_the_message_in_a_bus_envelope(self):
        from hivemind_bus_client.message import HiveMessageType
        from hivemind_bus_client.scripts import escalate

        outer = self._emitted(escalate)
        self.assertEqual(outer.msg_type, HiveMessageType.ESCALATE)
        inner = outer.as_dict["payload"]
        self.assertIn("msg_type", inner,
                      "a routing payload must itself be an envelope (§4)")
        self.assertEqual(inner["msg_type"], HiveMessageType.BUS)

    def test_propagate_wraps_the_message_in_a_bus_envelope(self):
        from hivemind_bus_client.message import HiveMessageType
        from hivemind_bus_client.scripts import propagate

        outer = self._emitted(propagate)
        self.assertEqual(outer.msg_type, HiveMessageType.PROPAGATE)
        inner = outer.as_dict["payload"]
        self.assertIn("msg_type", inner)
        self.assertEqual(inner["msg_type"], HiveMessageType.BUS)

    def test_the_layer_1_message_still_arrives_intact(self):
        """The control: wrapping must not lose what the operator typed."""
        from hivemind_bus_client.scripts import escalate

        outer = self._emitted(escalate)
        inner_bus = outer.payload          # the nested HiveMessage
        self.assertEqual(inner_bus.payload.msg_type, "speak")
        self.assertEqual(inner_bus.payload.data, {"utterance": "hi"})

    def test_the_far_end_can_read_the_payload(self):
        """What the defect actually broke: dereferencing .payload raised
        TypeError, which is what a receiving node does on arrival."""
        from hivemind_bus_client.message import HiveMessage, HiveMessageType
        from hivemind_bus_client.scripts import propagate

        outer = self._emitted(propagate)
        inner = outer.payload
        self.assertIsInstance(inner, HiveMessage)
        self.assertEqual(inner.msg_type, HiveMessageType.BUS)
        self.assertEqual(inner.payload.msg_type, "speak")

    def test_the_outer_envelope_carries_the_site_id(self):
        """HIVEMIND-MSG-1 §5: an unset target_site_id means NO node may
        deliver the inner BUS message. The frame travels and nothing acts on
        it, so a parseable envelope with the key unset is still undeliverable.
        The key is read from the OUTER envelope.

        --siteid was reaching node.connect, which declares this node's own
        site, and never the message.
        """
        from hivemind_bus_client.scripts import escalate, propagate

        for command in (escalate, propagate):
            with self.subTest(command=command.name):
                outer = self._emitted(command)
                self.assertEqual(outer.as_dict["target_site_id"],
                                 "test-site",
                                 "the site the operator named must be on the "
                                 "outer envelope, or no node may deliver it")

    def test_the_inner_envelope_does_not_carry_it(self):
        """The control. §5 says the key is read from the OUTER envelope, so
        setting it on the inner one would look right and deliver nothing."""
        from hivemind_bus_client.scripts import escalate

        outer = self._emitted(escalate)
        self.assertIsNone(outer.as_dict["payload"].get("target_site_id"))
