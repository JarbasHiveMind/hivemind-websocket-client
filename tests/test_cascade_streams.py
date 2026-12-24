"""HIVEMIND-AGENT-1 §4.3: a gatherer keys the answers to a CASCADE by query
identifier and responder, and does not let that state grow without limit."""
import time
from unittest.mock import MagicMock

import pytest
from ovos_bus_client.message import Message

from hivemind_bus_client.identity import NodeIdentity
from hivemind_bus_client.message import HiveMessage, HiveMessageType
from hivemind_bus_client.protocol import QUERY_STREAM_END, HiveMindSlaveProtocol

WINDOW = 0.2


class _Asker:
    """A protocol that gets answers, and the utterances on its bus."""

    def __init__(self, select=None):
        self.slave = HiveMindSlaveProtocol(
            hm=MagicMock(session_id="s"), identity=MagicMock(spec=NodeIdentity),
            site_id="kitchen", cascade_timeout=WINDOW, cascade_select_callback=select)
        self.slave.internal_protocol = MagicMock()

    def _receive(self, message, query, node):
        self.slave.handle_cascade(HiveMessage(
            HiveMessageType.CASCADE, HiveMessage(HiveMessageType.BUS, message),
            metadata={"query_id": query, "responder_peer": node,
                      "originator_peer": "me", "is_response": True}))

    def answer(self, *chunks, query="q1", node="node-1"):
        for chunk in chunks:
            self._receive(Message("speak", {"utterance": chunk}), query, node)

    def complete(self, query="q1", node="node-1"):
        self._receive(Message(QUERY_STREAM_END, {}), query, node)

    def spoken(self):
        return [c.args[0].data["utterance"]
                for c in self.slave.internal_protocol.bus.emit.call_args_list]


def _wait_for_the_window():
    time.sleep(WINDOW + 0.3)


def _first(answers):
    return answers[0]


@pytest.mark.parametrize("select", [None, _first, lambda answers: answers[-1]],
                         ids=["no-callback", "first-chunk", "last-chunk"])
def test_a_streamed_answer_is_delivered_whole_and_in_order(select):
    asker = _Asker(select)
    asker.answer("one", "two", "three")
    asker.complete()
    _wait_for_the_window()
    assert asker.spoken() == ["one", "two", "three"]


def test_only_the_selected_responder_is_delivered():
    asker = _Asker(lambda answers: next(
        a for a in answers if a.payload.payload.data["utterance"] == "b2"))
    asker.answer("a1", node="a")
    asker.answer("b1", node="b")
    asker.answer("a2", node="a")
    asker.answer("b2", node="b")
    _wait_for_the_window()
    assert asker.spoken() == ["b1", "b2"]


def test_the_rest_of_the_selected_stream_follows_the_window():
    asker = _Asker(_first)
    asker.answer("a1", node="a")
    asker.answer("b1", node="b")
    _wait_for_the_window()
    asker.answer("b2", node="b")
    asker.answer("a2", node="a")
    asker.complete(node="b")
    asker.answer("a3", node="a")
    asker.complete(node="a")
    _wait_for_the_window()
    assert asker.spoken() == ["a1", "a2", "a3"]


def test_no_chunk_is_taken_after_the_end_of_the_stream():
    asker = _Asker(_first)
    asker.answer("one")
    asker.complete()
    asker.answer("in the window")
    _wait_for_the_window()
    asker.answer("after the window")
    _wait_for_the_window()
    assert asker.spoken() == ["one"]


def test_two_queries_have_their_own_windows():
    batches = []

    def select(answers):
        batches.append(sorted(a.metadata["query_id"] for a in answers))
        return answers[0]

    asker = _Asker(select)
    asker.answer("first question", query="q1")
    asker.answer("second question", query="q2")
    _wait_for_the_window()
    assert sorted(batches) == [["q1"], ["q2"]]
    assert sorted(asker.spoken()) == ["first question", "second question"]


def test_a_late_responder_gives_no_second_answer():
    asker = _Asker()
    asker.answer("in time", node="a")
    _wait_for_the_window()
    asker.answer("late", node="b")
    _wait_for_the_window()
    assert asker.spoken() == ["in time"]


def test_answers_with_no_responder_are_separate_answers():
    asker = _Asker(lambda answers: answers[-1])
    asker.answer("one", node=None)
    asker.complete(node=None)
    asker.answer("two", node=None)
    _wait_for_the_window()
    asker.answer("three", node=None)
    assert asker.spoken() == ["two"]


def test_answers_with_no_query_id_start_a_new_gathering_after_a_selection():
    asker = _Asker()
    for question, node in (("first", "a"), ("second", "b")):
        asker.answer(question, query=None, node=node)
        _wait_for_the_window()
    assert asker.spoken() == ["first", "second"]


def test_the_early_end_counts_nodes_and_not_chunks():
    batches = []
    asker = _Asker(lambda answers: batches.append(len(answers)) or answers[0])
    asker.slave.hive_mapper = MagicMock(nodes={"a": None, "b": None})
    asker.answer("a1", "a2", node="a")
    assert batches == []
    asker.answer("b1", node="b")
    assert batches == [3]
    asker.answer("a3", node="a")
    assert asker.spoken() == ["a1", "a2", "a3"]


def test_a_message_that_the_callback_makes_is_delivered_alone():
    made = HiveMessage(HiveMessageType.CASCADE, HiveMessage(
        HiveMessageType.BUS, Message("speak", {"utterance": "a summary"})),
        metadata={"responder_peer": "node-1"})
    asker = _Asker(lambda answers: made)
    asker.answer("one", "two")
    _wait_for_the_window()
    asker.answer("three")
    assert asker.spoken() == ["a summary"]


@pytest.mark.parametrize("query, node", [({"a": 1}, "a"), ("q1", {"a": 1})],
                         ids=["query-id", "responder"])
def test_an_identifier_that_is_not_text_does_not_stop_the_answer(query, node):
    asker = _Asker()
    asker.answer("one", query=query, node=node)
    _wait_for_the_window()
    assert asker.spoken() == ["one"]


def test_the_state_of_the_gatherings_has_a_limit():
    asker = _Asker(_first)
    asker.slave.cascade_timeout = 60
    limit = HiveMindSlaveProtocol.MAX_CASCADES
    asker.answer("answer", query="oldest")
    oldest = asker.slave.cascade_aggregator
    for n in range(limit):
        asker.answer("answer", query=f"q{n}")
    gatherings = asker.slave._cascades
    try:
        assert list(gatherings) == [f"q{n}" for n in range(limit)]
        assert oldest._timer is None  # it holds no thread
        assert oldest.responses == []
    finally:
        for gathering in gatherings.values():
            gathering.cancel()
