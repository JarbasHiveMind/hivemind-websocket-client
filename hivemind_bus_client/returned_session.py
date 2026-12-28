"""The session state that the server returns, kept by the client."""
import time
from copy import deepcopy
from typing import Optional

from ovos_bus_client import Message


class ReturnedSession:
    """Sends the session state that the server returned with the next message.

    ovos-core stores nothing for a named session: the client is the store
    (OVOS-SESSION-2 §2.5). Each client class of this package inherits this one.
    """

    # The state record (OVOS-SESSION-1 §2.1) and the active persona
    # (OVOS-PERSONA-1 §3). Override fields such as pipeline and
    # blacklisted_skills belong to the node and are never kept.
    _SESSION_STATE_FIELDS = ("active_handlers", "converse_handlers",
                             "response_mode", "intent_context", "persona_id")
    #: the state that the server last returned for the session of this client
    hub_session: Optional[dict] = None

    def _keep_returned_session(self, message: Message) -> None:
        """Replace the stored state with the state in a message of the server.

        A field that the server did not return is forgotten. Call this before
        the message goes to internal_bus: a bus stamps its own session onto a
        message that has none, and that session is not state of the server.
        """
        carrier = message.context.get("session")
        if isinstance(carrier, dict) and carrier.get("session_id") == self.session_id:
            self.hub_session = {
                **{k: deepcopy(carrier[k]) for k in self._SESSION_STATE_FIELDS
                   if k in carrier},
                "session_id": carrier["session_id"], "site_id": self.site_id}

    def _add_session(self, context: dict) -> None:
        """Give an outgoing context its session.

        A session that the caller set stays, and gets only the ids it lacks.
        """
        if not context.get("session"):
            stored = self.hub_session or {}
            # the caller can change session_id and site_id at any time
            context["session"] = (
                {**deepcopy(stored), "site_id": self.site_id}
                if stored.get("session_id") == self.session_id else {})
            mode = context["session"].get("response_mode")
            if isinstance(mode, dict) and mode.get("expires_at", float("inf")) <= time.time():
                # an expired response mode is inert (OVOS-CONVERSE-1 §2.2)
                del context["session"]["response_mode"]
        session = context["session"]
        if not session.get("session_id"):
            session["session_id"] = self.session_id
        if not session.get("site_id"):
            session["site_id"] = self.site_id
