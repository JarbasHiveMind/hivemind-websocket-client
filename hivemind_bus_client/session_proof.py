"""Proof that an HTTP request comes from the node that holds a Noise session.

HIVEMIND-TRANSPORT-1 §4.1. The access key names a node and is not a secret,
so a server needs more than the key before a request drains the queue of a
session or ends it. The node signs each request with a key that both peers
derive from the session and that no frame carries.
"""
import hashlib
import hmac
import re
import threading
from typing import Optional

#: Label of the key derivation (HIVEMIND-TRANSPORT-1 §4.1).
SESSION_PROOF_LABEL = b"HIVEMIND-HTTP-SESSION-PROOF-1"

# no sign, no leading zero, no non-ASCII digit: one counter has one spelling
_PROOF = re.compile(r"([1-9][0-9]{0,18})\.([0-9a-f]{64})")


class SessionProof:
    """Signs the requests of one session, or checks them on the server."""

    def __init__(self, key: bytes):
        self._key = key
        self._counter = 0
        self._lock = threading.Lock()

    @property
    def key(self) -> bytes:
        return self._key

    def _mac(self, operation: str, counter: int, body: bytes) -> str:
        text = f"{operation}\n{counter}\n{hashlib.sha256(body).hexdigest()}"
        return hmac.new(self._key, text.encode("utf-8"), hashlib.sha256).hexdigest()

    def sign(self, operation: str, body: bytes = b"") -> str:
        """The value of the ``proof`` parameter for one request.

        Args:
            operation: last segment of the request path, e.g. ``get_messages``.
            body: the request body, byte for byte as it is sent.
        """
        with self._lock:
            self._counter += 1
            counter = self._counter
        return f"{counter}.{self._mac(operation, counter, body)}"

    def verify(self, operation: str, body: bytes, proof: str) -> Optional[int]:
        """The counter of a correct proof, or None.

        A correct proof can still be a copy: the caller must refuse a counter
        that it accepted before.
        """
        match = _PROOF.fullmatch(proof)
        if match is None:
            return None
        counter = int(match[1])
        if not hmac.compare_digest(self._mac(operation, counter, body), match[2]):
            return None
        return counter
