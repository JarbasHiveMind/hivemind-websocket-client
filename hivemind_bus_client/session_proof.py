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

#: Label of the key derivation (HIVEMIND-TRANSPORT-1 §4.1).
SESSION_PROOF_LABEL = b"HIVEMIND-HTTP-SESSION-PROOF-1"

# no sign, no leading zero, no non-ASCII digit: one counter has one spelling
_PROOF = re.compile(r"([1-9][0-9]{0,17})\.([0-9a-f]{64})")


class SessionProof:
    """Signs the requests of one session, or checks them on the server.

    A client can have many requests on the way, so a counter may arrive late:
    a poll can wait on a lost packet while a large message goes out in many
    frames. The server accepts one that is less than ``WINDOW`` behind.
    """
    WINDOW = 4096

    def __init__(self, key: bytes):
        self._key = key
        self._counter = 0  # the highest one signed, or accepted
        self._seen = 0  # bit n: the counter _counter - n was accepted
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

    @property
    def used(self) -> bool:
        """True after the first proof: from then on each request needs one."""
        return self._counter > 0

    def verify(self, operation: str, body: bytes, proof: str) -> bool:
        """Accept a correct proof, one time."""
        match = _PROOF.fullmatch(proof)
        if match is None:
            return False
        counter = int(match[1])
        if not hmac.compare_digest(self._mac(operation, counter, body), match[2]):
            return False
        with self._lock:
            if counter > self._counter:
                shift = min(counter - self._counter, self.WINDOW)
                self._seen = ((self._seen << shift) | 1) & ((1 << self.WINDOW) - 1)
                self._counter = counter
                return True
            age = self._counter - counter
            if age >= self.WINDOW or self._seen >> age & 1:
                return False
            self._seen |= 1 << age
            return True
