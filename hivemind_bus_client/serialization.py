import json
import sys
import zlib
from inspect import signature
from typing import Union

from bitstring import BitArray, Bits, ReadError

from hivemind_bus_client.exceptions import (MalformedBinaryFrame, MetadataTooLarge,
                                            UnsupportedProtocolVersion)
from ovos_bus_client.message import Message
from hivemind_bus_client.message import (HiveMessageType, HiveMessage,
                                        HiveMindBinaryPayloadType,
                                        MalformedWirePayload)
from hivemind_bus_client.util import compress_payload, decompress_payload, cast2bytes, bytes2str

PROTOCOL_VERSION = 1  # integer, a version increase signals new functionality added
                      # version 0 is the original hivemind protocol, 1 supports handshake + binary


# WIRE-1 §4.2: the 5-bit codes below are frozen for wire compatibility
# with every deployed HiveMind decoder (this library, hivemind-core,
# and the HiveMind-js peer). They match the HIVEMIND-WIRE-1 §4.2 table
# exactly. A receiver MUST reject a frame carrying an unassigned 5-bit
# code as malformed; every code in this map is assigned and round-trips,
# and every other code is unassigned and is rejected by
# _decode_bitstring_v1. Code 11 was THIRDPRTY, which is now removed and
# stays reserved; do not reuse it. A new type takes the next free code
# from 13.
_INT2TYPE = {0: HiveMessageType.HANDSHAKE,
             1: HiveMessageType.BUS,
             2: HiveMessageType.SHARED_BUS,
             3: HiveMessageType.BROADCAST,
             4: HiveMessageType.PROPAGATE,
             5: HiveMessageType.ESCALATE,
             6: HiveMessageType.HELLO,
             7: HiveMessageType.QUERY,
             8: HiveMessageType.CASCADE,
             9: HiveMessageType.PING,
             10: HiveMessageType.RENDEZVOUS,
             12: HiveMessageType.BINARY}

_TYPE2INT = {v: k for k, v in _INT2TYPE.items()}

# Types with no assigned 5-bit code. INTERCOM is the only one today: it has
# never had a code, so it can only travel as a text-encoded frame. Senders
# check this before choosing a framing.
BINARY_ENCODABLE_TYPES = frozenset(_TYPE2INT)

# WIRE-1 §4.1: the metadata-length field is 8 bits, so a frame carries at
# most this many bytes of metadata. It is a hard limit of the frame layout.
MAX_METADATA_BYTES = 255


def get_bitstring(hive_type=HiveMessageType.BUS, payload=None,
                  compressed=None, hivemeta=None,
                  binary_type=HiveMindBinaryPayloadType.UNDEFINED,
                  proto_version=PROTOCOL_VERSION, versioned=False):
    if proto_version <= 1:
        if compressed is None:  # auto
            comp = _get_bitstring_v1(hive_type, payload, True, hivemeta, binary_type, versioned)
            try:
                unc = _get_bitstring_v1(hive_type, payload, False, hivemeta, binary_type, versioned)
            except MetadataTooLarge:
                # WIRE-1 §4.1 names compression as a way to bring an over-long
                # metadata block under the limit; take it before giving up.
                return comp
            if len(unc) <= len(comp):
                return unc
            return comp
        return _get_bitstring_v1(hive_type, payload, bool(compressed), hivemeta, binary_type, versioned)
    raise UnsupportedProtocolVersion(f"Max Supported Version: {PROTOCOL_VERSION}")


def _get_bitstring_v1(hive_type=HiveMessageType.BUS, payload=None,
                      compressed=True, hivemeta=None,
                      binary_type=HiveMindBinaryPayloadType.UNDEFINED, versioned=False):
    if hive_type not in _TYPE2INT:
        # WIRE-1 §4.3: a type with no assigned 5-bit code cannot be binarized
        # and must travel as a text-encoded frame. Encoding it anyway used to
        # fall back to a wrong code and mislabel the frame.
        raise ValueError(
            f"{hive_type} has no assigned WIRE-1 message-type code and "
            f"cannot be sent as a binary frame; send it as text instead"
        )

    binmap = {e: e.value for e in HiveMindBinaryPayloadType}

    s = BitArray()
    s.append(f'uint:1={int(1)}')  # always start with a 1, 0s to the left for padding so it can be cast to bytes
    s.append(f'uint:1={int(versioned)}')  # 1 bit unsigned integer - requires protocol version
    if versioned:
        s.append(f'uint:8={PROTOCOL_VERSION}')
    s.append(f'uint:5={_TYPE2INT[hive_type]}')  # 5 bit unsigned integer - the hive msg type
    s.append(f'uint:1={int(bool(compressed))}')  # 1 bit unsigned integer - payload is zlib compressed

    # NOTE: hivemind meta is reserved TBD arbitrary data
    hivemeta = cast2bytes(hivemeta or {}, compressed)
    if len(hivemeta) > MAX_METADATA_BYTES:
        # WIRE-1 §4.1: the sender must shorten the metadata, compress it, or
        # send the message as text. It must never build the frame anyway: the
        # length field would wrap and every field after it becomes unreadable.
        raise MetadataTooLarge(
            f"metadata block is {len(hivemeta)} bytes, over the "
            f"{MAX_METADATA_BYTES} byte binary-frame limit; "
            f"send this message as a text frame instead"
        )
    s.append(f'uint:8={len(hivemeta)}')  # 8 bit unsigned integer - N of bytes for metadata
    s.append(hivemeta)  # arbitrary hivemind meta

    # when payload is binary data meant to be passed along raw and not parsed
    if hive_type == HiveMessageType.BINARY:
        # MSG-1 §4: "For BINARY, the payload is an opaque byte string with an
        # associated handling instruction". Anything else is refused here
        # rather than appended, because BitArray.append() does not reject it:
        # it reads a dict as a one-bit token, so the whole payload became a
        # single bit on the wire, and it reads a str as a format spec, so a
        # text payload raised from inside bitstring instead of naming the
        # problem.
        if not isinstance(payload, (bytes, bytearray, memoryview, Bits)):
            raise MalformedWirePayload(
                f"a BINARY payload must be an opaque byte string, got "
                f"{type(payload).__name__} (HIVEMIND-MSG-1 §4)")
        # 4 bit unsigned integer - integer indicating pseudo format of bin content
        s.append(f'uint:4={binmap.get(binary_type, 0)}')
    # the remaining bits are the payload
    else:
        # MSG-1 §4: every other binarizable type carries an object payload --
        # a Layer-1 bus message for BUS and SHARED_BUS, a nested HiveMessage
        # for the routing types. The text path refuses a non-object at
        # HiveMessage.from_wire(); this path did not, so a str was written to
        # the frame as raw bytes that no peer can parse. The message was then
        # dropped at the far end, where the sender never learns of it, rather
        # than refused here. A list or an int reached BitArray.append() and
        # raised a bare AssertionError naming nothing.
        if hasattr(payload, "serialize"):
            payload = payload.serialize()
        if isinstance(payload, str):
            # A Message arrives here as its own JSON text, so text is a
            # legitimate form: the same object, already encoded. Text that
            # does not decode to an object is not, and that is the shape
            # that used to reach the wire as raw bytes.
            try:
                decoded = json.loads(payload)
            except ValueError:
                raise MalformedWirePayload(
                    f"{hive_type} payload is a string that is not JSON "
                    f"(HIVEMIND-MSG-1 §4)")
            if not isinstance(decoded, dict):
                raise MalformedWirePayload(
                    f"{hive_type} payload must be a JSON object, got JSON "
                    f"{type(decoded).__name__} (HIVEMIND-MSG-1 §4)")
        elif not isinstance(payload, dict):
            raise MalformedWirePayload(
                f"{hive_type} payload must be a JSON object, got "
                f"{type(payload).__name__} (HIVEMIND-MSG-1 §4)")
        payload = cast2bytes(payload, compressed)

    s.append(payload)

    # pad: 0 bits on the left up to a byte boundary. prepend() is used rather
    # than insert(), whose argument order bitstring 5 reversed.
    pad = -len(s) % 8
    if pad:
        s.prepend(f'uint:{pad}=0')

    return s


class _FrameReader:
    """A read cursor over a binary frame.

    The decoder reads a frame field by field. bitstring 4 provided that cursor
    as ``BitStream``; bitstring 5 removed ``BitStream`` and moved sequential
    reads to a ``Reader`` class that bitstring 4 does not have. Slicing a
    ``Bits`` behaves the same in both, so the cursor is kept here and both
    major versions decode identically.

    ``read(n)`` returns the next ``n`` bits as ``Bits`` and raises
    ``ReadError`` when fewer than ``n`` remain, as ``BitStream.read`` did.
    """

    __slots__ = ("_bits", "pos")

    def __init__(self, frame):
        self._bits = Bits(frame)
        self.pos = 0

    def __len__(self):
        return len(self._bits)

    def read(self, n: int) -> Bits:
        end = self.pos + n
        if n < 0 or end > len(self._bits):
            raise ReadError(f"cannot read {n} bits at position {self.pos}: "
                            f"only {len(self._bits) - self.pos} remain")
        chunk = self._bits[self.pos:end]
        self.pos = end
        return chunk


def is_handshake_frame(frame: Union[bytes, str, dict]) -> bool:
    """True for a readable cleartext HELLO or HANDSHAKE.

    No other frame is valid before the session exists (HIVEMIND-CRYPTO-1 §3.5,
    HIVEMIND-MSG-1 §3).
    """
    try:
        message = (decode_bitstring(bytes(frame))
                   if isinstance(frame, (bytes, bytearray))
                   else HiveMessage.from_wire(frame))
    except Exception:  # noqa: BLE001 - any failure means that it is unreadable
        return False
    return message.msg_type in (HiveMessageType.HELLO, HiveMessageType.HANDSHAKE)


def decode_bitstring(bitstr):
    """Decode a WIRE-1 §4 binary frame into a HiveMessage.

    Raises MalformedBinaryFrame for any frame the layout cannot account for
    and UnsupportedProtocolVersion for a frame-format version this decoder
    does not implement; nothing else escapes for a bad frame.
    """
    s = _FrameReader(bitstr)
    try:
        pad = False
        while not pad:
            pad = s.read(1).bool
        versioned = s.read(1).bool
        if versioned:
            proto_version = s.read(8).uint
        else:
            proto_version = PROTOCOL_VERSION
        if proto_version <= 1:
            return _decode_bitstring_v1(s)
    except (ReadError, ValueError, UnicodeDecodeError, zlib.error) as e:
        if isinstance(e, (MalformedBinaryFrame, UnsupportedProtocolVersion)):
            raise
        raise MalformedBinaryFrame(f"malformed binary frame: {e}") from e
    raise UnsupportedProtocolVersion(f"Max Supported Version: {PROTOCOL_VERSION}")


def _decode_bitstring_v1(s):
    binmap = {e: e.value for e in HiveMindBinaryPayloadType}

    type_code = s.read(5).uint
    if type_code not in _INT2TYPE:
        # WIRE-1 §4.2: "A receiver MUST reject a frame carrying an
        # unassigned or reserved value as malformed."
        raise MalformedBinaryFrame(
            f"malformed binary frame: unassigned WIRE-1 message-type "
            f"code {type_code} (assigned codes: "
            f"{sorted(_INT2TYPE)})"
        )
    hive_type = _INT2TYPE[type_code]
    compressed = s.read(1).bool  # note: bool(Bits) checks length (always True), .bool reads the actual bit

    metalen = s.read(8).uint * 8
    if metalen > len(s) - s.pos:
        raise MalformedBinaryFrame(
            f"malformed binary frame: metadata_len claims {metalen // 8} bytes "
            f"but only {(len(s) - s.pos) // 8} remain")
    meta = s.read(metalen)

    # WIRE-1 §4.1: senders emit the canonical ``{}``, but a zero-length
    # metadata block MUST decode as the empty object.
    if metalen:
        meta = json.loads(bytes2str(meta.bytes, compressed))
    else:
        meta = {}

    is_bin = hive_type == HiveMessageType.BINARY
    bin_type = HiveMindBinaryPayloadType.UNDEFINED
    if is_bin:
        bin_type = binmap.get(s.read(4).uint, 0)

    payload_len = len(s) - s.pos
    payload = s.read(payload_len)

    route = None
    if not is_bin:
        payload = bytes2str(payload.bytes, compressed)
        route = _route_from_payload(payload)
        # This is a wire door, like `from_wire`: the payload arrives as JSON
        # text and is parsed HERE, then checked against HIVEMIND-MSG-1 §4.
        # The constructor used to do the parsing, which made it repair an
        # inner payload one level down (see message.py). A frame whose
        # payload is not a JSON object raises MalformedWirePayload, which is
        # a ValueError, and the callers of this function already treat a bad
        # frame as one.
        try:
            payload = json.loads(payload)
        except ValueError as err:
            raise MalformedWirePayload(
                f"{hive_type} binary frame payload is not JSON: {err} "
                f"(HIVEMIND-MSG-1 §4)") from err
        payload = HiveMessage._wire_payload(hive_type, payload)
    else:
        payload = payload.bytes

    return HiveMessage(hive_type, payload,
                       metadata=meta, bin_type=bin_type, route=route)


def _route_from_payload(payload: str):
    """Recover the envelope ``route`` of a binary frame from its payload.

    The WIRE-1 §4.3 binary frame carries only the message type, the metadata
    and the payload - it has no field for the envelope ``route``, and the
    metadata field is limited to 255 bytes, which a real route does not fit.
    A frame therefore used to arrive with an empty route, and HIVEMIND-MSG-1
    §5 loop suppression on the receiving node saw nothing: a relay's own hop
    was gone, so the message could cycle back through that relay undetected.

    A wrapper envelope (ESCALATE, PROPAGATE, CASCADE, ...) carries a
    serialized HiveMessage as its payload, and a relay keeps the two routes
    equal - it stamps its hop on the inner message and copies the result onto
    the envelope. The inner route survives binarization, so it is the
    authoritative copy and is restored here. Payloads that are not a
    HiveMessage (a mycroft Message in a BUS frame) have no route and give
    None, which keeps the previous behaviour.
    """
    try:
        data = json.loads(payload)
    except (ValueError, TypeError):
        return None
    if isinstance(data, dict) and data.get("route"):
        return data["route"]
    return None


def mycroft2bitstring(msg, compressed=False):
    if isinstance(msg, str):
        msg = Message.deserialize(msg)
    return get_bitstring(HiveMessageType.BUS, payload=msg, hivemeta=msg.context, compressed=compressed)


if __name__ == "__main__":
    d = {e: e.value for e in HiveMindBinaryPayloadType}
    from hivemind_bus_client.message import Message

    text = """The Mycroft project is also working on and selling smart speakers that run its software. All of its hardware is open-source, released under the CERN Open Hardware Licence.
Its first hardware project was the Mark I, targeted primarily at developers. Its production was partially funded through a Kickstarter campaign, which finished successfully. Units started shipping out in April 2016.
Its most recent hardware project is the Mark II, intended for general usage, not just for developers. Unlike the Mark I, the Mark II is equipped with a screen, being able to relay information both visually as well as acoustically. As with the Mark I, the Mark II's production was partially funded through a Kickstarter campaign, which wrapped up in February 2018, hitting almost 8 times its original goal. As of February 2021, the Mark II had not yet begun shipping to crowd-funders, though shipping of the Development Kit was imminent.
Mycroft announced that a third hardware project, Mark III, will be offered through Kickstarter, and that an entire product line of Mark I, II, and III will be released to stores by November, 2019"""

    payload = Message("speak", {"utterance": text})

    json_plod = HiveMessage(HiveMessageType.BUS, payload)
    n_json_bits = len(json_plod.serialize().encode("utf-8")) * 8
    # 10096 - naive json2bytes

    bitstr = get_bitstring(hive_type=HiveMessageType.BUS,
                           payload=payload,
                           compressed=False)
    n_unc_bits = len(bitstr)
    # 9494  - uncompressed HM

    bitstr = get_bitstring(hive_type=HiveMessageType.BUS,
                           payload=payload,
                           compressed=True)
    n_enc_bits = len(bitstr)
    # 4886 - compressed HM  (small strings might actually become larger)

    decoded = decode_bitstring(bitstr)
    print(decoded)

    payload = HiveMessage(HiveMessageType.BUS,
                          payload=Message("speak", {"utterance": "RED ALERT"}))
    bitstr = get_bitstring(hive_type=HiveMessageType.BROADCAST,
                           payload=payload,
                           compressed=False)

    decoded = decode_bitstring(bitstr)
    print(decoded)

    compressed = compress_payload(text).hex()


    # 789c5590c16e84300c44ef7cc51c5ba942bdee1fb4528ffb03261848156c9418e8fe7d9daebab0b72863cfbcf1758a05c32ac1a20afc6d1363c971a67c4314e33c506098bae0eaacfd9a18945446ecd126343d079d97cca5bcbc3e9c5a5c9f8c33db9aa5a0bb1943bb6f0ee66ffc6f4677abc13d19a119e3c65223a3810a16ca34b39354533e3c27d748d4f7f231834029718fc41b27ec530c8e18542c6bba97e31f6331e870a457de4fcf92bfc6a3bb746c3b3bc47bc5b8b4f8d29d8b61a3b4b27f36c5487aefa719a2672337e971c149efeae253d4471c2b7385b9633a4b739a78c39899ec3122a3dff9c4ebf54e776c7f0106a5a377

    def measure_compression(text):
        text = text.encode("utf-8")
        text_size = sys.getsizeof(text)
        print("N bytes of original text", text_size)

        compressed = compress_payload(text)
        csize = sys.getsizeof(compressed)
        print("N bytes of compressed text", csize)

        decompressed = decompress_payload(compressed)
        dsize = sys.getsizeof(decompressed)
        print("N bytes of decompressed text", dsize)

        sdiff = text_size - csize
        print("Difference of N bytes", sdiff)

        print("N bytes reduced by", sdiff * 100 / text_size, "%")

        return sdiff * 100 / text_size


    measure_compression(text)
    # N bytes of original text 1153
    # N bytes of compressed text 588
    # N bytes of decompressed text 1153
    # Difference of N bytes 565
    # N bytes reduced by 49.00260190806591 %
