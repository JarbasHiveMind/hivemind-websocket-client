"""A real HTTP listener refuses one satellite and accepts the next one."""
import pytest

from .test_pins_of_two_clients import KEY, _connect_http, identity, server  # noqa: F401


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="hivemind-websocket-client#429")
def test_the_error_gives_the_reason_of_the_listener(server, identity):  # noqa: F811
    identity.access_key = "unknown-key"
    with pytest.raises(ConnectionRefusedError) as refused:
        _connect_http(identity, server)
    assert "Invalid authorization" in str(refused.value)

    identity.access_key = KEY
    assert _connect_http(identity, server) == "XXpsk2"
