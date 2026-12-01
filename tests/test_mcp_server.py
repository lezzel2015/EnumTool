import socket
from unittest.mock import Mock

import pytest

import mcp_server


TARGET = "192.168.10.20"


@pytest.fixture(autouse=True)
def tcp_connect_mock(monkeypatch):
    def reject_connection(*args, **kwargs):
        pytest.fail("Las pruebas del adaptador MCP no deben abrir conexiones")

    monkeypatch.setattr(socket, "create_connection", reject_connection)
    monkeypatch.setattr(socket.socket, "connect", reject_connection)
    monkeypatch.setattr(socket.socket, "connect_ex", reject_connection)
    scanner = Mock()
    # The disabled adapter no longer imports the scanner.
    monkeypatch.setattr(mcp_server, "tcp_connect", scanner, raising=False)
    return scanner


@pytest.mark.parametrize(
    "target",
    [
        "192.0.2.10",
        "127.0.0.1",
        "169.254.1.1",
        "172.15.255.255",
        "172.32.0.0",
        "fd00::1",
        "::ffff:192.168.10.20",
        "host.example",
        "192.168.10.0/24",
        "192.168.10.20-30",
        None,
    ],
)
def test_rejects_targets_outside_single_rfc1918_ipv4(target, tcp_connect_mock):
    with pytest.raises(ValueError, match="target"):
        mcp_server.tcp_connect_scan(target, [80], timeout=1)

    tcp_connect_mock.assert_not_called()


@pytest.mark.parametrize("ports", [[], list(range(1, 22)), (80,), [0], [65536], ["80"], [True]])
def test_rejects_invalid_port_lists(ports, tcp_connect_mock):
    with pytest.raises(ValueError, match="puerto"):
        mcp_server.tcp_connect_scan(TARGET, ports, timeout=1)

    tcp_connect_mock.assert_not_called()


@pytest.mark.parametrize("timeout", [0, -0.1, 3.01, True, "1", float("nan"), float("inf")])
def test_rejects_invalid_timeouts(timeout, tcp_connect_mock):
    with pytest.raises(ValueError, match="timeout"):
        mcp_server.tcp_connect_scan(TARGET, [80], timeout=timeout)

    tcp_connect_mock.assert_not_called()


@pytest.mark.parametrize(
    ("target", "ports", "timeout"),
    [
        ("10.0.0.1", [1], 0.01),
        ("172.16.0.1", list(range(1, 21)), 3),
        (TARGET, [65535], 1),
    ],
)
def test_rejects_valid_requests_without_authorization(target, ports, timeout, tcp_connect_mock):
    with pytest.raises(PermissionError, match="autorización verificable"):
        mcp_server.tcp_connect_scan(target, ports, timeout)

    tcp_connect_mock.assert_not_called()


def test_rejects_valid_request_with_default_timeout(tcp_connect_mock):
    with pytest.raises(PermissionError, match="autorización verificable"):
        mcp_server.tcp_connect_scan(TARGET, [80, 443])

    tcp_connect_mock.assert_not_called()
