"""Restricted stdio MCP adapter for EnumTool's TCP connect scanner."""

import ipaddress

from mcp.server.fastmcp import FastMCP


mcp = FastMCP("enumtool")
PRIVATE_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _validate_target(target: str) -> str:
    if not isinstance(target, str):
        raise ValueError("target debe ser una única dirección IPv4 privada")
    try:
        address = ipaddress.ip_address(target)
    except ValueError as exc:
        raise ValueError("target debe ser una única dirección IPv4 privada, sin CIDR ni rangos") from exc
    if not isinstance(address, ipaddress.IPv4Address) or not any(
        address in network for network in PRIVATE_IPV4_NETWORKS
    ):
        raise ValueError("target debe pertenecer a una red IPv4 privada RFC 1918")
    return str(address)


def _validate_ports(ports: list[int]) -> list[int]:
    if not isinstance(ports, list) or not 1 <= len(ports) <= 20:
        raise ValueError("ports debe ser una lista de entre 1 y 20 puertos")
    if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in ports):
        raise ValueError("cada puerto debe ser un entero entre 1 y 65535")
    return ports


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 3:
        raise ValueError("timeout debe ser un número mayor que 0 y como máximo 3 segundos")
    return float(timeout)


@mcp.tool()
def tcp_connect_scan(target: str, ports: list[int], timeout: float = 1.0) -> dict:
    """Escaneo TCP deshabilitado temporalmente por falta de autorización verificable."""
    _validate_target(target)
    _validate_ports(ports)
    _validate_timeout(timeout)

    raise PermissionError(
        "Escaneo TCP deshabilitado: el servidor MCP carece de autorización verificable"
    )


if __name__ == "__main__":
    mcp.run(transport="stdio")
