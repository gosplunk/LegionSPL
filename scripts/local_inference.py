"""Network boundary for on-premises model inference."""
import ipaddress
import socket
from urllib.parse import urlsplit


def local_inference_endpoint(endpoint: str) -> bool:
    parsed = urlsplit(endpoint)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    try:
        addresses = {ipaddress.ip_address(parsed.hostname)}
    except ValueError:
        addresses = {ipaddress.ip_address(row[4][0]) for row in socket.getaddrinfo(
            parsed.hostname, parsed.port, type=socket.SOCK_STREAM)}
    return bool(addresses) and all(
        address.is_loopback or (
            address.is_private and not address.is_unspecified and not address.is_reserved
            and not address.is_multicast
        )
        for address in addresses
    )
