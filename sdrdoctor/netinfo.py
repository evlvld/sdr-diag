"""Local IPv4 helpers. The club router is almost always x.x.x.1 of the PC's subnet."""
from __future__ import annotations

import ipaddress
import socket


def dot1_address(ip: str | None) -> str | None:
    """x.x.x.1 of a private IPv4, or None when `ip` is already .1 or not a LAN address.

    Pinging ourselves (the router) always shows 0% loss and says nothing about the LAN.
    """
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not isinstance(addr, ipaddress.IPv4Address):
        return None
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast or not addr.is_private:
        return None
    parts = str(addr).split(".")
    if parts[3] == "1":
        return None
    return f"{parts[0]}.{parts[1]}.{parts[2]}.1"


def primary_ipv4() -> str | None:
    """Source address the kernel would use to reach the internet. No packet is sent."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 80))
        ip = s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()
    if not ip or ip.startswith("127."):
        return None
    return ip


def lan_dot1() -> str | None:
    """x.x.x.1 of this machine's primary private IPv4, the usual club gateway."""
    return dot1_address(primary_ipv4())
