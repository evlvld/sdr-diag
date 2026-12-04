"""IP -> ASN lookups via RIPEstat (free, no key)."""
from __future__ import annotations

import ipaddress
import json
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from sdrdoctor.config import VALVE_ASN

_NET_INFO = "https://stat.ripe.net/data/network-info/data.json?resource={ip}&sourceapp=sdr-analyse"
_AS_INFO = "https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}&sourceapp=sdr-analyse"

CGNAT = ipaddress.ip_network("100.64.0.0/10")


@dataclass
class AsnInfo:
    asn: int | None
    name: str | None
    prefix: str | None = None


def is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr in CGNAT or addr.is_link_local or addr.is_loopback


class AsnResolver:
    def lookup(self, ip: str) -> AsnInfo:
        raise NotImplementedError

    def lookup_many(self, ips: list[str]) -> dict[str, AsnInfo]:
        uniq = [ip for ip in dict.fromkeys(ips) if ip]
        if not uniq:
            return {}
        with ThreadPoolExecutor(max_workers=min(8, len(uniq))) as ex:
            return dict(zip(uniq, ex.map(self.lookup, uniq)))


class NullResolver(AsnResolver):
    def lookup(self, ip: str) -> AsnInfo:
        return AsnInfo(None, None)


class RipeStatResolver(AsnResolver):
    def __init__(self, timeout: float = 6.0) -> None:
        self.timeout = timeout
        self._ip_cache: dict[str, AsnInfo] = {}
        self._name_cache: dict[int, str | None] = {VALVE_ASN: "Valve Corporation"}
        self._lock = threading.Lock()

    def _get(self, url: str) -> dict | None:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "sdr-analyse"})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8")).get("data")
        except (OSError, ValueError):
            return None

    def _name(self, asn: int) -> str | None:
        with self._lock:
            if asn in self._name_cache:
                return self._name_cache[asn]
        data = self._get(_AS_INFO.format(asn=asn)) or {}
        name = data.get("holder")
        with self._lock:
            self._name_cache[asn] = name
        return name

    def lookup(self, ip: str) -> AsnInfo:
        if is_private(ip):
            return AsnInfo(None, None)
        with self._lock:
            if ip in self._ip_cache:
                return self._ip_cache[ip]
        data = self._get(_NET_INFO.format(ip=ip)) or {}
        asns = data.get("asns") or []
        asn = int(asns[0]) if asns else None
        info = AsnInfo(asn, self._name(asn) if asn else None, data.get("prefix"))
        with self._lock:
            self._ip_cache[ip] = info
        return info
