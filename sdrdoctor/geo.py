from __future__ import annotations

import json
import math
import urllib.request
from dataclasses import asdict, dataclass

# Light in fiber covers ~200 km per ms one way, so ~100 km per ms of RTT.
KM_PER_RTT_MS = 100.0
# Real routes are never a straight line; this is what a decent ISP achieves.
ROUTE_INFLATION = 1.6
ROUTE_OVERHEAD_MS = 6.0


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def physical_min_rtt(km: float) -> float:
    return km / KM_PER_RTT_MS


def reasonable_rtt(km: float) -> float:
    return km / KM_PER_RTT_MS * ROUTE_INFLATION + ROUTE_OVERHEAD_MS


@dataclass
class ClientInfo:
    ip: str | None = None
    city: str | None = None
    country: str | None = None
    lat: float | None = None
    lon: float | None = None
    asn: int | None = None
    isp: str | None = None
    source: str = "unknown"

    def to_dict(self) -> dict:
        return asdict(self)


def parse_location(text: str) -> tuple[float, float]:
    lat, lon = (float(x.strip()) for x in text.replace(";", ",").split(","))
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError("координаты вне диапазона")
    return lat, lon


def lookup_client(timeout: float = 6.0) -> ClientInfo | None:
    """Public IP, approximate location and ISP ASN via ipwho.is (no key needed)."""
    try:
        req = urllib.request.Request("https://ipwho.is/", headers={"User-Agent": "sdr-analyse"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            d = json.loads(resp.read().decode("utf-8"))
    except (OSError, ValueError):
        return None
    if not d.get("success"):
        return None
    conn = d.get("connection") or {}
    asn = conn.get("asn")
    return ClientInfo(
        ip=d.get("ip"),
        city=d.get("city"),
        country=d.get("country"),
        lat=d.get("latitude"),
        lon=d.get("longitude"),
        asn=int(asn) if asn else None,
        isp=conn.get("isp") or conn.get("org"),
        source="ipwho.is",
    )
