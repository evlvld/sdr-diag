"""Steam Datagram Relay network config (ISteamApps/GetSDRConfig)."""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from sdrdoctor.geo import haversine_km

SDR_CONFIG_URL = "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid={appid}"
CS2_APPID = 730
VALVE_ASN = 32590
CACHE_MAX_AGE_S = 6 * 3600

_PROVIDER_WORDS = ("Datapacket", "Hetzner", "Alibaba Cloud", "Tencent")


@dataclass
class Relay:
    ip: str
    port_min: int
    port_max: int


@dataclass
class Pop:
    code: str
    desc: str
    lat: float | None
    lon: float | None
    relays: list[Relay] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    tier: int | None = None
    partners: int | None = None
    geo_note: str | None = None

    @property
    def city(self) -> str:
        return _city_of(self.desc)


def is_china_pop(desc: str) -> bool:
    """Alibaba/Tencent China POPs. They are not used; Vienna is measured instead."""
    return "(china)" in desc.lower()


def _city_of(desc: str) -> str:
    name = desc.split("(")[0]
    for word in _PROVIDER_WORDS:
        name = name.replace(word, "")
    return name.split(" - ")[0].strip()


@dataclass
class SdrConfig:
    revision: int
    pops: dict[str, Pop]
    typical_pings: dict[tuple[str, str], float]
    source: str
    fetched_at: float = 0.0
    _alias: dict[str, str] = field(default_factory=dict, repr=False)
    _dist: dict[str, dict[str, float]] | None = field(default=None, repr=False)

    def resolve(self, code: str) -> str:
        code = code.lower()
        return self._alias.get(code, code)

    def pop(self, code: str) -> Pop | None:
        return self.pops.get(self.resolve(code))

    def relay_pops(self) -> list[Pop]:
        return [p for p in self.pops.values() if p.relays]

    def pop_by_ip(self, ip: str) -> Pop | None:
        for pop in self.pops.values():
            if any(r.ip == ip for r in pop.relays):
                return pop
        return None

    def backbone_ms(self, a: str, b: str) -> float | None:
        """Typical RTT between two POPs over Valve's backbone.

        `typical_pings` only lists some pairs, so missing pairs are filled
        with the shortest path through the listed ones.
        """
        a, b = self.resolve(a), self.resolve(b)
        if a == b:
            return 0.0
        if self._dist is None:
            self._dist = _all_pairs(self.pops.keys(), self.typical_pings)
        return self._dist.get(a, {}).get(b)

    def direct_typical(self, a: str, b: str) -> float | None:
        a, b = self.resolve(a), self.resolve(b)
        return self.typical_pings.get((a, b))


def _all_pairs(codes, edges: dict[tuple[str, str], float]) -> dict[str, dict[str, float]]:
    nodes = set(codes)
    for a, b in edges:
        nodes.add(a)
        nodes.add(b)
    inf = float("inf")
    dist = {n: {m: (0.0 if n == m else inf) for m in nodes} for n in nodes}
    for (a, b), ms in edges.items():
        dist[a][b] = min(dist[a][b], ms)
    for k in nodes:
        dk = dist[k]
        for i in nodes:
            di = dist[i]
            dik = di[k]
            if dik == inf:
                continue
            for j in nodes:
                alt = dik + dk[j]
                if alt < di[j]:
                    di[j] = alt
    return {n: {m: v for m, v in row.items() if v != inf} for n, row in dist.items()}


def parse_config(raw: dict, source: str) -> SdrConfig:
    pops: dict[str, Pop] = {}
    alias: dict[str, str] = {}
    for code, p in (raw.get("pops") or {}).items():
        geo = p.get("geo") or [None, None]
        relays = []
        for r in p.get("relays") or []:
            pr = r.get("port_range") or [27015, 27060]
            if r.get("ipv4"):
                relays.append(Relay(r["ipv4"], int(pr[0]), int(pr[-1])))
        pop = Pop(
            code=code,
            desc=p.get("desc", code),
            lon=geo[0],
            lat=geo[1] if len(geo) > 1 else None,
            relays=relays,
            aliases=list(p.get("aliases") or []),
            tier=p.get("tier"),
            partners=p.get("partners"),
        )
        pops[code] = pop
        for a in pop.aliases:
            alias[a.lower()] = code
    _fix_geo(pops)

    typical: dict[tuple[str, str], float] = {}
    for row in raw.get("typical_pings") or []:
        if len(row) >= 3:
            a, b, ms = alias.get(row[0], row[0]), alias.get(row[1], row[1]), float(row[2])
            typical[(a, b)] = ms
            typical[(b, a)] = ms
    return SdrConfig(
        revision=int(raw.get("revision") or 0),
        pops=pops,
        typical_pings=typical,
        source=source,
        _alias=alias,
    )


def _fix_geo(pops: dict[str, Pop]) -> None:
    """Valve's config has a few partner POPs (Datapacket, ...) with lat/lon
    swapped and some whose coordinates do not match the city in the name.
    Valve's own POP in the same city is the reference: swap the obvious ones
    and annotate the rest so distance-based checks are not silently wrong."""
    own: dict[str, Pop] = {}
    for p in pops.values():
        if p.lat is not None and not _is_partner(p):
            own.setdefault(p.city.lower(), p)
    for p in pops.values():
        if p.lat is None or p.lon is None or not _is_partner(p):
            continue
        ref = own.get(p.city.lower())
        if ref is None:
            continue
        here = haversine_km(p.lat, p.lon, ref.lat, ref.lon)
        swapped = haversine_km(p.lon, p.lat, ref.lat, ref.lon) if abs(p.lon) <= 90 else float("inf")
        if swapped < here and swapped < 300:
            p.lat, p.lon = p.lon, p.lat
            p.geo_note = "в конфиге Valve перепутаны широта и долгота, исправлено"
        elif here > 300:
            p.geo_note = (
                f"назван «{p.city}», но координаты в конфиге в {here:.0f} км от {ref.code}"
                " — вероятно, узел физически стоит по координатам"
            )


def _is_partner(p: Pop) -> bool:
    return any(w in p.desc for w in _PROVIDER_WORDS)


def _cache_path(appid: int) -> Path:
    if sys.platform.startswith("win"):
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "sdr-analyse" / f"sdr_config_{appid}.json"


def _bundled() -> dict:
    data = resources.files("sdrdoctor").joinpath("data/sdr_config_730.json").read_text("utf-8")
    return json.loads(data)


def load_config(appid: int = CS2_APPID, offline: bool = False, timeout: float = 10.0) -> SdrConfig:
    cache = _cache_path(appid)
    if cache.exists() and time.time() - cache.stat().st_mtime < CACHE_MAX_AGE_S:
        try:
            cfg = parse_config(json.loads(cache.read_text("utf-8")), "cache")
            cfg.fetched_at = cache.stat().st_mtime
            return cfg
        except (ValueError, OSError):
            pass
    if not offline:
        try:
            req = urllib.request.Request(
                SDR_CONFIG_URL.format(appid=appid), headers={"User-Agent": "sdr-analyse"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            if raw.get("pops"):
                try:
                    cache.parent.mkdir(parents=True, exist_ok=True)
                    cache.write_text(json.dumps(raw), "utf-8")
                except OSError:
                    pass
                cfg = parse_config(raw, "api")
                cfg.fetched_at = time.time()
                return cfg
        except (OSError, ValueError):
            pass
    if cache.exists():
        try:
            cfg = parse_config(json.loads(cache.read_text("utf-8")), "cache (устаревший)")
            cfg.fetched_at = cache.stat().st_mtime
            return cfg
        except (ValueError, OSError):
            pass
    return parse_config(_bundled(), "встроенный снимок")

