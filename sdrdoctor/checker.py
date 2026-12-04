"""Runs all measurements and collects them into CheckData."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from sdrdoctor.asn import AsnResolver, is_private
from sdrdoctor.config import SdrConfig
from sdrdoctor.geo import ClientInfo, haversine_km, physical_min_rtt, reasonable_rtt
from sdrdoctor.icmp import Pinger, probe_many, run_series
from sdrdoctor.netinfo import lan_dot1
from sdrdoctor.stats import ProbeStats
from sdrdoctor.steamlog import SteamLog
from sdrdoctor.trace import Hop, TraceResult, trace

class ProbeProgress:
    """Monotonic bar: each stage fills its share, ETA is from elapsed wall time."""

    _WEIGHTS = (("quick", 12), ("full", 38), ("trace", 28), ("gateway", 22))

    def __init__(self, callback: Callable[[str, float, float | None], None] | None) -> None:
        self._cb = callback
        self._frac = {name: 0.0 for name, _ in self._WEIGHTS}
        self._t0 = time.monotonic()
        self._lock = threading.Lock()

    def skip(self, stage: str) -> None:
        self.report(stage, 1.0, "")

    def report(self, stage: str, frac: float, message: str) -> None:
        with self._lock:
            self._frac[stage] = min(1.0, max(self._frac[stage], frac))
            pct = self._percent()
            eta = None
            if pct >= 3:
                elapsed = time.monotonic() - self._t0
                eta = max(0.0, elapsed * (100.0 - pct) / pct)
            if self._cb and message:
                self._cb(message, pct, eta)

    def ticker(self, stage: str, total: int, message: str) -> Callable[[], None]:
        done = 0

        def tick() -> None:
            nonlocal done
            with self._lock:
                done += 1
                current = done
            if total <= 0:
                return
            if current == total or current % max(1, total // 30) == 0:
                self.report(stage, current / total, message)

        return tick

    def _percent(self) -> float:
        weight = sum(w for _, w in self._WEIGHTS)
        return 100.0 * sum(self._frac[name] * w for name, w in self._WEIGHTS) / weight


DEFAULT_ANCHORS = {
    "Cloudflare DNS": "1.1.1.1",
    "Google DNS": "8.8.8.8",
    "Яндекс DNS": "77.88.8.8",
}


@dataclass
class CheckOptions:
    samples: int = 60
    interval: float = 0.5
    payload_size: int = 32
    timeout: float = 1.0
    deep_pops: int = 6
    force_pops: list[str] = field(default_factory=list)
    anchors: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_ANCHORS))
    traces: bool = True
    trace_pops: int = 2
    server_pop: str | None = None
    game_ping: int | None = None


@dataclass
class PopProbe:
    code: str
    desc: str
    lat: float | None
    lon: float | None
    relays_total: int
    distance_km: float | None = None
    physical_ms: float | None = None
    reasonable_ms: float | None = None
    stats: ProbeStats | None = None
    best_relay: str | None = None
    relays_alive: int = 0
    deep: bool = False
    geo_note: str | None = None
    steam_direct: int | None = None
    steam_total: int | None = None
    steam_via: str | None = None

    @property
    def alive(self) -> bool:
        return bool(self.stats and self.stats.alive)

    @property
    def excess_ms(self) -> float | None:
        if not self.alive or self.reasonable_ms is None:
            return None
        return self.stats.min - self.reasonable_ms

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "desc": self.desc,
            "distance_km": None if self.distance_km is None else round(self.distance_km),
            "physical_ms": None if self.physical_ms is None else round(self.physical_ms, 1),
            "reasonable_ms": None if self.reasonable_ms is None else round(self.reasonable_ms, 1),
            "excess_ms": None if self.excess_ms is None else round(self.excess_ms, 1),
            "relays_total": self.relays_total,
            "relays_alive": self.relays_alive,
            "best_relay": self.best_relay,
            "deep": self.deep,
            "stats": self.stats.to_dict() if self.stats else None,
            "steam_direct": self.steam_direct,
            "steam_total": self.steam_total,
            "steam_via": self.steam_via,
            "geo_note": self.geo_note,
        }


@dataclass
class CheckData:
    started: float
    finished: float = 0.0
    pinger: str = ""
    config_revision: int = 0
    config_source: str = ""
    client: ClientInfo | None = None
    anchors: dict[str, ProbeStats] = field(default_factory=dict)
    gateway: Hop | None = None
    pops: list[PopProbe] = field(default_factory=list)
    traces: list[TraceResult] = field(default_factory=list)
    steam: SteamLog | None = None
    steam_log_age_s: float | None = None
    options: CheckOptions = field(default_factory=CheckOptions)
    notes: list[str] = field(default_factory=list)

    def pop(self, code: str) -> PopProbe | None:
        for p in self.pops:
            if p.code == code:
                return p
        return None

    def alive_pops(self) -> list[PopProbe]:
        return sorted((p for p in self.pops if p.alive), key=lambda p: p.stats.median)


def usable_nearby_codes(pops, best_median: float | None, limit: int = 3) -> list[str]:
    """Closest POPs by map distance, skipping ones the route reaches much slower than the best.

    Krasnoyarsk is closer to Seoul than to Stockholm, but the real ping to Seoul is ~235 ms
    and to Stockholm ~69 ms. A detailed probe of that 'nearby' POP is noise.
    """
    near = sorted(
        (p for p in pops if p.distance_km is not None and p.alive and p.stats and p.stats.median is not None),
        key=lambda p: p.distance_km,
    )
    picked: list[str] = []
    for p in near:
        if best_median is not None and p.stats.median > best_median + max(40.0, 0.5 * best_median):
            continue
        picked.append(p.code)
        if len(picked) >= limit:
            break
    return picked


def _best_relay(stats: dict[str, ProbeStats], ips: list[str]) -> tuple[str | None, ProbeStats | None, int]:
    alive = [(ip, stats[ip]) for ip in ips if ip in stats and stats[ip].alive]
    if not alive:
        return None, (stats.get(ips[0]) if ips else None), 0
    ip, st = min(alive, key=lambda x: (x[1].median + x[1].loss_pct, x[1].min))
    return ip, st, len(alive)


def run_check(
    pinger: Pinger,
    cfg: SdrConfig,
    opts: CheckOptions,
    asn_resolver: AsnResolver,
    client: ClientInfo | None,
    steam: SteamLog | None,
    steam_log_age_s: float | None = None,
    status: Callable[[str], None] = lambda _m: None,
    on_progress: Callable[[str, float, float | None], None] | None = None,
) -> CheckData:
    data = CheckData(
        started=time.time(),
        pinger=pinger.name,
        config_revision=cfg.revision,
        config_source=cfg.source,
        client=client,
        steam=steam,
        steam_log_age_s=steam_log_age_s,
        options=opts,
    )
    bar = ProbeProgress(on_progress)
    for p in cfg.relay_pops():
        probe = PopProbe(p.code, p.desc, p.lat, p.lon, len(p.relays), geo_note=p.geo_note)
        if client and client.lat is not None and p.lat is not None:
            probe.distance_km = haversine_km(client.lat, client.lon, p.lat, p.lon)
            probe.physical_ms = physical_min_rtt(probe.distance_km)
            probe.reasonable_ms = reasonable_rtt(probe.distance_km)
        if steam:
            probe.steam_direct = steam.direct_ms(p.code)
            r = steam.routes.get(p.code)
            if r:
                probe.steam_total, probe.steam_via = r.total, r.via
        data.pops.append(probe)

    status("Быстрый замер POP'ов SDR и опорных узлов…")
    quick_targets = [cfg.pops[p.code].relays[0].ip for p in data.pops if cfg.pops[p.code].relays]
    quick_n = max(8, opts.samples // 4)
    quick_ips = quick_targets + list(opts.anchors.values())
    quick_msg = "Быстрый замер POP'ов и опорных узлов"
    quick = probe_many(
        pinger, quick_ips, quick_n, opts.interval, opts.timeout,
        tick=bar.ticker("quick", max(1, len(dict.fromkeys(quick_ips)) * quick_n), quick_msg),
        payload_size=opts.payload_size,
    )
    for p, ip in zip((p for p in data.pops if cfg.pops[p.code].relays), quick_targets):
        p.stats, p.best_relay = quick.get(ip), ip
        p.relays_alive = 1 if p.alive else 0

    deep: list[str] = []
    for code in opts.force_pops:
        code = cfg.resolve(code)
        if data.pop(code):
            deep.append(code)
    if opts.server_pop and data.pop(cfg.resolve(opts.server_pop)):
        deep.append(cfg.resolve(opts.server_pop))
    if steam:
        for s in steam.sessions:
            for sel in s.selections:
                code = cfg.resolve(sel.pop)
                if data.pop(code):
                    deep.append(code)
    alive_ranked = data.alive_pops()
    best_median = alive_ranked[0].stats.median if alive_ranked else None
    deep += [p.code for p in alive_ranked[: opts.deep_pops]]
    deep += usable_nearby_codes(data.pops, best_median, 3)
    deep = list(dict.fromkeys(deep))

    status(f"Подробный замер {len(deep)} ближайших POP'ов (все релеи, {opts.samples} пакетов) и опорных узлов…")
    targets = [r.ip for code in deep for r in cfg.pops[code].relays] + list(opts.anchors.values())
    size_note = f", {opts.payload_size} байт" if opts.payload_size > 32 else ""
    full_msg = f"Подробный замер, {opts.samples} пакетов, интервал {opts.interval:g} с{size_note}"
    full = probe_many(
        pinger, targets, opts.samples, opts.interval, opts.timeout,
        tick=bar.ticker("full", max(1, len(dict.fromkeys(targets)) * opts.samples), full_msg),
        payload_size=opts.payload_size,
    )
    for code in deep:
        p = data.pop(code)
        ips = [r.ip for r in cfg.pops[code].relays]
        p.best_relay, p.stats, p.relays_alive = _best_relay(full, ips)
        if p.best_relay is None:
            p.best_relay = ips[0]
        p.deep = True
    data.anchors = {name: full[ip] for name, ip in opts.anchors.items()}

    if opts.traces:
        trace_targets: list[tuple[str, str]] = []
        first_anchor = next(iter(opts.anchors.items()), None)
        if first_anchor:
            trace_targets.append((first_anchor[1], f"{first_anchor[0]} ({first_anchor[1]})"))
        if steam:
            for s in steam.sessions[-1:]:
                if s.primary:
                    trace_targets.append((s.primary.ip, f"релей матча {s.primary.relay}"))
        alive_deep = [p for p in data.alive_pops() if p.deep]
        best_median = alive_deep[0].stats.median if alive_deep else None
        by_distance = [
            p for p in sorted((p for p in alive_deep if p.distance_km is not None), key=lambda p: p.distance_km)
            if best_median is None or p.stats.median <= best_median + max(40.0, 0.5 * best_median)
        ]
        by_excess = sorted((p for p in alive_deep if p.excess_ms is not None), key=lambda p: p.excess_ms, reverse=True)
        for p in (alive_deep[: opts.trace_pops] + by_distance[:1] + by_excess[:1]):
            trace_targets.append((p.best_relay, f"SDR {p.code} — {p.desc}"))
        seen: set[str] = set()
        planned = []
        for ip, label in trace_targets:
            if ip in seen:
                continue
            seen.add(ip)
            planned.append((ip, label))
        client_asn = client.asn if client else None
        trace_n = max(20, opts.samples * 2 // 3)
        if not planned:
            bar.skip("trace")
        for i, (ip, label) in enumerate(planned):
            status(f"Трассировка: {label}…")
            msg = f"Трассировка {i + 1}/{len(planned)}: {label}"
            # Hop count is unknown until the path is walked; 16 hops is enough to move the slice.
            slice_total = 16 * trace_n

            def tick(base: float = i / len(planned), span: float = 1 / len(planned),
                     message: str = msg, total: int = slice_total, state: dict[str, int] = {"n": 0}) -> None:
                state["n"] += 1
                if state["n"] != total and state["n"] % max(1, total // 20) != 0:
                    return
                bar.report("trace", base + span * min(1.0, state["n"] / total), message)

            data.traces.append(
                trace(pinger, ip, label, asn_resolver, client_asn, samples=trace_n,
                      interval=opts.interval, timeout=opts.timeout, tick=tick)
            )
            bar.report("trace", (i + 1) / len(planned), msg)
    else:
        bar.skip("trace")
    # Локалка — ping до x.x.x.1 подсети этого ПК. Если .1 не отвечает, берём
    # первый приватный хоп трассировки (роутер иногда сидит на .254).
    # В симуляции сеть не настоящая, адрес машины не трогаем.
    lan_ip = None if pinger.name == "симуляция" else lan_dot1()
    hop_ip = None
    if data.traces and data.traces[0].hops:
        first = data.traces[0].hops[0]
        if first.ip and is_private(first.ip):
            hop_ip = first.ip
    target = hop_ip
    if lan_ip and lan_ip != hop_ip:
        status(f"Проверяю локалку {lan_ip}…")
        if run_series(pinger, lan_ip, 3, 0.0, opts.timeout).alive:
            target = lan_ip
    elif lan_ip:
        target = lan_ip
    if target:
        kind = "локалки" if target == lan_ip else "шлюза"
        status(f"Замер {kind} {target}…")
        gw_n = max(opts.samples, 90)
        gw_msg = f"Джиттер до {kind} {target}, {gw_n} пакетов{size_note}"
        gw = Hop(ttl=1, ip=target, segment="lan")
        gw.stats = run_series(
            pinger, target, gw_n, opts.interval, opts.timeout,
            tick=bar.ticker("gateway", gw_n, gw_msg),
            payload_size=opts.payload_size,
        )
        data.gateway = gw
    else:
        bar.skip("gateway")
    bar.report("gateway", 1.0, "Готово")

    data.finished = time.time()
    return data
