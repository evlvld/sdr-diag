"""Traceroute + per-hop statistics (mtr / pathping style) with segment attribution."""
from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from sdrdoctor.asn import AsnResolver, is_private
from sdrdoctor.config import VALVE_ASN
from sdrdoctor.icmp import Pinger, probe_many
from sdrdoctor.stats import ProbeStats

SEGMENT_NAMES = {
    "lan": "Локальная сеть",
    "isp": "Провайдер",
    "transit": "Аплинк/транзит",
    "valve": "Сеть Valve",
    "unknown": "?",
}

LOSS_THRESHOLD_PCT = 1.0
JUMP_THRESHOLD_MS = 10.0


@dataclass
class Hop:
    ttl: int
    ip: str | None
    stats: ProbeStats | None = None
    asn: int | None = None
    as_name: str | None = None
    segment: str = "unknown"

    def to_dict(self) -> dict:
        return {
            "ttl": self.ttl,
            "ip": self.ip,
            "asn": self.asn,
            "as_name": self.as_name,
            "segment": self.segment,
            "stats": self.stats.to_dict() if self.stats else None,
        }


@dataclass
class TraceResult:
    target: str
    label: str
    hops: list[Hop]
    reached: bool
    method: str
    dest_stats: ProbeStats | None = None
    latency_by_segment: dict[str, float] = field(default_factory=dict)
    worst_jump: dict | None = None
    loss_origin: dict | None = None

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "label": self.label,
            "reached": self.reached,
            "method": self.method,
            "hops": [h.to_dict() for h in self.hops],
            "dest_stats": self.dest_stats.to_dict() if self.dest_stats else None,
            "latency_by_segment": {k: round(v, 1) for k, v in self.latency_by_segment.items()},
            "worst_jump": self.worst_jump,
            "loss_origin": self.loss_origin,
        }


def discover_path(
    pinger: Pinger, dest: str, max_hops: int = 30, timeout: float = 1.0, probes: int = 2
) -> tuple[list[str | None], bool, str]:
    if pinger.can_trace:

        def probe_ttl(ttl: int) -> tuple[str | None, bool]:
            for _ in range(probes):
                e = pinger.echo(dest, timeout, ttl=ttl)
                if e.responder and e.kind in ("reply", "ttl", "unreach"):
                    return e.responder, e.kind != "ttl"
            return None, False

        with ThreadPoolExecutor(max_workers=max_hops) as ex:
            results = list(ex.map(probe_ttl, range(1, max_hops + 1)))
        hops: list[str | None] = []
        reached = False
        for ip, final in results:
            hops.append(ip)
            if final or ip == dest:
                reached = ip == dest
                break
        while hops and hops[-1] is None:
            hops.pop()
        return hops, reached, pinger.name
    return _system_traceroute(dest, max_hops, timeout)


_TR_LINE = re.compile(r"^\s*(\d+)\s+(.*)$")
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def parse_traceroute_output(text: str) -> list[str | None]:
    hops: dict[int, str | None] = {}
    for line in text.splitlines():
        m = _TR_LINE.match(line)
        if not m:
            continue
        ttl = int(m.group(1))
        ip = _IP_RE.search(m.group(2))
        hops[ttl] = ip.group(1) if ip else None
    if not hops:
        return []
    return [hops.get(t) for t in range(1, max(hops) + 1)]


def _system_traceroute(dest: str, max_hops: int, timeout: float) -> tuple[list[str | None], bool, str]:
    for tool, args in (
        ("traceroute", ["-n", "-q", "1", "-w", str(max(1, round(timeout))), "-m", str(max_hops), dest]),
        ("tracepath", ["-n", "-m", str(max_hops), dest]),
    ):
        if not shutil.which(tool):
            continue
        try:
            out = subprocess.run([tool, *args], capture_output=True, text=True, timeout=max_hops * (timeout + 1) + 10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        lines = out.stdout.splitlines()
        if tool == "traceroute" and lines and lines[0].startswith("traceroute to"):
            lines = lines[1:]
        hops = parse_traceroute_output("\n".join(lines))
        while hops and hops[-1] is None:
            hops.pop()
        return hops, bool(hops) and hops[-1] == dest, tool
    return [], False, "нет traceroute"


def classify_segments(hops: list[Hop], client_asn: int | None) -> None:
    isp_asn = client_asn
    seen_public = False
    for h in hops:
        if not h.ip:
            continue
        if is_private(h.ip):
            h.segment = "lan" if not seen_public and h.ttl == 1 else "isp"
            continue
        seen_public = True
        if h.asn == VALVE_ASN:
            h.segment = "valve"
        elif h.asn is None:
            h.segment = "unknown"
        else:
            if isp_asn is None:
                isp_asn = h.asn
            h.segment = "isp" if h.asn == isp_asn else "transit"
    # Hops without ASN data sit between known neighbours; inherit the previous segment.
    prev = "lan"
    for h in hops:
        if h.segment == "unknown" and h.ip:
            h.segment = prev
        elif h.ip:
            prev = h.segment


def analyze_hops(hops: list[Hop], dest_stats: ProbeStats | None) -> tuple[dict[str, float], dict | None, dict | None]:
    """Attribute latency and loss to the hop/segment where it *starts persisting*.

    Routers often deprioritise ICMP addressed to themselves, so a slow or lossy
    middle hop means nothing unless every later hop is at least as bad.
    """
    alive = [h for h in hops if h.stats and h.stats.alive and h.stats.median is not None]
    if not alive:
        return {}, None, None

    floors: list[float] = []
    for i in range(len(alive)):
        floors.append(min(h.stats.median for h in alive[i:]))

    by_segment: dict[str, float] = {}
    worst: dict | None = None
    prev_floor = 0.0
    for h, floor in zip(alive, floors):
        delta = max(0.0, floor - prev_floor)
        by_segment[h.segment] = by_segment.get(h.segment, 0.0) + delta
        if delta >= JUMP_THRESHOLD_MS and (worst is None or delta > worst["delta_ms"]):
            worst = {
                "ttl": h.ttl,
                "ip": h.ip,
                "asn": h.asn,
                "as_name": h.as_name,
                "segment": h.segment,
                "delta_ms": round(delta, 1),
                "before_ms": round(prev_floor, 1),
                "after_ms": round(floor, 1),
            }
        prev_floor = max(prev_floor, floor)

    end_loss = dest_stats.loss_pct if dest_stats and dest_stats.alive else alive[-1].stats.loss_pct
    origin = None
    if end_loss >= LOSS_THRESHOLD_PCT:
        for i, h in enumerate(alive):
            fwd = min(x.stats.loss_pct for x in alive[i:])
            if fwd >= max(LOSS_THRESHOLD_PCT, end_loss * 0.5):
                origin = {
                    "ttl": h.ttl,
                    "ip": h.ip,
                    "asn": h.asn,
                    "as_name": h.as_name,
                    "segment": h.segment,
                    "loss_pct": round(end_loss, 1),
                }
                break
    return by_segment, worst, origin


def trace(
    pinger: Pinger,
    dest: str,
    label: str,
    asn_resolver: AsnResolver,
    client_asn: int | None = None,
    samples: int = 20,
    interval: float = 0.2,
    timeout: float = 1.0,
    max_hops: int = 30,
    tick: Callable[[], None] | None = None,
) -> TraceResult:
    ips, reached, method = discover_path(pinger, dest, max_hops=max_hops, timeout=timeout)
    hops = [Hop(ttl=i + 1, ip=ip) for i, ip in enumerate(ips)]
    targets = [h.ip for h in hops if h.ip]
    if dest not in targets:
        targets.append(dest)
    stats = probe_many(pinger, targets, samples, interval, timeout, tick=tick)
    asns = asn_resolver.lookup_many([h.ip for h in hops if h.ip])
    for h in hops:
        if h.ip:
            h.stats = stats.get(h.ip)
            info = asns.get(h.ip)
            if info:
                h.asn, h.as_name = info.asn, info.name
    classify_segments(hops, client_asn)
    res = TraceResult(target=dest, label=label, hops=hops, reached=reached, method=method, dest_stats=stats.get(dest))
    res.latency_by_segment, res.worst_jump, res.loss_origin = analyze_hops(hops, res.dest_stats)
    return res
