"""Synthetic network for `sdr-analyse demo` and tests.

Models a club in Moscow: LAN -> ISP -> transit -> Valve edge -> relay, plus
anycast anchors inside the ISP. Each scenario breaks one segment so the
verdict engine can be exercised end to end without real ICMP.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass

from sdrdoctor.asn import AsnInfo, AsnResolver
from sdrdoctor.config import SdrConfig, VALVE_ASN
from sdrdoctor.geo import ClientInfo, haversine_km
from sdrdoctor.icmp import Echo, Pinger

SCENARIOS = {
    "ok": "всё в порядке",
    "lan": "потери и скачки на локальном участке (до роутера)",
    "isp": "провайдер отдаёт трафик до Valve через плохой аплинк",
    "dpi": "провайдер режет/шейпит игровой UDP (ICMP при этом в норме)",
    "sdr": "сеть нормальная, но SDR ведёт матч через дальний релей",
}

CLIENT = ClientInfo(ip="81.200.10.20", city="Москва (демо)", country="Russia", lat=55.75, lon=37.62,
                    asn=64500, isp="DemoNet ISP", source="симуляция")

_ASNS = {
    "81.200.0.1": AsnInfo(64500, "DemoNet ISP"),
    "81.200.0.9": AsnInfo(64500, "DemoNet ISP"),
    "81.200.0.33": AsnInfo(64500, "DemoNet ISP"),
    "185.1.0.1": AsnInfo(64501, "SlowTransit Ltd"),
    "185.1.0.2": AsnInfo(64501, "SlowTransit Ltd"),
    "155.133.230.1": AsnInfo(VALVE_ASN, "Valve Corporation"),
}

ANCHOR_RTT = {"1.1.1.1": 3.5, "8.8.8.8": 4.0, "77.88.8.8": 2.5}


@dataclass
class HopSpec:
    ip: str
    rtt: float
    jitter: float = 0.3
    loss: float = 0.0  # forwarded loss introduced at this hop
    icmp_extra: float = 0.0  # slow ICMP to the router itself only
    spike_p: float = 0.0


class SimNet:
    def __init__(self, cfg: SdrConfig, scenario: str, seed: int = 7) -> None:
        if scenario not in SCENARIOS:
            raise ValueError(f"неизвестный сценарий {scenario}")
        self.cfg = cfg
        self.scenario = scenario
        self.rng = random.Random(seed)
        self.relay_rtt: dict[str, float] = {}
        self.relay_pop: dict[str, str] = {}
        for pop in cfg.relay_pops():
            if pop.lat is None:
                continue
            km = haversine_km(CLIENT.lat, CLIENT.lon, pop.lat, pop.lon)
            base = km / 100 * 1.35 + 4
            for r in pop.relays:
                self.relay_rtt[r.ip] = base + self.rng.uniform(0, 0.8)
                self.relay_pop[r.ip] = pop.code

    def pop_rtt(self, code: str) -> float:
        vals = [v for ip, v in self.relay_rtt.items() if self.relay_pop[ip] == code]
        return min(vals) if vals else math.inf

    def _prefix(self) -> list[HopSpec]:
        lan = self.scenario == "lan"
        return [
            HopSpec("192.168.0.1", 0.4, jitter=4.0 if lan else 0.1, loss=0.04 if lan else 0.0,
                    spike_p=0.2 if lan else 0.0),
            HopSpec("100.64.12.1", 1.6, jitter=0.3),
            HopSpec("81.200.0.1", 2.2, jitter=0.3, icmp_extra=6.0),
        ]

    def path(self, dest: str) -> list[HopSpec] | None:
        full = self._path_to(dest)
        if full is not None:
            return full
        # A router pinged directly: answer from its position on any known path.
        for probe in [*ANCHOR_RTT, next(iter(self.relay_rtt), None)]:
            hops = self._path_to(probe) if probe else None
            for i, h in enumerate(hops or []):
                if h.ip == dest:
                    last = hops[i]
                    return hops[:i] + [HopSpec(last.ip, last.rtt + last.icmp_extra, last.jitter, last.loss,
                                               0.0, last.spike_p)]
        return None

    def _path_to(self, dest: str) -> list[HopSpec] | None:
        if dest in ANCHOR_RTT:
            return self._prefix() + [HopSpec("81.200.0.9", 2.4), HopSpec(dest, ANCHOR_RTT[dest])]
        if dest not in self.relay_rtt:
            return None
        base = self.relay_rtt[dest]
        bad = self.scenario == "isp"
        extra = 45.0 if bad else 0.0
        return self._prefix() + [
            HopSpec("81.200.0.33", 3.0),
            HopSpec("185.1.0.1", 5.0 + extra, jitter=6.0 if bad else 0.4, loss=0.025 if bad else 0.0,
                    spike_p=0.1 if bad else 0.0),
            HopSpec("185.1.0.2", 7.0 + extra, icmp_extra=15.0),
            HopSpec("155.133.230.1", 8.0 + extra),
            HopSpec(dest, base + extra),
        ]

    def echo(self, dest: str, ttl: int | None) -> Echo:
        path = self.path(dest)
        if path is None:
            return Echo("timeout")
        k = len(path) - 1 if ttl is None or ttl >= len(path) else ttl - 1
        survive = 1.0
        jit2 = 0.0
        spike = 0.0
        for h in path[: k + 1]:
            survive *= 1 - h.loss
            jit2 += h.jitter**2
            if h.spike_p and self.rng.random() < h.spike_p:
                spike += self.rng.uniform(15, 60)
        if self.rng.random() > survive:
            return Echo("timeout")
        h = path[k]
        rtt = h.rtt + abs(self.rng.gauss(0, math.sqrt(jit2))) + spike
        if k < len(path) - 1:
            return Echo("ttl", rtt + h.icmp_extra, h.ip)
        return Echo("reply", rtt, h.ip)


class SimPinger(Pinger):
    name = "симуляция"
    can_trace = True

    def __init__(self, net: SimNet) -> None:
        self.net = net

    def echo(self, addr: str, timeout: float = 1.0, ttl: int | None = None,
             payload_size: int = 32) -> Echo:
        return self.net.echo(addr, ttl)


class SimAsnResolver(AsnResolver):
    def __init__(self, net: SimNet) -> None:
        self.net = net

    def lookup(self, ip: str) -> AsnInfo:
        if ip in self.net.relay_rtt:
            return AsnInfo(VALVE_ASN, "Valve Corporation")
        return _ASNS.get(ip, AsnInfo(None, None))


def _relay(cfg: SdrConfig, code: str, i: int = 0) -> tuple[str, int]:
    r = cfg.pops[code].relays[i % len(cfg.pops[code].relays)]
    return r.ip, r.port_min + 7


def console_log(net: SimNet) -> str:
    """CS2 console output matching the simulated network and scenario."""
    cfg = net.cfg
    udp_extra = 30 if net.scenario == "dpi" else 0
    isp_extra = 45 if net.scenario == "isp" else 0
    direct = {}
    for pop in cfg.relay_pops():
        rtt = net.pop_rtt(pop.code)
        if math.isfinite(rtt):
            direct[pop.code] = round(rtt + udp_extra + isp_extra)
    order = sorted(direct, key=direct.get)
    lines = [
        "[SteamNetSockets] Ping measurement completed in 3.1s.  Relays: 30 valid, 3 great, 7 good+, 12 ok+, 18 ignored",
        "[SteamNetSockets] Ping location: " + ",".join(f"{c}={direct[c]}+{direct[c] // 10}" for c in order[:12]),
        "Measured RTT to 40 POPs.  mm_dedicated_search_maxping=150",
        "(This list may include POPs without any gameservers)",
    ]
    routes = {}
    for code in cfg.pops:
        best, via = direct.get(code), None
        for e in order[:8]:
            d = cfg.backbone_ms(e, code)
            if d is not None and (best is None or direct[e] + d < best):
                best, via = direct[e] + d, e
        if best is not None:
            routes[code] = (round(best), via)
    for code, (total, via) in sorted(routes.items(), key=lambda kv: kv[1][0]):
        if via is None or via == code:
            lines.append(f"  {code}: {total}ms via direct route")
        else:
            back = total - direct[via]
            tail = f" {direct[code] - total}ms faster than direct ping of {direct[code]}ms" if code in direct else ""
            lines.append(f"  {code}: {total}ms via {via} (front={direct[via]}ms, back={back}ms){tail}")
    lines.append(f"Obtained direct RTT measurements to relays in {len(direct)} POPs.  Closest 15 are:")
    lines += [f"  {c}: {direct[c]}ms" for c in order[:15]]
    lines.append(f"Confirmed best official datacenter ping: {direct[order[0]]} ms")

    conn = "1234567890"
    srv = "steamid:90200000000000001"
    tag = f"[SteamNetSockets] [#{conn} SDR server {srv} vport 0]"
    server = "sto"

    def select(code: str, i: int, front: int, interior: int, remote: int, role: str = "primary") -> str:
        ip, port = _relay(cfg, code, i)
        total = front + interior + remote
        return (f"{tag} Selecting {code}#{100 + i} ({ip}:{port}) as {role}.  "
                f"(Ping = {total} = {front}+{interior}+{remote} (front+interior+remote).  Rank=1 Score={total + 3})")

    def request(code: str, i: int, front: int, back: int) -> str:
        ip, port = _relay(cfg, code, i)
        return (f"{tag} Requesting session from {code}#{100 + i} ({ip}:{port}).  "
                f"Ping = {front + back} = {front}+{back} (front+back).  Rank=2 Score={front + back + 10}")

    best_entry = min(order[:8], key=lambda e: direct[e] + (cfg.backbone_ms(e, server) or 999))
    alt = next(e for e in order[:8] if e != best_entry)
    if net.scenario == "sdr":
        far = "fra"
        lines += [
            request(best_entry, 0, direct[best_entry], round(cfg.backbone_ms(best_entry, server)) + 1),
            select(best_entry, 0, direct[best_entry], round(cfg.backbone_ms(best_entry, server)), 1),
            f"{tag} connected",
            select(far, 2, direct[far], round(cfg.backbone_ms(far, server)) + 27, 1),
            select("vie", 1, direct["vie"], round(cfg.backbone_ms("vie", server)) + 20, 1),
            select(far, 3, direct[far], round(cfg.backbone_ms(far, server)) + 27, 1),
            f"{tag} Lost backup #1 {best_entry}#100 ({_relay(cfg, best_entry)[0]}:27022).  session_inactivity_timeout",
        ]
    else:
        lines += [
            request(best_entry, 0, direct[best_entry], round(cfg.backbone_ms(best_entry, server)) + 1),
            select(best_entry, 0, direct[best_entry], round(cfg.backbone_ms(best_entry, server)), 1),
            request(alt, 1, direct[alt], round(cfg.backbone_ms(alt, server) or 0) + 1),
            select(alt, 1, direct[alt], round(cfg.backbone_ms(alt, server) or 0), 1, role="backup #1"),
            f"{tag} connected",
        ]
    return "\n".join(lines) + "\n"
