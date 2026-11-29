"""Long-running monitoring (JSONL) and per-hour analysis of who degrades when."""
from __future__ import annotations

import json
import statistics
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from sdrdoctor.asn import is_private
from sdrdoctor.config import SdrConfig
from sdrdoctor.icmp import Pinger, probe_many
from sdrdoctor.stats import ProbeStats
from sdrdoctor.steamlog import read_console_log
from sdrdoctor.trace import discover_path


@dataclass
class MonitorTargets:
    gateway: str | None
    anchors: dict[str, str]
    pops: dict[str, str]  # pop code -> relay ip


def pick_targets(pinger: Pinger, cfg: SdrConfig, anchors: dict[str, str], pops: list[str] | None,
                 count: int = 4, timeout: float = 1.0) -> MonitorTargets:
    hops, _, _ = discover_path(pinger, next(iter(anchors.values())), max_hops=3, timeout=timeout)
    gateway = hops[0] if hops and hops[0] and is_private(hops[0]) else None
    chosen: dict[str, str] = {}
    if pops:
        for code in pops:
            pop = cfg.pop(code)
            if pop and pop.relays:
                ips = [r.ip for r in pop.relays]
                st = probe_many(pinger, ips, 3, 0, timeout)
                alive = [ip for ip in ips if st[ip].alive]
                chosen[pop.code] = min(alive, key=lambda ip: st[ip].median) if alive else ips[0]
    else:
        first = {p.code: p.relays[0].ip for p in cfg.relay_pops()}
        st = probe_many(pinger, list(first.values()), 3, 0, timeout)
        ranked = sorted((c for c, ip in first.items() if st[ip].alive), key=lambda c: st[first[c]].median)
        for c in ranked[:count]:
            chosen[c] = first[c]
    return MonitorTargets(gateway, anchors, chosen)


def _sample(pinger: Pinger, t: MonitorTargets, samples: int, interval: float, timeout: float) -> dict:
    ips = list(t.anchors.values()) + list(t.pops.values()) + ([t.gateway] if t.gateway else [])
    st = probe_many(pinger, ips, samples, interval, timeout)
    return {
        "ts": time.time(),
        "gateway": st[t.gateway].to_dict() if t.gateway else None,
        "anchors": {n: st[ip].to_dict() for n, ip in t.anchors.items()},
        "pops": {c: st[ip].to_dict() for c, ip in t.pops.items()},
    }


def _session_records(path: str, seen: set[str]) -> list[dict]:
    try:
        log = read_console_log(path)
    except OSError:
        return []
    out = []
    for s in log.sessions:
        p = s.primary
        if not p or s.conn_id in seen:
            continue
        seen.add(s.conn_id)
        out.append({"conn_id": s.conn_id, "relay": p.relay, "ip": p.ip, "ping": p.ping, "front": p.front,
                    "interior": p.interior, "remote": p.remote, "switches": s.primary_switches})
    return out


def run_monitor(pinger: Pinger, targets: MonitorTargets, out_path: Path, console: Console, every: float,
                samples: int, interval: float, timeout: float, duration: float | None,
                console_log: str | None) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    console.print(f"Мониторинг → [bold]{out_path}[/]. Шлюз: {targets.gateway or 'не найден'}; "
                  f"POP: {', '.join(targets.pops)}; опорные: {', '.join(targets.anchors)}. Ctrl+C — стоп.")
    seen: set[str] = set()
    if console_log:
        _session_records(console_log, seen)
    start = time.time()
    with out_path.open("a", encoding="utf-8") as f:
        while True:
            t0 = time.time()
            rec = _sample(pinger, targets, samples, interval, timeout)
            if console_log:
                rec["sessions"] = _session_records(console_log, seen)
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            console.print(_live_line(rec))
            if duration is not None and time.time() - start >= duration:
                break
            time.sleep(max(0.0, every - (time.time() - t0)))


def _cell(d: dict | None) -> str:
    if not d or d.get("median") is None:
        return "[red]нет ответа[/]"
    loss = d["loss_pct"]
    c = "green" if loss < 0.5 else ("yellow" if loss < 2 else "red")
    return f"{d['median']:.0f}мс [{c}]{loss:.0f}%[/]"


def _live_line(rec: dict) -> str:
    ts = time.strftime("%H:%M:%S", time.localtime(rec["ts"]))
    parts = [f"[grey62]{ts}[/]", f"шлюз {_cell(rec['gateway'])}" if rec.get("gateway") else ""]
    parts += [f"{n.split()[0]} {_cell(d)}" for n, d in rec["anchors"].items()]
    parts += [f"[magenta]{c}[/] {_cell(d)}" for c, d in rec["pops"].items()]
    for s in rec.get("sessions") or []:
        parts.append(f"[bold]матч через {s['relay']}: {s['ping']}мс = {s['front']}+{s['interior']}+{s['remote']}[/]")
    return "  ".join(p for p in parts if p)


# --------------------------------------------------------------------------- analysis


@dataclass
class HourStats:
    samples: int = 0
    lan: int = 0
    isp: int = 0
    valve_path: int = 0
    pop_median: list[float] = field(default_factory=list)
    anchor_median: list[float] = field(default_factory=list)


def _bad(d: dict | None, baseline: float | None, loss_thr: float, spread_thr: float, rise_thr: float) -> bool:
    if not d:
        return False
    if d.get("median") is None:
        return True
    st = ProbeStats.from_dict(d)
    if st.loss_pct >= loss_thr:
        return True
    if st.spread is not None and st.spread >= spread_thr:
        return True
    return baseline is not None and st.median - baseline >= rise_thr


def classify_records(records: list[dict]) -> tuple[dict[str, HourStats], dict[str, int], dict[str, float]]:
    base: dict[str, float] = {}
    series: dict[str, list[float]] = defaultdict(list)
    for r in records:
        for name, d in list(r["anchors"].items()) + [(f"pop:{c}", d) for c, d in r["pops"].items()]:
            if d and d.get("median") is not None:
                series[name].append(d["median"])
        if r.get("gateway") and r["gateway"].get("median") is not None:
            series["gateway"].append(r["gateway"]["median"])
    for name, vals in series.items():
        vals = sorted(vals)
        base[name] = vals[max(0, int(len(vals) * 0.1) - 1)]

    hours: dict[str, HourStats] = defaultdict(HourStats)
    totals = {"samples": 0, "lan": 0, "isp": 0, "valve_path": 0, "ok": 0}
    for r in records:
        h = hours[time.strftime("%Y-%m-%d %H:00", time.localtime(r["ts"]))]
        h.samples += 1
        totals["samples"] += 1
        gw_bad = _bad(r.get("gateway"), base.get("gateway"), 2, 15, 10)
        anchors_bad = [_bad(d, base.get(n), 2, 25, 20) for n, d in r["anchors"].items()]
        pops_bad = [_bad(d, base.get(f"pop:{c}"), 2, 25, 20) for c, d in r["pops"].items()]
        anchors_hit = bool(anchors_bad) and sum(anchors_bad) >= max(1, len(anchors_bad) // 2 + 1)
        pops_hit = bool(pops_bad) and sum(pops_bad) >= max(1, len(pops_bad) // 2)
        if gw_bad:
            h.lan += 1
            totals["lan"] += 1
        elif anchors_hit:
            h.isp += 1
            totals["isp"] += 1
        elif pops_hit:
            h.valve_path += 1
            totals["valve_path"] += 1
        else:
            totals["ok"] += 1
        pm = [d["median"] for d in r["pops"].values() if d and d.get("median") is not None]
        am = [d["median"] for d in r["anchors"].values() if d and d.get("median") is not None]
        if pm:
            h.pop_median.append(min(pm))
        if am:
            h.anchor_median.append(statistics.median(am))
    return dict(hours), totals, base


def analyze_file(path: Path, console: Console) -> dict:
    records = []
    for line in path.read_text("utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
    if not records:
        console.print("[red]В файле нет записей мониторинга.[/]")
        return {}
    hours, totals, base = classify_records(records)
    t = Table(title=f"Мониторинг {path.name}: {totals['samples']} замеров", title_justify="left", expand=True)
    for col in ("Час", "Замеров", "Лучший POP, мс", "Опорные, мс", "Сеть клуба", "Провайдер (всё)",
                "Только путь к Valve"):
        t.add_column(col, justify="left" if col == "Час" else "right")
    for hour in sorted(hours):
        h = hours[hour]

        def pct(n: int) -> Text:
            v = 100 * n / h.samples
            return Text(f"{v:.0f}%", style="green" if v < 5 else ("yellow" if v < 20 else "red"))

        t.add_row(hour, str(h.samples),
                  f"{statistics.median(h.pop_median):.0f}" if h.pop_median else "—",
                  f"{statistics.median(h.anchor_median):.0f}" if h.anchor_median else "—",
                  pct(h.lan), pct(h.isp), pct(h.valve_path))
    console.print(t)

    sessions = [s for r in records for s in r.get("sessions") or []]
    n = totals["samples"]
    bad = {k: totals[k] for k in ("lan", "isp", "valve_path")}
    worst = max(bad, key=bad.get)
    msg = {
        "lan": "Чаще всего деградирует сеть клуба (шлюз).",
        "isp": "Чаще всего деградирует весь канал провайдера — плохо и до Valve, и до остального интернета.",
        "valve_path": ("Чаще всего плохо только на пути к Valve при нормальном остальном интернете: это либо "
                       "маршрут/аплинк провайдера до Valve, либо сама сеть Valve. Запустите `sdr-doctor check` "
                       "в плохой час — трассировка покажет, в чьей сети набегает задержка."),
    }[worst] if bad[worst] else "Деградаций не зафиксировано."
    console.print(f"Итого: сеть клуба {100 * bad['lan'] / n:.0f}%, провайдер {100 * bad['isp'] / n:.0f}%, "
                  f"только путь к Valve {100 * bad['valve_path'] / n:.0f}% замеров. [bold]{msg}[/]")
    if sessions:
        st = Table(title="Матчи, пойманные во время мониторинга", title_justify="left")
        for col in ("Релей", "Пинг", "вы→релей", "Valve", "сервер", "смен релея"):
            st.add_column(col)
        for s in sessions[-20:]:
            st.add_row(s["relay"], str(s["ping"]), str(s["front"]), str(s["interior"]), str(s["remote"]),
                       str(s["switches"]))
        console.print(st)
    return {"totals": totals, "hours": {k: vars(v) for k, v in hours.items()}, "sessions": sessions}
