"""Console (rich), JSON and standalone HTML reports."""
from __future__ import annotations

import html
import json
import statistics
import time
from pathlib import Path

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from sdrdoctor import __version__
from sdrdoctor.checker import CheckData, PopProbe
from sdrdoctor.config import is_china_pop
from sdrdoctor.diagnose import BLAME_NAMES, Verdict
from sdrdoctor.stats import ProbeStats
from sdrdoctor.trace import SEGMENT_NAMES, TraceResult

BLAME_STYLE = {"lan": "yellow", "isp": "red", "sdr": "magenta", "mixed": "bright_red", "ok": "green",
               "unknown": "grey62", "info": "cyan"}
BLAME_COLOR = {"lan": "#e6b422", "isp": "#ef4444", "sdr": "#c084fc", "mixed": "#f97316", "ok": "#22c55e",
               "unknown": "#9ca3af", "info": "#38bdf8"}
SEG_STYLE = {"lan": "yellow", "isp": "red", "transit": "dark_orange", "valve": "magenta", "unknown": "grey62"}


def _n(v: float | None, digits: int = 0) -> str:
    return "—" if v is None else f"{v:.{digits}f}"


def _loss_style(loss: float) -> str:
    return "green" if loss < 0.5 else ("yellow" if loss < 2 else "red")


def _jitter_style(jitter: float | None, lan: bool = False) -> str:
    if jitter is None:
        return "grey50"
    if lan:
        return "green" if jitter < 1 else ("yellow" if jitter < 4 else "red")
    return "green" if jitter < 3 else ("yellow" if jitter < 8 else "red")


def _short_city(desc: str) -> str:
    return desc.split(" (")[0].replace("Datapacket ", "DP ").replace("Alibaba Cloud ", "")


def _pops_for_table(data: CheckData, limit: int = 14) -> list[PopProbe]:
    # Китайские POP'ы измеряются, но в сводную таблицу не попадают: от Европы они далеко
    # и забивают список строк, не добавляя вывода.
    visible = [p for p in data.pops if not is_china_pop(p.desc)]
    # Далекий по факту POP (Сеул из Красноярска: 235 мс при гео-норме 58) не занимает строки сводки.
    visible = [p for p in visible if p.excess_ms is None or p.excess_ms < 80 or p.deep]
    deep = [p for p in visible if p.deep]
    rest = sorted((p for p in visible if p.alive and not p.deep), key=lambda p: p.stats.median)
    rows = sorted(deep, key=lambda p: (not p.alive, p.stats.median if p.alive else 1e9)) + rest
    return rows[:limit]


def _session_rows(verdict: Verdict) -> list[list[str]]:
    rows = []
    for s in verdict.sessions:
        rows.append([
            s.relay,
            f"{s.ping} = {s.front}+{_n(s.interior)}+{_n(s.remote)}",
            (s.server_pop or "?") + ("" if s.server_pop_confidence == "высокая" else f" ({s.server_pop_confidence})"),
            f"{_n(s.ideal_ms)} через {s.ideal_entry}" if s.ideal_ms is not None else "—",
            _n(s.backbone_typical),
            str(s.switches),
        ])
    return rows


def geo_norm_note(data: CheckData) -> str | None:
    """Expected Stockholm RTT from this IP's coordinates. It is not a fixed 40 ms."""
    client = data.client
    if client is None or client.lat is None:
        return None
    sto = data.pop("sto")
    place = client.city or client.country or client.ip or "этой точки"
    if sto is None or sto.reasonable_ms is None or sto.distance_km is None:
        return f"Гео-норма считается от координат {place} отдельно для каждого POP."
    return (f"Гео-норма от {place}: Стокгольм {sto.reasonable_ms:.0f} мс на {sto.distance_km:.0f} км. "
            f"Для другой точки это другое число, не фиксированные 40 мс.")


def logs_option(data: CheckData) -> str:
    """Явная опция отчёта: удалось ли прочитать console.log CS2."""
    if data.steam and (data.steam.path or data.steam.has_ping_data or data.steam.sessions):
        return "Логи CS2: есть"
    return "Логи CS2: нет"


def _client_line(data: CheckData) -> str:
    parts = []
    c = data.client
    if c:
        if c.isp or c.asn:
            parts.append(f"провайдер: {c.isp or '?'}" + (f" (AS{c.asn})" if c.asn else ""))
        if c.city:
            parts.append(f"город: {c.city}")
    parts.append(f"конфиг SDR: rev {data.config_revision} ({data.config_source})")
    parts.append(f"ICMP: {data.pinger}")
    if data.steam and data.steam.path:
        age = f", {data.steam_log_age_s / 3600:.1f} ч назад" if data.steam_log_age_s is not None else ""
        parts.append(f"лог CS2: {data.steam.path}{age}")
    elif data.steam:
        parts.append("лог CS2: есть")
    else:
        parts.append("лог CS2: нет")
    return " · ".join(parts)


# --------------------------------------------------------------------------- console


def render_console(data: CheckData, verdict: Verdict, console: Console, show_traces: bool = True) -> None:
    console.rule(f"[bold]SDR Analyse {__version__}[/] — диагностика пинга CS2")
    console.print(Text(_client_line(data), style="grey62"))
    style = BLAME_STYLE.get(verdict.blame, "white")
    scores = "   ".join(f"{BLAME_NAMES[k]}: [bold]{v}[/]" for k, v in verdict.scores.items())
    console.print(Panel(
        Group(
            Text(verdict.headline, style=f"bold {style}"),
            Text(verdict.summary),
            Text.from_markup(
                f"[grey62]Уверенность: {verdict.confidence}.  {logs_option(data)}.  Баллы: {scores}[/]"
            ),
        ),
        title="ЗАКЛЮЧЕНИЕ", border_style=style, padding=(1, 2),
    ))

    if verdict.findings:
        t = Table(title="Что нашли", show_lines=True, expand=True, title_justify="left")
        t.add_column("", width=3, no_wrap=True)
        t.add_column("Участок", no_wrap=True)
        t.add_column("Находка", ratio=1)
        for f in verdict.findings:
            dots = "●" * f.severity + "○" * (3 - f.severity)
            s = BLAME_STYLE.get(f.blame, "white")
            t.add_row(Text(dots, style=s), Text(BLAME_NAMES.get(f.blame, f.blame), style=s),
                      Group(Text(f.title, style="bold"), Text(f.detail, style="grey82")))
        console.print(t)

    budget = _latency_budget(data)
    if budget:
        tr, parts = budget
        txt = Text(f"Где набегает задержка до {tr.label}: ")
        for seg, ms in parts:
            txt.append(f"{SEGMENT_NAMES.get(seg, seg)} {ms:.0f} мс", style=SEG_STYLE.get(seg, "white"))
            txt.append("  ")
        console.print(txt)

    if data.gateway and data.gateway.stats:
        st = data.gateway.stats
        where = "локалка" if (data.gateway.ip or "").endswith(".1") else "шлюз"
        console.print(Text.from_markup(
            f"{where.capitalize()} [bold]{data.gateway.ip}[/]: потери [{_loss_style(st.loss_pct)}]{st.loss_pct:.1f}%[/] "
            f"({st.received}/{st.sent}), медиана {_n(st.median, 1)} мс, p95 {_n(st.p95, 1)}, "
            f"джиттер [{_jitter_style(st.jitter, lan=True)}]{_n(st.jitter, 1)} мс[/], max {_n(st.max, 1)}"
        ))

    wide = console.width >= 118
    cols = ["POP", "Город", "км", "гео", "min", "мед", "p95", "max", "джит", "потери", "релеи", "UDP", "Steam", "лишн"]
    if not wide:
        cols = [c for c in cols if c not in ("Город", "p95", "max", "Steam", "релеи")]
    t = Table(title="POP'ы Steam Datagram Relay (ICMP до лучшего релея, мс)", title_justify="left",
              pad_edge=False, padding=(0, 1))
    for col in cols:
        t.add_column(col, justify="left" if col in ("POP", "Город", "Steam") else "right", no_wrap=True)
    for p in _pops_for_table(data):
        st = p.stats
        alive = p.alive
        excess = p.excess_ms
        ex_style = "green" if excess is None or excess < 15 else ("yellow" if excess < 30 else "red")
        route = "—"
        if p.steam_total is not None:
            route = f"{p.steam_total} " + (f"via {p.steam_via}" if p.steam_via else "прям.")
        cells = {
            "POP": p.code + ("" if p.deep else "*"),
            "Город": _short_city(p.desc)[:18],
            "км": _n(p.distance_km),
            "гео": _n(p.reasonable_ms),
            "min": _n(st.min if alive else None, 1),
            "мед": _n(st.median if alive else None, 1),
            "p95": _n(st.p95 if alive else None, 1),
            "джит": Text(_n(st.jitter if alive else None, 1), style=_jitter_style(st.jitter if alive else None)),
            "max": _n(st.max if alive else None, 1),
            "потери": Text(
                f"{st.loss_pct:.1f}% {st.received}/{st.sent}" if st else "—",
                style=_loss_style(st.loss_pct) if st and alive else "grey50",
            ),
            "релеи": f"{p.relays_alive}/{p.relays_total}",
            "UDP": _n(p.steam_direct),
            "Steam": route,
            "лишн": Text(_n(excess), style=ex_style),
        }
        t.add_row(*(cells[c] for c in cols))
    console.print(t)
    console.print(Text("* — быстрый замер (мало пакетов), «релеи» тогда 0/N или 1/N. «гео» — средний RTT, который "
                       "даёт расстояние от координат вашего IP до этого POP, а не общая константа вроде 40 мс до "
                       "Стокгольма. «лишн» = min − гео. Джиттер — скачок между соседними ответами.",
                       style="grey50"))
    geo = geo_norm_note(data)
    if geo:
        console.print(Text(geo, style="grey62"))

    t = Table(title="Опорные узлы", title_justify="left")
    for col in ("Узел", "IP", "min", "медиана", "p95", "max", "джиттер", "потери", "пакеты"):
        t.add_column(col, justify="left" if col in ("Узел", "IP") else "right")
    rows: list[tuple[str, ProbeStats]] = []
    if data.gateway and data.gateway.stats:
        label = "Локалка" if (data.gateway.ip or "").endswith(".1") else "Роутер"
        rows.append((label, data.gateway.stats))
    rows += list(data.anchors.items())
    for name, st in rows:
        lan = name == "Локалка"
        t.add_row(name, st.target, _n(st.min, 1), _n(st.median, 1), _n(st.p95, 1), _n(st.max, 1),
                  Text(_n(st.jitter, 1), style=_jitter_style(st.jitter, lan=lan)),
                  Text(f"{st.loss_pct:.1f}%", style=_loss_style(st.loss_pct) if st.alive else "red"),
                  f"{st.received}/{st.sent}")
    console.print(t)

    if verdict.sessions:
        t = Table(title="Матчи из лога CS2: пинг = вы→релей + сеть Valve + до сервера", title_justify="left")
        for col in ("Вход", "Пинг", "Сервер", "Лучший путь", "Valve обычно", "Смен"):
            t.add_column(col)
        for r in _session_rows(verdict):
            t.add_row(*r)
        console.print(t)

    if show_traces:
        shown = [tr for tr in data.traces if tr.worst_jump or tr.loss_origin]
        for tr in shown:
            console.print(_trace_table(tr, wide=console.width >= 110))
        if len(shown) < len(data.traces):
            console.print(Text(f"Трассировок без отклонений: {len(data.traces) - len(shown)} — они в HTML-отчёте.",
                               style="grey50"))

    if verdict.recommendations:
        console.print(Panel("\n".join(f"• {r}" for r in verdict.recommendations), title="Что делать",
                            border_style=style))


def _latency_budget(data: CheckData) -> tuple[TraceResult, list[tuple[str, float]]] | None:
    for tr in data.traces[1:] + data.traces[:1]:
        if tr.latency_by_segment and tr.label.startswith(("SDR", "релей")):
            order = ["lan", "isp", "transit", "valve", "unknown"]
            parts = [(s, tr.latency_by_segment[s]) for s in order if s in tr.latency_by_segment]
            return tr, parts
    return None


_SEG_SHORT = {"lan": "LAN", "isp": "ISP", "transit": "транзит", "valve": "Valve", "unknown": "?"}


def _trace_table(tr: TraceResult, wide: bool = True) -> Table:
    t = Table(title=f"Трассировка: {tr.label} → {tr.target} ({tr.method}{'' if tr.reached else ', не дошла'})",
              title_justify="left", pad_edge=False, padding=(0, 1))
    cols = ["#", "IP", "Сеть", "Участок", "потери", "мед", "p95", "джит"]
    if not wide:
        cols = [c for c in cols if c not in ("p95", "джит")]
    for col in cols:
        t.add_column(col, justify="left" if col in ("IP", "Сеть", "Участок") else "right", no_wrap=True)
    jump_ttl = tr.worst_jump["ttl"] if tr.worst_jump else None
    loss_ttl = tr.loss_origin["ttl"] if tr.loss_origin else None
    for h in tr.hops:
        st = h.stats
        mark = ""
        if h.ttl == jump_ttl:
            mark += f" ◀+{tr.worst_jump['delta_ms']:.0f}мс"
        if h.ttl == loss_ttl:
            mark += " ◀потери"
        asn = f"AS{h.asn} {h.as_name or ''}" if h.asn else ""
        cells = {
            "#": str(h.ttl),
            "IP": Text((h.ip or "*") + mark, style="bold" if mark else ""),
            "Сеть": asn[:28] if wide else (f"AS{h.asn}" if h.asn else ""),
            "Участок": Text(_SEG_SHORT.get(h.segment, h.segment) if h.ip else "",
                            style=SEG_STYLE.get(h.segment, "white")),
            "потери": f"{st.loss_pct:.0f}%" if st else "—",
            "мед": _n(st.median if st and st.alive else None, 1),
            "p95": _n(st.p95 if st and st.alive else None, 1),
            "джит": _n(st.jitter if st and st.alive else None, 1),
        }
        t.add_row(*(cells[c] for c in cols))
    return t


# --------------------------------------------------------------------------- JSON


def to_json(data: CheckData, verdict: Verdict) -> dict:
    return {
        "tool": f"sdr-analyse {__version__}",
        "started": data.started,
        "finished": data.finished,
        "pinger": data.pinger,
        "sdr_config": {"revision": data.config_revision, "source": data.config_source},
        "client": data.client.to_dict() if data.client else None,
        "verdict": verdict.to_dict(),
        "gateway": data.gateway.to_dict() if data.gateway else None,
        "anchors": {k: v.to_dict() for k, v in data.anchors.items()},
        "pops": [p.to_dict() for p in data.pops],
        "traces": [t.to_dict() for t in data.traces],
        "steam": data.steam.to_dict() if data.steam else None,
        "steam_log_age_s": data.steam_log_age_s,
        "options": {
            "samples": data.options.samples,
            "interval": data.options.interval,
            "payload_size": data.options.payload_size,
            "server_pop": data.options.server_pop,
            "game_ping": data.options.game_ping,
        },
    }


# --------------------------------------------------------------------------- HTML

_CSS = """
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b0f17;color:#e5e7eb}
main{max-width:1180px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:22px;margin:0 0 4px}
h2{font-size:16px;margin:32px 0 10px;color:#cbd5e1}
.muted{color:#94a3b8}
.verdict{border:1px solid var(--c);border-left:6px solid var(--c);border-radius:12px;padding:18px 22px;margin:20px 0;background:#111827}
.verdict h3{margin:0 0 6px;font-size:20px;color:var(--c)}
.scores{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}
.chip{padding:4px 10px;border-radius:999px;background:#1f2937;font-size:12px}
.finding{display:grid;grid-template-columns:110px 1fr;gap:14px;padding:12px 14px;border-radius:10px;background:#111827;margin-bottom:8px;border-left:4px solid var(--c)}
.finding b{display:block;margin-bottom:2px}
.sev{font-size:12px;color:var(--c);font-weight:600}
.table-wrap{overflow-x:auto;border-radius:10px;border:1px solid #1f2937}
table{border-collapse:collapse;width:100%;font-size:13px;font-variant-numeric:tabular-nums}
th,td{padding:6px 8px;border-bottom:1px solid #1f2937;text-align:right;white-space:nowrap}
th{background:#111827;color:#94a3b8;font-weight:600}
td.l,th.l{text-align:left}
tr:last-child td{border-bottom:none}
.good{color:#22c55e}.warn{color:#eab308}.bad{color:#ef4444}
.seg-lan{color:#e6b422}.seg-isp{color:#ef4444}.seg-transit{color:#f97316}.seg-valve{color:#c084fc}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:16px 0 4px}
.card{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:12px 14px}
.card .k{color:#94a3b8;font-size:12px}
.card .v{font-size:22px;font-weight:650;margin-top:2px;font-variant-numeric:tabular-nums}
.card .s{color:#94a3b8;font-size:12px;margin-top:2px}
.bar{display:flex;height:22px;border-radius:6px;overflow:hidden;margin:8px 0 4px}
.bar div{display:flex;align-items:center;justify-content:center;font-size:11px;color:#0b0f17;font-weight:600;min-width:2px}
ul{padding-left:20px}
footer{margin-top:40px;font-size:12px;color:#64748b}
@media (max-width:640px){.finding{grid-template-columns:1fr}}
"""

_SEG_HEX = {"lan": "#e6b422", "isp": "#ef4444", "transit": "#f97316", "valve": "#c084fc", "unknown": "#6b7280"}


def _e(v) -> str:
    return html.escape("" if v is None else str(v))


def _cls_loss(loss: float | None) -> str:
    if loss is None:
        return ""
    return "good" if loss < 0.5 else ("warn" if loss < 2 else "bad")


def _cls_jitter(jitter: float | None, lan: bool = False) -> str:
    if jitter is None:
        return ""
    if lan:
        return "good" if jitter < 1 else ("warn" if jitter < 4 else "bad")
    return "good" if jitter < 3 else ("warn" if jitter < 8 else "bad")


def _jitter_html(jitter: float | None, lan: bool = False) -> str:
    if jitter is None:
        return "—"
    return f"<span class='{_cls_jitter(jitter, lan)}'>{jitter:.1f}</span>"


def _loss_html(st: ProbeStats | None, alive: bool = True) -> str:
    if not st:
        return "—"
    cls = _cls_loss(st.loss_pct if alive else 100.0)
    return f"<span class='{cls}'>{st.loss_pct:.1f}%</span> <span class='muted'>{st.received}/{st.sent}</span>"


def _dur(data: CheckData) -> str:
    secs = max(0.0, data.finished - data.started)
    if secs < 0.1:
        return "<0.1 с"
    return f"{secs:.1f} с" if secs < 10 else f"{secs:.0f} с"


def _median(vals: list[float]) -> float | None:
    return statistics.median(vals) if vals else None


def _summary_cards(data: CheckData) -> str:
    cards: list[str] = []
    gw = data.gateway.stats if data.gateway and data.gateway.stats else None
    if gw and data.gateway:
        kind = "Локалка" if data.gateway.ip.endswith(".1") else "Шлюз"
        cards.append(
            f"<div class='card'><div class='k'>{kind} · {_e(data.gateway.ip)}</div>"
            f"<div class='v {_cls_loss(gw.loss_pct)}'>{gw.loss_pct:.1f}%</div>"
            f"<div class='s'>медиана {_n(gw.median, 1)} мс · p95 {_n(gw.p95, 1)} · "
            f"джиттер <span class='{_cls_jitter(gw.jitter, True)}'>{_n(gw.jitter, 1)}</span> · "
            f"max {_n(gw.max, 1)} · {gw.received}/{gw.sent}</div></div>"
        )
    else:
        cards.append("<div class='card'><div class='k'>Локалка · x.x.x.1</div>"
                     "<div class='v muted'>—</div><div class='s'>шлюз не ответил или не найден</div></div>")
    best = data.alive_pops()[:1]
    if best:
        p = best[0]
        ex = p.excess_ms
        ex_cls = "" if ex is None else ("good" if ex < 15 else ("warn" if ex < 30 else "bad"))
        cards.append(
            f"<div class='card'><div class='k'>Лучший POP · {_e(p.code)}</div>"
            f"<div class='v'>{_n(p.stats.median, 0)} мс</div>"
            f"<div class='s'>min {_n(p.stats.min, 1)} · лишнее <span class='{ex_cls}'>{_n(ex)}</span> · "
            f"гео {_n(p.reasonable_ms)} · {_n(p.distance_km)} км · релеев {p.relays_alive}/{p.relays_total}</div></div>"
        )
    jitters = []
    if gw and gw.jitter is not None:
        jitters.append(("локалка", gw.jitter, True))
    if best and best[0].stats.jitter is not None:
        jitters.append((f"POP {best[0].code}", best[0].stats.jitter, False))
    anchor_js = [s.jitter for s in data.anchors.values() if s.alive and s.jitter is not None]
    if anchor_js:
        jitters.append(("опорные", statistics.median(anchor_js), False))
    if jitters:
        worst_name, worst_j, worst_lan = max(jitters, key=lambda x: x[1])
        parts = " · ".join(
            f"{name} <span class='{_cls_jitter(val, lan)}'>{val:.1f}</span>" for name, val, lan in jitters
        )
        cards.append(
            f"<div class='card'><div class='k'>Джиттер · хуже всего { _e(worst_name) }</div>"
            f"<div class='v {_cls_jitter(worst_j, worst_lan)}'>{worst_j:.1f} мс</div>"
            f"<div class='s'>{parts} мс. Это скачки между пакетами, не средний пинг.</div></div>"
        )
    alive_a = [s for s in data.anchors.values() if s.alive and s.median is not None]
    if alive_a:
        loss = _median([s.loss_pct for s in alive_a]) or 0.0
        med = _median([s.median for s in alive_a if s.median is not None])
        cards.append(
            f"<div class='card'><div class='k'>Опорные узлы · {len(alive_a)}/{len(data.anchors)}</div>"
            f"<div class='v {_cls_loss(loss)}'>{loss:.1f}%</div>"
            f"<div class='s'>медиана задержки {_n(med, 1)} мс по ответившим узлам</div></div>"
        )
    if data.finished and data.started:
        cards.append(
            f"<div class='card'><div class='k'>Замер</div>"
            f"<div class='v'>{_dur(data)}</div>"
            f"<div class='s'>{data.options.samples} пакетов на POP · ICMP {_e(data.pinger)} · "
            f"{data.options.payload_size} байт</div></div>"
        )
    return "<div class='cards'>" + "".join(cards) + "</div>"


def _table(headers: list[str], rows: list[list[str]], left: set[int]) -> str:
    th = "".join(f'<th class="{"l" if i in left else ""}">{_e(h)}</th>' for i, h in enumerate(headers))
    body = "".join(
        "<tr>" + "".join(f'<td class="{"l" if i in left else ""}">{c}</td>' for i, c in enumerate(r)) + "</tr>"
        for r in rows
    )
    return f'<div class="table-wrap"><table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def render_html(data: CheckData, verdict: Verdict) -> str:
    color = BLAME_COLOR.get(verdict.blame, "#9ca3af")
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(data.started))
    out = [
        "<!doctype html><html lang='ru'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>SDR Analyse — {_e(verdict.headline)}</title><style>{_CSS}</style></head><body><main>",
        "<h1>SDR Analyse — диагностика пинга CS2</h1>",
        f"<div class='muted'>{_e(when)} · замер {_dur(data)} · {_e(_client_line(data))}</div>",
        _summary_cards(data),
        f"<section class='verdict' style='--c:{color}'><h3>{_e(verdict.headline)}</h3>",
        f"<div>{_e(verdict.summary)}</div>",
        "<div class='scores'>",
        f"<span class='chip'>Уверенность: {_e(verdict.confidence)}</span>",
        f"<span class='chip'>{_e(logs_option(data))}</span>",
        *[f"<span class='chip'>{_e(BLAME_NAMES[k])}: {v}</span>" for k, v in verdict.scores.items()],
        "</div></section>",
    ]

    if verdict.findings:
        out.append("<h2>Что нашли</h2>")
        for f in verdict.findings:
            c = BLAME_COLOR.get(f.blame, "#9ca3af")
            out.append(
                f"<div class='finding' style='--c:{c}'><div class='sev'>{_e(BLAME_NAMES.get(f.blame, f.blame))}<br>"
                f"{'●' * f.severity}{'○' * (3 - f.severity)}</div><div><b>{_e(f.title)}</b>"
                f"<span class='muted'>{_e(f.detail)}</span></div></div>"
            )

    budget = _latency_budget(data)
    if budget:
        tr, parts = budget
        total = sum(ms for _, ms in parts) or 1
        out.append(f"<h2>Где набегает задержка до {_e(tr.label)}</h2><div class='bar'>")
        for seg, ms in parts:
            label = f"{ms:.0f}" if ms / total >= 0.12 else ""
            out.append(f"<div style='width:{ms / total * 100:.1f}%;background:{_SEG_HEX.get(seg)}' "
                       f"title='{_e(SEGMENT_NAMES.get(seg))}: {ms:.1f} мс'>{label}</div>")
        out.append("</div><div class='muted'>" + " · ".join(
            f"<span class='seg-{seg}'>{_e(SEGMENT_NAMES.get(seg))}: {ms:.1f} мс</span>" for seg, ms in parts
        ) + "</div>")

    if verdict.sessions:
        out.append("<h2>Матчи из лога CS2</h2>")
        out.append(_table(
            ["Релей входа", "Пинг = вы→релей + Valve + сервер", "Сервер в POP", "Лучший возможный", "Типично Valve",
             "Смен релея"],
            [[_e(c) for c in r] for r in _session_rows(verdict)], {0, 1, 2, 3},
        ))

    rows = []
    for p in _pops_for_table(data, limit=24):
        st, alive = p.stats, p.alive
        ex = p.excess_ms
        ex_cls = "" if ex is None else ("good" if ex < 15 else ("warn" if ex < 30 else "bad"))
        route = "—" if p.steam_total is None else f"{p.steam_total} " + (f"через {p.steam_via}" if p.steam_via else "напрямую")
        city = f"<span title=\"{_e(p.desc)}\">{_e(_short_city(p.desc))}</span>"
        rows.append([
            _e(p.code + ("" if p.deep else "*")), city, _n(p.distance_km), _n(p.reasonable_ms),
            f"<span class='{ex_cls}'>{_n(ex)}</span>",
            _n(st.min if alive else None, 1), _n(st.median if alive else None, 1), _n(st.p95 if alive else None, 1),
            _n(st.max if alive else None, 1), _jitter_html(st.jitter if alive else None),
            _loss_html(st, alive),
            f"{p.relays_alive}/{p.relays_total}",
            _e(p.best_relay), _n(p.steam_direct), _e(route),
        ])
    out.append("<h2>POP'ы Steam Datagram Relay</h2>")
    out.append(_table(["POP", "Город", "км", "гео", "лишнее", "min", "медиана", "p95", "max", "джиттер", "потери",
                       "релеи", "лучший релей", "Steam UDP", "Steam маршрут"], rows, {0, 1, 12, 14}))
    note = geo_norm_note(data)
    if note:
        out.append(f"<div class='muted'>{_e(note)}</div>")
    out.append("<div class='muted'>* — быстрый замер одного релея, колонка «релеи» тогда 0/N или 1/N. "
               "«гео» — средний RTT по расстоянию от координат вашего IP; «лишнее» = min − гео. "
               "В «потерях» второе число — сколько ответов пришло из отправленных.</div>")

    arows = []
    if data.gateway and data.gateway.stats:
        label = "Локалка (x.x.x.1)" if data.gateway.ip.endswith(".1") else "Роутер"
        arows.append((label, data.gateway.stats))
    arows += list(data.anchors.items())
    out.append("<h2>Опорные узлы</h2>")
    out.append(_table(["Узел", "IP", "min", "медиана", "p95", "max", "джиттер", "потери", "пакеты"], [
        [_e(n), _e(s.target), _n(s.min, 1), _n(s.median, 1), _n(s.p95, 1), _n(s.max, 1),
         _jitter_html(s.jitter, lan=n.startswith("Локалка")),
         _loss_html(s, s.alive), f"{s.received}/{s.sent}"] for n, s in arows
    ], {0, 1}))
    out.append("<div class='muted'>Локалка — ping до x.x.x.1, обычный адрес шлюза. "
               "`sdr-analyse monitor` растягивает этот пинг на всю минуту: в отчёте мониторинга потери "
               "уже за минуту, а не за короткую пачку.</div>")

    for tr in data.traces:
        out.append(f"<h2>Трассировка: {_e(tr.label)} → {_e(tr.target)}</h2>")
        jt = tr.worst_jump["ttl"] if tr.worst_jump else None
        lt = tr.loss_origin["ttl"] if tr.loss_origin else None
        trows = []
        for h in tr.hops:
            st = h.stats
            mark = ""
            if h.ttl == jt:
                mark += f" <span class='bad'>◀ +{tr.worst_jump['delta_ms']:.0f} мс</span>"
            if h.ttl == lt:
                mark += " <span class='bad'>◀ отсюда потери</span>"
            trows.append([
                str(h.ttl), _e(h.ip or "*") + mark, _e(f"AS{h.asn} {h.as_name or ''}" if h.asn else ""),
                f"<span class='seg-{h.segment}'>{_e(SEGMENT_NAMES.get(h.segment) if h.ip else '')}</span>",
                f"<span class='{_cls_loss(st.loss_pct if st else None)}'>{st.loss_pct:.0f}%</span>" if st else "—",
                _n(st.median if st and st.alive else None, 1), _n(st.p95 if st and st.alive else None, 1),
                _jitter_html(st.jitter if st and st.alive else None),
            ])
        out.append(_table(["#", "IP", "Сеть", "Участок", "потери", "медиана", "p95", "джиттер"], trows, {1, 2, 3}))

    if verdict.recommendations:
        out.append("<h2>Что делать</h2><ul>" + "".join(f"<li>{_e(r)}</li>" for r in verdict.recommendations) + "</ul>")
    notes = [p for p in data.pops if p.geo_note]
    if notes:
        out.append("<h2>Заметки о конфиге Valve</h2><ul>" + "".join(
            f"<li><b>{_e(p.code)}</b> ({_e(p.desc)}): {_e(p.geo_note)}</li>" for p in notes) + "</ul>")
    out.append(f"<footer>sdr-analyse {__version__}. Задержки — ICMP RTT; «Steam UDP» и маршруты — из console.log CS2. "
               "Данные о сети SDR — ISteamApps/GetSDRConfig.</footer></main></body></html>")
    return "".join(out)


def save_reports(data: CheckData, verdict: Verdict, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(data.started))
    jp = out_dir / f"sdr-analyse-{stamp}.json"
    hp = out_dir / f"sdr-analyse-{stamp}.html"
    jp.write_text(json.dumps(to_json(data, verdict), ensure_ascii=False, indent=2), "utf-8")
    hp.write_text(render_html(data, verdict), "utf-8")
    return jp, hp
