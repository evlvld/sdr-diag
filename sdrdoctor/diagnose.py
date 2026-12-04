"""Turns measurements into findings and a verdict: LAN, ISP or SDR."""
from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass, field

from sdrdoctor.checker import CheckData
from sdrdoctor.config import SdrConfig
from sdrdoctor.steamlog import Session
from sdrdoctor.trace import SEGMENT_NAMES, TraceResult

BLAME_NAMES = {
    "lan": "Локальная сеть",
    "isp": "Провайдер",
    "sdr": "Steam Datagram Relay / Valve",
    "info": "Инфо",
}


@dataclass
class Finding:
    blame: str  # lan | isp | sdr | info
    severity: int  # 0..3
    title: str
    detail: str
    evidence: dict = field(default_factory=dict)
    tip: str | None = None


@dataclass
class SessionAnalysis:
    conn_id: str
    server: str
    relay: str
    relay_ip: str
    entry_pop: str
    ping: int
    front: int
    interior: int | None
    remote: int | None
    server_pop: str | None
    server_pop_confidence: str
    server_pop_candidates: list[str]
    ideal_ms: float | None
    ideal_entry: str | None
    steam_estimate: int | None
    backbone_typical: float | None
    switches: int
    primaries: list[str]


@dataclass
class Verdict:
    blame: str  # lan | isp | sdr | mixed | ok | unknown
    confidence: str
    headline: str
    summary: str
    scores: dict[str, int]
    findings: list[Finding]
    sessions: list[SessionAnalysis]
    recommendations: list[str]

    def to_dict(self) -> dict:
        return {
            "blame": self.blame,
            "confidence": self.confidence,
            "headline": self.headline,
            "summary": self.summary,
            "scores": self.scores,
            "findings": [asdict(f) for f in self.findings],
            "sessions": [asdict(s) for s in self.sessions],
            "recommendations": self.recommendations,
        }


def _segment_blame(segment: str | None) -> str:
    return "sdr" if segment == "valve" else ("lan" if segment == "lan" else "isp")


def _hop_desc(h: dict) -> str:
    seg = SEGMENT_NAMES.get(h.get("segment"), "?")
    asn = f"AS{h['asn']} {h.get('as_name') or ''}".strip() if h.get("asn") else "без ASN"
    return f"хоп {h['ttl']} {h.get('ip')} ({seg}, {asn})"


def _trace_for(data: CheckData, ip: str | None) -> TraceResult | None:
    for t in data.traces:
        if t.target == ip:
            return t
    return None


# --------------------------------------------------------------------------- LAN / ISP access


def _check_lan(data: CheckData, out: list[Finding]) -> None:
    gw = data.gateway
    if not gw or not gw.stats or not gw.stats.alive:
        return
    st = gw.stats
    ev = {"gateway": gw.ip, **st.to_dict()}
    where = f"локалки {gw.ip} (x.x.x.1)" if gw.ip.endswith(".1") else f"шлюза {gw.ip}"
    if st.loss_pct >= 1:
        out.append(Finding("lan", 3 if st.loss_pct >= 3 else 2, "Потери на локальном участке",
                           f"До {where} теряется {st.loss_pct:.1f}% пакетов ({st.received}/{st.sent}). "
                           "Участок находится до провайдера и сети Valve: проверьте кабель, порт коммутатора, "
                           "нагрузку на роутер.", ev))
    if (st.spread or 0) >= 15 or (st.jitter or 0) >= 4:
        sev = 3 if (st.spread or 0) >= 30 or (st.jitter or 0) >= 8 else 2
        title = "Высокий джиттер до роутера" if (st.jitter or 0) >= 4 else "Пинг до роутера скачет"
        out.append(Finding("lan", sev, title,
                           f"До {where}: мин {st.min:.1f} мс, p95 {st.p95:.1f} мс, джиттер {st.jitter:.1f} мс. "
                           "Джиттер на локальном участке виден в игре как рывки при нормальном среднем пинге. "
                           "Обычно это перегруженный роутер, bufferbloat (кто-то качает) или Wi-Fi.", ev))
    elif (st.median or 0) >= 5:
        out.append(Finding("lan", 1, "Высокий пинг до роутера",
                           f"Медиана до {where} — {st.median:.1f} мс; по кабелю должно быть < 1–2 мс.", ev))


def _check_anchors(data: CheckData, out: list[Finding]) -> None:
    alive = [s for s in data.anchors.values() if s.alive]
    if not alive:
        if data.anchors:
            gw_ok = bool(data.gateway and data.gateway.stats and data.gateway.stats.alive)
            out.append(Finding("isp" if gw_ok else "info", 2 if gw_ok else 0,
                               "Нет ответа от опорных узлов (1.1.1.1, 8.8.8.8…)",
                               "ICMP наружу не проходит вообще — либо интернет лежит, либо ICMP режется "
                               "файрволом локальной сети, провайдера или антивирусом. Метрики ниже могут быть неполными."))
        return
    loss = statistics.median(s.loss_pct for s in alive)
    spread = statistics.median(s.spread or 0 for s in alive)
    gw = data.gateway.stats if data.gateway and data.gateway.stats and data.gateway.stats.alive else None
    gw_loss = gw.loss_pct if gw else 0.0
    gw_spread = (gw.spread or 0.0) if gw else 0.0
    gw_unstable = gw_spread >= 15 or gw_loss >= 1 or ((gw.jitter or 0) if gw else 0) >= 4
    ev = {name: s.to_dict() for name, s in data.anchors.items()}
    anchor_trace = data.traces[0] if data.traces else None
    where = ""
    if anchor_trace and anchor_trace.loss_origin and anchor_trace.loss_origin.get("segment") != "lan":
        where = f" Потери начинаются на {_hop_desc(anchor_trace.loss_origin)}."
    if loss >= 1 and gw_loss < loss / 2:
        sev = 3 if loss >= 3 else 2
        note = ""
        if gw_unstable:
            sev = 1
            note = " Локальная сеть при этом тоже нестабильна — сначала устраните это и повторите проверку."
        out.append(Finding("isp", sev, "Потери у провайдера (до любых сайтов, не только Valve)",
                           f"До нейтральных узлов теряется {loss:.1f}% пакетов, а до роутера — {gw_loss:.1f}%.{where}{note}",
                           ev))
    if spread >= 12 and gw_spread < spread / 2:
        out.append(Finding("isp", 2 if spread >= 25 else 1, "Нестабильный канал провайдера",
                           f"До нейтральных узлов пинг выскакивает на {spread:.0f} мс выше минимума (p95−min), "
                           f"до роутера — на {gw_spread:.0f} мс. Канал перегружен или плохая линия.", ev))
    anchor_jitter = statistics.median([s.jitter or 0 for s in alive])
    gw_jitter = (gw.jitter or 0.0) if gw else 0.0
    if anchor_jitter >= 8 and gw_jitter < anchor_jitter / 2:
        out.append(Finding(
            "isp", 3 if anchor_jitter >= 15 else 2, "Высокий джиттер на канале провайдера",
            f"Джиттер до нейтральных узлов {anchor_jitter:.1f} мс, до роутера {gw_jitter:.1f} мс. "
            "Средний пинг при этом может выглядеть нормально: скачет интервал между пакетами.",
            ev,
        ))


# --------------------------------------------------------------------------- path to Valve


def _check_pops(data: CheckData, out: list[Finding]) -> None:
    alive = [p for p in data.pops if p.alive and p.deep]
    if not any(p.alive for p in data.pops):
        out.append(Finding("info", 0, "Релеи SDR не отвечают на ICMP",
                           "Ни один релей не ответил на ping. Valve или файрвол могут резать ICMP — "
                           "в этом случае опирайтесь на данные из console.log CS2 (см. README)."))
        return
    anchors_alive = [s for s in data.anchors.values() if s.alive]
    anchor_loss = statistics.median(s.loss_pct for s in anchors_alive) if anchors_alive else 0.0
    anchor_spread = statistics.median(s.spread or 0 for s in anchors_alive) if anchors_alive else 0.0

    near = sorted((p for p in alive if p.distance_km is not None), key=lambda p: p.distance_km)[:3]
    bad = [p for p in near if (p.excess_ms or 0) > 25]
    if near and len(bad) >= max(1, (len(near) + 1) // 2):
        worst = max(bad, key=lambda p: p.excess_ms)
        blame, where = "isp", ""
        t = _trace_for(data, worst.best_relay)
        if t and t.worst_jump:
            blame = _segment_blame(t.worst_jump["segment"])
            j = t.worst_jump
            where = f" Основной скачок +{j['delta_ms']:.0f} мс — {_hop_desc(j)}."
        rows = ", ".join(f"{p.code} {p.stats.min:.0f} мс (гео-норма ≈{p.reasonable_ms:.0f})" for p in bad)
        sev = 3 if worst.excess_ms > 50 else 2
        title = ("Задержка набегает внутри сети Valve" if blame == "sdr"
                 else "Кривой маршрут от провайдера до ближайших серверов Valve")
        out.append(Finding(blame, sev, title,
                           f"Ближайшие POP'ы отвечают намного медленнее, чем позволяет расстояние: {rows}.{where}",
                           {p.code: p.to_dict() for p in bad}))

    top = sorted(alive, key=lambda p: p.stats.median)[:3]
    lossy = [p for p in top if p.stats.loss_pct >= 1]
    if lossy and anchor_loss < 0.5:
        worst = max(lossy, key=lambda p: p.stats.loss_pct)
        blame, where = "isp", " Где именно начинаются потери — по трассировке не видно."
        t = _trace_for(data, worst.best_relay)
        if t and t.loss_origin:
            blame = _segment_blame(t.loss_origin["segment"])
            where = f" Потери начинаются на {_hop_desc(t.loss_origin)} и сохраняются до конца."
        rows = ", ".join(f"{p.code} {p.stats.loss_pct:.1f}%" for p in lossy)
        out.append(Finding(blame, 3 if worst.stats.loss_pct >= 3 else 2,
                           "Потери только на пути к Valve",
                           f"До нейтральных узлов потерь нет ({anchor_loss:.1f}%), а до релеев SDR есть: {rows}.{where}",
                           {p.code: p.stats.to_dict() for p in lossy}))

    shaky = [p for p in top if (p.stats.spread or 0) >= 20]
    if shaky and anchor_spread < 10:
        worst = max(shaky, key=lambda p: p.stats.spread)
        t = _trace_for(data, worst.best_relay)
        blame = _segment_blame(t.worst_jump["segment"]) if t and t.worst_jump else "isp"
        rows = ", ".join(f"{p.code} p95−min {p.stats.spread:.0f} мс" for p in shaky)
        out.append(Finding(blame, 2, "Пинг до релеев Valve скачет, а до остального интернета — нет",
                           f"{rows}; до нейтральных узлов {anchor_spread:.0f} мс.",
                           {p.code: p.stats.to_dict() for p in shaky}))

    pop_jitter = statistics.median([p.stats.jitter or 0 for p in top])
    anchor_jitter = statistics.median([s.jitter or 0 for s in anchors_alive]) if anchors_alive else 0.0
    if pop_jitter >= 8 and anchor_jitter < 4:
        rows = ", ".join(f"{p.code} {p.stats.jitter:.1f} мс" for p in top if p.stats.jitter is not None)
        out.append(Finding(
            "isp", 3 if pop_jitter >= 15 else 2, "Высокий джиттер на пути к Valve",
            f"Джиттер до ближайших релеев {pop_jitter:.1f} мс ({rows}), до нейтральных узлов {anchor_jitter:.1f} мс. "
            "Игровой пинг будет дёргаться, даже если медиана выглядит приемлемо.",
            {p.code: p.stats.to_dict() for p in top},
        ))


# --------------------------------------------------------------------------- Steam's own view


def _check_udp_vs_icmp(data: CheckData, out: list[Finding]) -> None:
    steam = data.steam
    if not steam or not steam.has_ping_data:
        return
    compared, worse = [], []
    for p in data.pops:
        if p.alive and p.steam_direct is not None:
            compared.append(p)
            diff = p.steam_direct - p.stats.min
            if diff > max(15, 0.3 * p.stats.min):
                worse.append((p, diff))
    if len(compared) < 3 or len(worse) < 2 or len(worse) < len(compared) / 2:
        return
    old = data.steam_log_age_s is not None and data.steam_log_age_s > 6 * 3600
    rows = ", ".join(f"{p.code}: Steam {p.steam_direct} / ICMP {p.stats.min:.0f} мс" for p, _ in worse[:6])
    out.append(Finding("isp", 2 if old else 3, "UDP до релеев Valve идёт хуже, чем ICMP",
                       "Steam меряет пинг до релеев своими UDP-пакетами, и он заметно выше, чем ping до тех же релеев: "
                       f"{rows}. Это похоже на шейпинг/DPI игрового UDP у провайдера (или на ТСПУ)."
                       + (" Лог CS2 старше 6 часов — сравнение менее надёжно, запустите поиск матча заново." if old else ""),
                       {p.code: {"steam_udp": p.steam_direct, "icmp_min": round(p.stats.min, 1)} for p, _ in worse},
                       tip="Сначала отключите на роутере QoS, IPS и «игровое ускорение» и повторите проверку. Если отклонение "
                           "сохранится — запросите у провайдера вывод UDP 27015–27200 до AS32590 (Valve) из-под шейпинга или DPI."))


def _check_steam_routes(data: CheckData, out: list[Finding]) -> None:
    steam = data.steam
    if not steam or not steam.routes:
        return
    ranked = sorted(steam.routes.values(), key=lambda r: r.total)[:6]
    detours = [r for r in ranked if r.via and r.direct is not None and r.direct - r.total >= 20]
    if detours:
        rows = ", ".join(f"{r.pop}: напрямую {r.direct} мс, через {r.via} {r.total} мс" for r in detours)
        out.append(Finding("isp", 1, "Прямой путь провайдера до части POP'ов хуже, чем обход через SDR",
                           f"{rows}. SDR тут как раз спасает: ваш провайдер плохо связан с этими площадками Valve.",
                           {r.pop: asdict(r) for r in detours}))
    for issue in steam.status_issues[-3:]:
        out.append(Finding("info", 0, "Steam сообщал о проблемах с сетью релеев", issue))


def infer_server_pop(sess: Session, cfg: SdrConfig) -> tuple[str | None, list[str], float | None]:
    """Find the POP whose backbone distances from each entry relay best explain
    the interior/back latencies Steam logged for this session.

    Congestion only ever adds latency, so a candidate that would require some
    route to be *faster* than Valve's typical backbone ping is penalised hard,
    while routes slower than typical are allowed (that is what we hunt for).
    Returns (best, ties, fit error of the best-matching route in ms).
    """
    sels = [s for s in sess.selections if s.interior is not None or s.back is not None]
    if not sels:
        return None, [], None
    remote = sess.primary.remote if sess.primary and sess.primary.remote is not None else 0
    scored: list[tuple[float, float, str]] = []
    for q in cfg.pops:
        diffs = []
        for s in sels:
            d = cfg.backbone_ms(s.pop, q)
            if d is None:
                break
            observed = s.interior if s.interior is not None else s.back - remote
            diffs.append(observed - d)
        else:
            violation = sum(max(0.0, -x - 3) for x in diffs)
            fit = min(abs(x) for x in diffs)
            scored.append((violation * 3 + fit, fit, q))
    if not scored:
        return None, [], None
    scored.sort()
    best_score, best_fit, best = scored[0]
    ties = [q for sc, _, q in scored if sc <= best_score + 1.0]
    return best, ties, best_score


def _front_for(data: CheckData, code: str) -> float | None:
    p = data.pop(code)
    if p and p.steam_direct is not None:
        return float(p.steam_direct)
    if data.steam:
        d = data.steam.direct_ms(code)
        if d is not None:
            return float(d)
    if p and p.alive:
        return p.stats.median
    return None


def ideal_route(data: CheckData, cfg: SdrConfig, server_pop: str) -> tuple[float | None, str | None]:
    best, entry = None, None
    codes = {p.code for p in data.pops}
    if data.steam:
        codes |= set(data.steam.direct) | {r.pop for r in data.steam.routes.values()}
    for code in codes:
        front = _front_for(data, code)
        back = cfg.backbone_ms(code, server_pop)
        if front is None or back is None:
            continue
        total = front + back
        if best is None or total < best:
            best, entry = total, code
    return best, entry


def _check_sessions(data: CheckData, cfg: SdrConfig, out: list[Finding]) -> list[SessionAnalysis]:
    steam = data.steam
    if not steam:
        return []
    result = []
    for sess in steam.sessions:
        p = sess.primary
        if not p:
            continue
        if data.options.server_pop:
            server, cands, conf = cfg.resolve(data.options.server_pop), [cfg.resolve(data.options.server_pop)], "указан вручную"
        else:
            server, cands, err = infer_server_pop(sess, cfg)
            elsewhere = [c for c in cands if (cfg.backbone_ms(server, c) or 99) > 3]
            conf = "высокая" if err is not None and err <= 4 and not elsewhere else "низкая"
        ideal, ideal_entry = ideal_route(data, cfg, server) if server else (None, None)
        if ideal is not None:
            ideal += p.remote or 0
        est = steam.routes.get(server).total if server and server in steam.routes else None
        typical = cfg.backbone_ms(p.pop, server) if server else None
        sa = SessionAnalysis(
            conn_id=sess.conn_id, server=sess.server, relay=p.relay, relay_ip=p.ip, entry_pop=p.pop, ping=p.ping,
            front=p.front, interior=p.interior, remote=p.remote, server_pop=server, server_pop_confidence=conf,
            server_pop_candidates=cands[:4], ideal_ms=ideal, ideal_entry=ideal_entry, steam_estimate=est,
            backbone_typical=typical, switches=sess.primary_switches, primaries=[s.relay for s in sess.primaries],
        )
        result.append(sa)
        tag = f"матч #{sess.conn_id}"
        ev = asdict(sa)

        if ideal is not None and p.ping > ideal + max(15, 0.25 * ideal):
            out.append(Finding("sdr", 3, f"SDR повёл трафик неоптимальным маршрутом ({tag})",
                               f"Выбран вход {p.relay}: {p.ping} мс = {p.front} (вы→релей) + {p.interior} (сеть Valve) + "
                               f"{p.remote} (до сервера). Сервер, судя по задержкам, в {server}. Через вход {ideal_entry} "
                               f"было бы ≈{ideal:.0f} мс — на {p.ping - ideal:.0f} мс быстрее.", ev,
                               tip=f"Обход: запретить в Windows Firewall исходящий UDP на релеи POP «{p.pop}» "
                                   f"(например {p.ip}), тогда SDR возьмёт вход {ideal_entry}. Список IP — `sdr-analyse pops --ips`."))
        if typical is not None and p.interior is not None and p.interior - typical > max(12, 0.3 * typical):
            out.append(Finding("sdr", 2, f"Внутренний участок сети Valve медленнее обычного ({tag})",
                               f"{p.pop}→{server}: {p.interior} мс, а по данным самой Valve (typical_pings) — "
                               f"≈{typical:.0f} мс. Это их магистраль/перегрузка, не провайдер.", ev))
        direct = _front_for(data, p.pop)
        if direct is not None and p.front - direct > max(15, 0.3 * direct):
            out.append(Finding("isp", 2, f"Во время матча путь до релея стал хуже ({tag})",
                               f"До {p.relay} в матче {p.front} мс, а при замере перед поиском — {direct:.0f} мс. "
                               "Участок «вы → релей» — зона провайдера: похоже на перегрузку канала в момент игры.", ev))
        if sess.primary_switches >= 2:
            out.append(Finding("sdr", 2, f"SDR переключал релей {sess.primary_switches} раз за матч ({tag})",
                               "Каждое переключение — фриз/скачок пинга. Цепочка: " + " → ".join(sa.primaries[:8]), ev))
        if steam.best_dc_ping is not None and est is not None and est > steam.best_dc_ping + 35:
            out.append(Finding("sdr", 2, f"Матчмейкинг отправил на дальний сервер ({tag})",
                               f"Лучший дата-центр для вас ≈{steam.best_dc_ping} мс, а сервер матча в {server} "
                               f"(≈{est} мс по оценке самого Steam). Это решение Valve, а не провайдера.", ev))
        lost = [e for e in sess.events if "Lost" in e or "problem" in e or "imed out" in e]
        if len(lost) >= 3:
            out.append(Finding("info", 1, f"Обрывы сессий с релеями ({tag})", "; ".join(lost[-4:])))
    return result


def _check_game_ping(data: CheckData, cfg: SdrConfig, out: list[Finding]) -> None:
    g, s = data.options.game_ping, data.options.server_pop
    if g is None or not s:
        return
    ideal, entry = ideal_route(data, cfg, cfg.resolve(s))
    if ideal is None:
        out.append(Finding("info", 0, "Не удалось оценить идеальный пинг до сервера",
                           f"Нет данных о пинге до POP'ов рядом с {s}."))
        return
    front = _front_for(data, entry)
    p = data.pop(entry)
    if g > ideal + max(15, 0.25 * ideal):
        out.append(Finding("sdr", 3, "Пинг в игре выше, чем позволяет ваш канал",
                           f"В игре {g} мс, а лучший возможный путь до {s}: вход {entry} ({front:.0f} мс) + магистраль Valve "
                           f"= ≈{ideal:.0f} мс. Лишние {g - ideal:.0f} мс добавляет маршрут SDR или сам сервер.",
                           {"game_ping": g, "ideal": round(ideal, 1), "entry": entry}))
    elif p and p.excess_ms is not None and p.excess_ms > 25:
        out.append(Finding("isp", 2, "Пинг в игре соответствует каналу — канал и есть проблема",
                           f"В игре {g} мс ≈ лучший путь {ideal:.0f} мс, но уже до входа {entry} {p.stats.min:.0f} мс "
                           f"при гео-норме ≈{p.reasonable_ms:.0f} мс для координат этого IP.", {"game_ping": g, "ideal": round(ideal, 1)}))


# --------------------------------------------------------------------------- verdict

_HEADLINES = {
    "lan": "Отклонение на локальном участке, до роутера",
    "isp": "Отклонение на канале провайдера: путь до Valve хуже ожидаемого",
    "sdr": "Отклонение в Steam Datagram Relay: маршрут внутри сети Valve отличается от типичного",
    "mixed": "Отклонения зафиксированы на нескольких участках",
    "ok": "Показатели в пределах нормы",
    "unknown": "Недостаточно данных для заключения",
}

_RECOMMENDATIONS = {
    "lan": [
        "Проверьте кабели и порты коммутатора на этом ПК; сравните с соседним ПК.",
        "Посмотрите загрузку CPU роутера и не забит ли канал загрузками/обновлениями (bufferbloat). Включите SQM/QoS.",
        "Если ПК по Wi-Fi — переведите на кабель.",
        "Поминутные потери до x.x.x.1: `sdr-analyse monitor --lan-only`. С роутера то же пишет скрипт `sdr-analyse mikrotik`.",
    ],
    "isp": [
        "Отправьте провайдеру HTML-отчёт: в нём видно, на каком хопе и в какой сети начинаются задержки/потери.",
        "Попросите проверить маршрут до AS32590 (Valve) и пиринг (DE-CIX/Netnod/MSK-IX), а также нет ли шейпинга UDP 27015–27200.",
        "Запустите `sdr-analyse monitor` на вечер: если проблема по часам совпадает с пиковой нагрузкой — это перегруз канала провайдера.",
        "Если есть второй провайдер — прогоните проверку через него и сравните отчёты.",
        "Поставьте на микротик скрипт из `sdr-analyse mikrotik`: потери до шлюза провайдера раз в минуту, уже без Wi-Fi и ПК.",
    ],
    "sdr": [
        "Соберите console.log (с -condebug) с плохого матча и отправьте Valve — именно эти строки они просят в треде про регионы CS2.",
        "Временный обход: заблокировать в Windows Firewall IP «плохого» входного релея (см. отчёт), чтобы SDR выбрал другой.",
        "В настройках CS2 ограничьте максимальный пинг матчмейкинга, чтобы не кидало на дальние сервера.",
    ],
    "ok": [
        "Если в игре всё равно лагает — запустите `sdr-analyse monitor` на время игры: проблема может быть плавающей.",
        "Включите -condebug в CS2 и после плохого матча запустите проверку снова — так будет видно маршрут SDR.",
    ],
}


def diagnose(data: CheckData, cfg: SdrConfig) -> Verdict:
    findings: list[Finding] = []
    _check_lan(data, findings)
    _check_anchors(data, findings)
    _check_pops(data, findings)
    _check_udp_vs_icmp(data, findings)
    _check_steam_routes(data, findings)
    sessions = _check_sessions(data, cfg, findings)
    _check_game_ping(data, cfg, findings)

    if not data.steam or not data.steam.has_ping_data:
        findings.append(Finding("info", 0, "Нет данных из CS2 — видна только половина картины",
                                "Без console.log видно путь до релеев (зона провайдера), но не маршрут внутри SDR. "
                                "Добавьте CS2 параметр запуска -condebug, откройте консоль, запустите поиск матча "
                                "и после «Ping measurement completed» повторите проверку (лучше — после плохого матча)."))

    scores = {"lan": 0, "isp": 0, "sdr": 0}
    for f in findings:
        if f.blame in scores:
            scores[f.blame] += f.severity
    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    (top, top_score), (_, second) = ranked[0], ranked[1]

    measured = any(p.alive for p in data.pops) or any(s.alive for s in data.anchors.values())
    if not measured and not (data.steam and data.steam.has_ping_data):
        top_score = 0
    if top_score == 0:
        blame = "ok" if measured or (data.steam and data.steam.has_ping_data) else "unknown"
        confidence = "средняя" if blame == "ok" else "—"
    elif second >= top_score * 0.75 and second >= 2:
        blame, confidence = "mixed", "средняя"
    else:
        blame = top
        confidence = "высокая" if top_score >= 3 and top_score >= 2 * max(second, 1) else "средняя"
    if blame not in ("ok", "unknown") and not (data.steam and data.steam.has_ping_data) and top == "isp":
        confidence = "средняя" if confidence == "высокая" else confidence

    findings.sort(key=lambda f: (-f.severity, f.blame))
    main = [f for f in findings if f.severity >= 2 and f.blame in ("lan", "isp", "sdr")]
    if blame == "mixed":
        parts = [f"{BLAME_NAMES[k]}: {v} балл." for k, v in ranked if v]
        summary = "Нашлись проблемы на нескольких участках. " + " ".join(parts)
    elif main:
        summary = " ".join(f.title + "." for f in main[:3])
    elif blame == "ok":
        summary = "Потерь и скачков нет, задержки до POP'ов Valve соответствуют расстоянию."
    else:
        summary = ("Ни один узел не ответил на ICMP — проверьте, что есть интернет и ping не режет файрвол. "
                   "Без ICMP можно разобрать только лог CS2: `sdr-analyse log`.")

    recs: list[str] = list(dict.fromkeys(f.tip for f in findings if f.tip and f.severity >= 2))
    if blame == "mixed":
        for k, _ in ranked:
            if scores[k]:
                recs += _RECOMMENDATIONS[k][:2]
    else:
        recs += _RECOMMENDATIONS.get(blame, [])

    return Verdict(blame, confidence, _HEADLINES[blame], summary, scores, findings, sessions, recs)

