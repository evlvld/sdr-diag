from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.table import Table

from sdrdoctor import __version__
from sdrdoctor.asn import NullResolver, RipeStatResolver
from sdrdoctor.checker import DEFAULT_ANCHORS, CheckOptions, run_check
from sdrdoctor.config import is_china_pop, load_config
from sdrdoctor.diagnose import diagnose
from sdrdoctor.geo import ClientInfo, lookup_client, parse_location
from sdrdoctor.icmp import HEAVY_PAYLOAD, clamp_payload, get_pinger, probe_many, resolve_host
from sdrdoctor.report import render_console, save_reports
from sdrdoctor.steamlog import SteamLog, find_console_logs, parse_console_log, read_console_log

console = Console()


def _anchors(values: list[str] | None) -> dict[str, str]:
    if not values:
        return dict(DEFAULT_ANCHORS)
    out = {}
    for v in values:
        name, _, host = v.partition("=")
        host = host or name
        out[name if host != name else host] = resolve_host(host)
    return out


def _ask_payload(args) -> None:
    """Спросить 1/2 в консоли, если размер ещё не задан флагом."""
    if args.heavy or args.size != 32 or not sys.stdin.isatty():
        return
    console.print("Размер ICMP-пакетов:")
    console.print("  [bold]1[/] — тяжёлые, 1400 байт (потери на загруженном канале видны сразу)")
    console.print("  [bold]2[/] — обычные, 32 байта")
    while True:
        answer = console.input("Выбор (1 или 2) [2]: ").strip()
        if answer in ("", "2"):
            return
        if answer == "1":
            args.heavy = True
            return
        console.print("Введите 1 или 2.")


def _load_steam(args) -> tuple[SteamLog | None, float | None]:
    if getattr(args, "no_console_log", False):
        console.print("Логи CS2: нет — этап пропущен.")
        return None, None
    path = args.console_log
    if not path:
        try:
            found = find_console_logs()
        except OSError:
            found = []
        if not found:
            console.print("Логи CS2: нет — этап разбора console.log пропущен.")
            return None, None
        path = str(found[0])
    log_path = Path(path)
    if not log_path.is_file():
        console.print(f"Логи CS2: нет ({path}) — этап пропущен.")
        return None, None
    try:
        log = read_console_log(log_path)
        age = time.time() - log_path.stat().st_mtime
    except OSError:
        console.print(f"Логи CS2: нет ({path}) — этап пропущен.")
        return None, None
    console.print(f"Логи CS2: есть — {path}")
    if not log.has_ping_data and not log.sessions:
        console.print("В логе нет строк SteamNetSockets. Откройте консоль CS2 и начните поиск матча.")
    return log, age


def _client(args) -> ClientInfo | None:
    client = None if args.offline else lookup_client()
    if args.location:
        lat, lon = parse_location(args.location)
        client = client or ClientInfo(source="--location")
        client.lat, client.lon = lat, lon
        client.city = client.city if client.source != "--location" else "задано вручную"
    return client


def _options(args) -> CheckOptions:
    return CheckOptions(
        samples=args.samples,
        interval=args.interval,
        timeout=args.timeout,
        payload_size=clamp_payload(HEAVY_PAYLOAD if getattr(args, "heavy", False) else args.size),
        deep_pops=args.top,
        force_pops=[p.strip() for p in (args.pops or "").split(",") if p.strip()],
        anchors=_anchors(args.anchor),
        traces=not args.no_trace,
        server_pop=args.server_pop,
        game_ping=args.game_ping,
    )


def _eta(seconds: float | None) -> str:
    if seconds is None:
        return "оценка времени…"
    seconds = max(0, int(seconds + 0.5))
    if seconds < 60:
        return f"осталось ~{seconds} с"
    minutes, rest = divmod(seconds, 60)
    return f"осталось ~{minutes} мин {rest:02d} с"


def _run_check_progress(run) -> object:
    from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn

    with Progress(
        TextColumn("{task.description}"),
        BarColumn(bar_width=28),
        TextColumn("{task.percentage:>5.0f}%"),
        TextColumn("{task.fields[eta]}"),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    ) as progress:
        task_id = progress.add_task("Подготовка", total=100, eta="оценка времени…")

        def on_progress(message: str, percent: float, eta: float | None) -> None:
            progress.update(task_id, description=message[:64], completed=percent, eta=_eta(eta))

        return run(on_progress)


def _finish(data, verdict, cfg, args) -> int:
    render_console(data, verdict, console, show_traces=not args.brief)
    if not args.no_save:
        jp, hp = save_reports(data, verdict, Path(args.out_dir))
        console.print(f"Отчёт сохранён: [bold]{hp}[/] (для провайдера/Valve) и {jp}")
    return 0


def cmd_check(args) -> int:
    cfg = load_config(offline=args.offline)
    pinger = get_pinger()
    steam, age = _load_steam(args)
    client = _client(args)
    resolver = NullResolver() if args.offline else RipeStatResolver()
    _ask_payload(args)

    def go(on_progress):
        return run_check(pinger, cfg, _options(args), resolver, client, steam, age, on_progress=on_progress)

    data = _run_check_progress(go)
    verdict = diagnose(data, cfg)
    return _finish(data, verdict, cfg, args)


def cmd_demo(args) -> int:
    from sdrdoctor.sim import CLIENT, SCENARIOS, SimAsnResolver, SimNet, SimPinger, console_log

    cfg = load_config(offline=True)
    net = SimNet(cfg, args.scenario)
    steam = parse_console_log(console_log(net), f"(симуляция: {SCENARIOS[args.scenario]})")
    args.interval = 0.0
    opts = _options(args)

    def go(on_progress):
        return run_check(SimPinger(net), cfg, opts, SimAsnResolver(net), CLIENT, steam, 60.0, on_progress=on_progress)

    data = _run_check_progress(go)
    verdict = diagnose(data, cfg)
    console.print(f"[bold cyan]ДЕМО[/] — сценарий «{args.scenario}»: {SCENARIOS[args.scenario]}. Сеть смоделирована.")
    return _finish(data, verdict, cfg, args)


def cmd_pops(args) -> int:
    cfg = load_config(offline=args.offline)
    pinger = get_pinger()
    first = {p.code: p.relays[0].ip for p in cfg.relay_pops() if not is_china_pop(p.desc)}
    with console.status("Пингую по одному релею в каждом POP…"):
        st = probe_many(
            pinger, list(first.values()), args.samples, args.interval, args.timeout,
            payload_size=clamp_payload(HEAVY_PAYLOAD if args.heavy else args.size),
        )
    t = Table(title=f"POP'ы SDR (rev {cfg.revision}, {cfg.source})", title_justify="left")
    for col in ("POP", "Где", "релеев", "медиана", "потери", "IP релеев" if args.ips else "заметка"):
        t.add_column(col)
    rows = sorted((p for p in cfg.relay_pops() if p.code in first),
                  key=lambda p: (not st[first[p.code]].alive, st[first[p.code]].median or 0))
    for p in rows:
        s = st[first[p.code]]
        last = " ".join(r.ip for r in p.relays) if args.ips else (p.geo_note or "")
        t.add_row(p.code, p.desc, str(len(p.relays)), f"{s.median:.1f}" if s.alive else "—",
                  f"{s.loss_pct:.0f}%", last)
    console.print(t)
    return 0


def cmd_log(args) -> int:
    path = args.path or (str(find_console_logs()[0]) if find_console_logs() else None)
    if not path:
        console.print("[red]console.log не найден.[/] Добавьте CS2 параметр запуска -condebug и укажите путь.")
        return 2
    log = read_console_log(path)
    console.print(f"[bold]{path}[/]: замеров пинга {log.measurements}, лучший DC {log.best_dc_ping} мс, "
                  f"{log.measure_summary or ''}")
    t = Table(title="Маршруты SDR до POP'ов (как их видит Steam)", title_justify="left")
    for col in ("POP", "итого", "через", "вы→релей", "дальше", "напрямую"):
        t.add_column(col)
    for r in sorted(log.routes.values(), key=lambda r: r.total)[: args.limit]:
        t.add_row(r.pop, str(r.total), r.via or "напрямую", str(r.front or ""), str(r.back or ""),
                  str(r.direct if r.direct is not None else log.direct_ms(r.pop) or ""))
    console.print(t)
    for s in log.sessions:
        console.print(f"[bold]Сессия #{s.conn_id}[/] {s.server}: смен основного релея {s.primary_switches}")
        for sel in s.selections:
            parts = (f"{sel.front}+{sel.interior}+{sel.remote}" if sel.interior is not None
                     else f"{sel.front}+{sel.back}")
            console.print(f"  {sel.role:<10} {sel.relay:<10} {sel.ip}:{sel.port}  {sel.ping} мс = {parts}")
        for e in s.events[-5:]:
            console.print(f"  [grey62]{e}[/]")
    return 0


def cmd_monitor(args) -> int:
    from sdrdoctor.monitor import MonitorTargets, pick_targets, run_monitor

    cfg = load_config(offline=args.offline)
    pinger = get_pinger()
    pops = [p.strip() for p in (args.pops or "").split(",") if p.strip()] or None
    with console.status("Выбираю цели…"):
        targets = pick_targets(pinger, cfg, _anchors(args.anchor), pops, args.top, args.timeout)
    if args.lan_only:
        targets = MonitorTargets(targets.gateway, {}, {})
    out = Path(args.out or Path(args.out_dir) / f"monitor-{time.strftime('%Y%m%d-%H%M')}.jsonl")
    log = args.console_log
    if not log and not args.no_console_log:
        found = find_console_logs()
        log = str(found[0]) if found else None
    try:
        run_monitor(pinger, targets, out, console, args.every, args.samples, args.interval, args.timeout,
                    args.duration * 60 if args.duration else None, log,
                    clamp_payload(HEAVY_PAYLOAD if args.heavy else args.size))
    except KeyboardInterrupt:
        console.print(f"\nОстановлено. Анализ: [bold]sdr-analyse analyze {out}[/]")
    return 0


def cmd_analyze(args) -> int:
    from sdrdoctor.monitor import analyze_file

    analyze_file(Path(args.file), console)
    return 0


def cmd_mikrotik(args) -> int:
    from sdrdoctor.mikrotik import render_rsc
    from sdrdoctor.monitor import pick_targets

    relays: list[tuple[str, str]] = []
    if not args.offline:
        cfg = load_config(offline=False)
        pinger = get_pinger()
        pops = [p.strip() for p in (args.pops or "").split(",") if p.strip()] or None
        with console.status("Выбираю ближайшие релеи…"):
            targets = pick_targets(pinger, cfg, _anchors(args.anchor), pops, args.top, args.timeout)
        relays = list(targets.pops.items())
        if targets.gateway:
            console.print(f"С этого ПК локалка — [bold]{targets.gateway}[/]. "
                          "На микротике x.x.x.1 обычно он сам, тогда скрипт меряет шлюз провайдера.")
    else:
        console.print("Без сети: в скрипте только шлюз, локалка и опорные узлы, без IP релеев.")
    out = Path(args.out or Path(args.out_dir) / "sdr-loss.rsc")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_rsc(relays), encoding="utf-8")
    console.print(f"Скрипт MikroTik: [bold]{out}[/]")
    console.print("На роутере залить файл в Files и выполнить [bold]/import file-name=sdr-loss.rsc[/]. "
                  "Дальше раз в минуту строка в лог и файл sdr-loss.log.")
    return 0


def _common(p: argparse.ArgumentParser, samples: int = 60) -> None:
    p.add_argument("--samples", type=int, default=samples, help=f"пакетов на цель (по умолчанию {samples})")
    p.add_argument("--interval", type=float, default=0.5, help="интервал между пакетами, с")
    p.add_argument("--size", type=int, default=32, help="размер ICMP-данных, байт (8–1472, по умолчанию 32)")
    p.add_argument("--heavy", action="store_true",
                   help=f"тяжелые пакеты {HEAVY_PAYLOAD} байт: потери на загруженном канале видны сразу")
    p.add_argument("--timeout", type=float, default=1.0, help="таймаут ответа, с")
    p.add_argument("--offline", action="store_true", help="не ходить в интернет за конфигом/ASN/геолокацией")
    p.add_argument("--anchor", action="append", metavar="ИМЯ=ХОСТ", help="свой опорный узел (можно несколько раз)")
    p.add_argument("--out-dir", default="reports", help="куда сохранять отчёты")


def _check_args(p: argparse.ArgumentParser) -> None:
    _common(p)
    p.add_argument("--console-log", metavar="PATH", help="путь к console.log CS2 (по умолчанию ищется сам)")
    p.add_argument("--no-console-log", action="store_true", help="не читать лог CS2")
    p.add_argument("--server-pop", metavar="КОД", help="POP сервера матча (sto, waw, fra…), если знаете")
    p.add_argument("--game-ping", type=int, metavar="МС", help="пинг, который показывала игра")
    p.add_argument("--location", metavar="ШИР,ДОЛ", help="координаты точки замера, если геолокация по IP неверна")
    p.add_argument("--pops", metavar="a,b", help="обязательно подробно проверить эти POP'ы")
    p.add_argument("--top", type=int, default=6, help="сколько ближайших POP'ов мерить подробно")
    p.add_argument("--no-trace", action="store_true", help="без трассировок (быстрее, но без локализации)")
    p.add_argument("--brief", action="store_true", help="не печатать трассировки в консоль")
    p.add_argument("--no-save", action="store_true", help="не сохранять HTML/JSON")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="sdr-analyse",
        description="Диагностика пинга CS2: локальная сеть, провайдер или Steam Datagram Relay.",
    )
    ap.add_argument("--version", action="version", version=f"sdr-analyse {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("check", help="полная диагностика (по умолчанию)")
    _check_args(p)
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("demo", help="показать работу на смоделированной сети")
    _check_args(p)
    p.add_argument("--scenario", choices=["ok", "lan", "isp", "dpi", "sdr"], default="sdr")
    p.set_defaults(fn=cmd_demo)

    p = sub.add_parser("pops", help="список POP'ов SDR и быстрый пинг до них")
    _common(p, samples=5)
    p.add_argument("--ips", action="store_true", help="показать IP всех релеев")
    p.set_defaults(fn=cmd_pops)

    p = sub.add_parser("log", help="разобрать console.log CS2: маршруты SDR и выбранные релеи")
    p.add_argument("path", nargs="?")
    p.add_argument("--limit", type=int, default=25)
    p.set_defaults(fn=cmd_log)

    p = sub.add_parser("monitor", help="долгий мониторинг в JSONL (запускайте на вечер)")
    _common(p, samples=40)
    p.add_argument("--every", type=float, default=60, help="период замеров, с; потери до локалки считаются за эту минуту")
    p.add_argument("--lan-only", action="store_true", help="только потери до локалки (ping x.x.x.1), раз в минуту")
    p.add_argument("--duration", type=float, help="сколько минут мониторить (по умолчанию — пока не остановят)")
    p.add_argument("--pops", metavar="a,b", help="какие POP'ы мониторить (по умолчанию 4 ближайших)")
    p.add_argument("--top", type=int, default=4)
    p.add_argument("--out", help="файл JSONL")
    p.add_argument("--console-log", metavar="PATH")
    p.add_argument("--no-console-log", action="store_true")
    p.set_defaults(fn=cmd_monitor)

    p = sub.add_parser("analyze", help="разбор файла мониторинга по часам и по минутам локалки")
    p.add_argument("file")
    p.set_defaults(fn=cmd_analyze)

    p = sub.add_parser("mikrotik", help="скрипт RouterOS: те же поминутные потери с микротика")
    _common(p, samples=3)
    p.add_argument("--pops", metavar="a,b", help="какие POP'ы прописать в скрипт (по умолчанию ближайшие)")
    p.add_argument("--top", type=int, default=4)
    p.add_argument("--out", help="куда записать .rsc (по умолчанию reports/sdr-loss.rsc)")
    p.set_defaults(fn=cmd_mikrotik)
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    double_clicked = os.name == "nt" and not argv and getattr(sys, "frozen", False)
    if os.name == "nt":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass
    parser = build_parser()
    if not argv or argv[0].startswith("-") and argv[0] not in ("-h", "--help", "--version"):
        argv = ["check", *argv]
    args = parser.parse_args(argv)
    try:
        code = args.fn(args)
    except RuntimeError as e:
        console.print(f"[red]{e}[/]")
        code = 1
    except KeyboardInterrupt:
        code = 130
    if double_clicked:
        input("\nНажмите Enter, чтобы закрыть окно…")
    return code
