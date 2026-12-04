import json
import time

import pytest

from sdrdoctor.checker import CheckOptions, run_check
from sdrdoctor.config import load_config
from sdrdoctor.diagnose import diagnose
from sdrdoctor.monitor import classify_records
from sdrdoctor.report import render_html, to_json
from sdrdoctor.sim import CLIENT, SimAsnResolver, SimNet, SimPinger, console_log
from sdrdoctor.steamlog import parse_console_log

CFG = load_config(offline=True)


def _run(scenario, with_log=True, **opts):
    net = SimNet(CFG, scenario)
    steam = parse_console_log(console_log(net)) if with_log else None
    data = run_check(SimPinger(net), CFG, CheckOptions(interval=0, **opts), SimAsnResolver(net), CLIENT, steam, 60)
    return data, diagnose(data, CFG)


@pytest.mark.parametrize("scenario,blame", [("ok", "ok"), ("lan", "lan"), ("isp", "isp"), ("dpi", "isp"),
                                            ("sdr", "sdr")])
def test_scenarios(scenario, blame):
    for _ in range(3):  # the simulation is random; the verdict must be stable
        _, v = _run(scenario)
        assert v.blame == blame, [(f.blame, f.severity, f.title) for f in v.findings]


def test_isp_route_localised_to_transit_hop():
    data, v = _run("isp")
    f = next(f for f in v.findings if "маршрут" in f.title.lower())
    assert "185.1.0.1" in f.detail and "SlowTransit" in f.detail


def test_sdr_session_analysis():
    _, v = _run("sdr")
    s = v.sessions[0]
    assert s.entry_pop == "fra" and s.server_pop in ("sto", "sto2")
    assert s.ideal_ms < s.ping - 30
    assert s.switches == 3
    assert any("Firewall" in r for r in v.recommendations)


def test_without_console_log_isp_still_detected():
    _, v = _run("isp", with_log=False)
    assert v.blame == "isp"
    assert any("Нет данных из CS2" in f.title for f in v.findings)


def test_game_ping_vs_ideal():
    _, v = _run("ok", with_log=False, server_pop="sto", game_ping=95)
    assert v.blame == "sdr"


def test_china_pops_are_measured_but_hidden_from_the_table():
    from sdrdoctor.report import _pops_for_table

    data, _ = _run("ok")
    measured = [p for p in data.pops if p.stats and p.stats.sent and "(china)" in p.desc.lower()]
    assert measured
    assert not any("(china)" in p.desc.lower() for p in _pops_for_table(data, limit=24))


def test_reports_render():
    data, v = _run("sdr")
    html = render_html(data, v)
    assert "<html" in html and "Steam Datagram Relay" in html
    assert "Локалка" in html and "релеи" in html and "class='cards'" in html
    assert data.gateway and data.gateway.ip == "192.168.0.1"
    json.dumps(to_json(data, v), ensure_ascii=False)


def _rec(ts, gw, anchor, pop, pop_loss=0.0):
    def st(m, loss=0.0):
        return {"target": "x", "sent": 20, "received": 20, "loss_pct": loss, "min": m, "avg": m, "median": m,
                "p95": m + 1, "max": m + 1, "jitter": 0.3, "stdev": 0.2}
    return {"ts": ts, "gateway": st(gw), "anchors": {"a": st(anchor), "b": st(anchor)},
            "pops": {"sto": st(pop, pop_loss), "waw": st(pop + 2, pop_loss)}}


def test_monitor_classification():
    t0 = time.mktime((2026, 11, 29, 18, 0, 0, 0, 0, -1))
    recs = [_rec(t0 + i * 60, 0.5, 4, 22) for i in range(30)]
    recs += [_rec(t0 + 3600 + i * 60, 0.5, 4, 70) for i in range(10)]  # only Valve path degrades
    recs += [_rec(t0 + 7200 + i * 60, 0.5, 40, 80) for i in range(5)]  # whole ISP degrades
    hours, totals, _ = classify_records(recs)
    assert totals["valve_path"] == 10 and totals["isp"] == 5 and totals["lan"] == 0
