import pytest

from sdrdoctor.config import load_config
from sdrdoctor.geo import haversine_km, reasonable_rtt
from sdrdoctor.icmp import HEAVY_PAYLOAD, clamp_payload
from sdrdoctor.mikrotik import render_rsc
from sdrdoctor.monitor import lan_loss_summary, lan_probe_count
from sdrdoctor.netinfo import dot1_address
from sdrdoctor.stats import ProbeStats
from sdrdoctor.trace import Hop, analyze_hops, classify_segments, parse_traceroute_output


def test_nearby_on_the_map_but_slow_is_not_featured():
    from types import SimpleNamespace

    from sdrdoctor.checker import usable_nearby_codes

    def pop(code, km, median):
        return SimpleNamespace(code=code, distance_km=km, alive=True, stats=SimpleNamespace(median=median))

    codes = usable_nearby_codes(
        [pop("seo", 3253, 235), pop("tyo", 4156, 201), pop("hkg", 4127, 99), pop("sto", 4232, 69)],
        best_median=69,
    )
    assert "seo" not in codes and "tyo" not in codes
    assert codes[0] == "hkg"


def test_stockholm_geo_norm_is_not_a_fixed_40ms():
    sto = load_config(offline=True).pop("sto")
    moscow = haversine_km(55.7558, 37.6173, sto.lat, sto.lon)
    novosibirsk = haversine_km(55.0084, 82.9357, sto.lat, sto.lon)
    moscow_ms = reasonable_rtt(moscow)
    nsk_ms = reasonable_rtt(novosibirsk)
    assert moscow_ms < 35
    assert nsk_ms > moscow_ms + 30
    assert abs(moscow_ms - 40) > 5


def test_heavy_payload_stays_in_one_ethernet_frame():
    assert clamp_payload(32) == 32
    assert clamp_payload(HEAVY_PAYLOAD) == 1400
    with pytest.raises(ValueError):
        clamp_payload(1473)
    with pytest.raises(ValueError):
        clamp_payload(0)


def test_dot1_is_the_club_router():
    assert dot1_address("192.168.88.50") == "192.168.88.1"
    assert dot1_address("10.20.30.15") == "10.20.30.1"
    assert dot1_address("172.16.5.20") == "172.16.5.1"
    assert dot1_address("192.168.88.1") is None  # this host is the router
    assert dot1_address("8.8.8.8") is None
    assert dot1_address("127.0.0.1") is None
    assert dot1_address("169.254.1.20") is None
    assert dot1_address("not-an-ip") is None


def test_lan_probe_covers_a_minute():
    assert lan_probe_count(60) == 60
    assert lan_probe_count(30) == 30
    assert lan_probe_count(120) == 60
    assert lan_probe_count(0) == 60


def test_lan_loss_summary_keeps_lossy_minutes():
    def rec(ts, loss, sent=60):
        got = sent - round(sent * loss / 100)
        return {"ts": ts, "gateway": {"target": "192.168.1.1", "loss_pct": loss, "sent": sent,
                                      "received": got, "median": 0.4, "jitter": 0.1}}

    summary = lan_loss_summary([rec(1, 0.0), rec(2, 3.3), rec(3, 0.4)])
    assert summary["minutes"] == 3 and summary["lossy"] == 1
    assert summary["rows"][0]["loss_pct"] == 3.3
    assert summary["max"] == 3.3


def test_mikrotik_script_matches_the_pc_probe():
    script = render_rsc([("sto", "155.133.230.1"), ("bad", "nope"), ("sto", "155.133.230.9")])
    assert script.count("{") == script.count("}")
    assert '($targets->"pop-sto") "155.133.230.1"' in script
    assert "nope" not in script
    assert "155.133.230.9" not in script  # duplicate pop name is skipped
    assert "1.1.1.1" in script and "interval=1m" in script
    assert "x.x.x.1" in script
    bare = render_rsc()
    assert "pop-sto" not in bare
    from pathlib import Path
    shipped = Path("scripts/mikrotik-loss.rsc").read_text(encoding="utf-8")
    assert shipped == bare


def test_stats():
    st = ProbeStats.from_samples("x", [10.0, 12.0, None, 11.0, 30.0])
    assert st.sent == 5 and st.received == 4
    assert st.loss_pct == 20.0
    assert st.min == 10.0 and st.max == 30.0
    assert st.jitter == (2 + 1 + 19) / 3
    assert st.spread > 15
    dead = ProbeStats.from_samples("y", [None, None])
    assert not dead.alive and dead.loss_pct == 100.0


def test_config_bundled_snapshot():
    cfg = load_config(offline=True)
    assert cfg.pop("sto") and cfg.pop("sto").relays
    assert cfg.pop("tyo1").code == "tyo"
    assert cfg.direct_typical("fra", "sto") == 21
    assert cfg.backbone_ms("sto", "sto2") == 0
    # pair not listed directly is filled via shortest path
    assert cfg.direct_typical("waw", "mad") is None
    assert cfg.backbone_ms("waw", "mad") is not None


def test_config_geo_fixups():
    cfg = load_config(offline=True)
    fra, dfra = cfg.pops["fra"], cfg.pops["dfra"]
    assert abs(fra.lat - 50.12) < 0.1 and abs(dfra.lat - 50.11) < 0.1
    assert dfra.geo_note and not fra.geo_note
    assert cfg.pops["dsto"].geo_note


def test_traceroute_parse():
    out = " 1  192.168.0.1  0.4 ms\n 2  *\n 3  81.200.0.1  3.1 ms\n"
    assert parse_traceroute_output(out) == ["192.168.0.1", None, "81.200.0.1"]


def _hop(ttl, ip, asn, samples):
    return Hop(ttl, ip, ProbeStats.from_samples(ip, samples), asn=asn)


def test_hop_attribution_ignores_slow_icmp_on_routers():
    hops = [
        _hop(1, "192.168.0.1", None, [0.5] * 10),
        _hop(2, "81.200.0.1", 64500, [30.0] * 10),  # control plane slow, forwarding fine
        _hop(3, "81.200.0.2", 64500, [3.0] * 10),
        _hop(4, "185.1.0.1", 64501, [50.0] * 9 + [None]),
        _hop(5, "155.133.230.1", 32590, [52.0] * 9 + [None]),
    ]
    classify_segments(hops, 64500)
    assert [h.segment for h in hops] == ["lan", "isp", "isp", "transit", "valve"]
    by_seg, jump, loss = analyze_hops(hops, hops[-1].stats)
    assert jump["ttl"] == 4 and jump["segment"] == "transit"
    assert by_seg["isp"] == 2.5 and by_seg["transit"] == 47.0
    assert loss["ttl"] == 4
