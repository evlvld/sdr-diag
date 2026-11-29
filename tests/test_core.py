from sdrdoctor.config import load_config
from sdrdoctor.stats import ProbeStats
from sdrdoctor.trace import Hop, analyze_hops, classify_segments, parse_traceroute_output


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
