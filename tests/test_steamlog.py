from pathlib import Path

from sdrdoctor.steamlog import (
    CS2_CONSOLE_TAIL,
    parse_console_log,
    parse_location_string,
    read_console_log,
    windows_cs2_console_candidates,
)

FIXTURE = Path(__file__).parent / "fixtures" / "console_us.log"


def test_location_string_formats():
    loc = parse_location_string("ord=17+1,jfk=38+3/34+1,dfw=/38+1")
    assert loc["ord"].direct == 17 and loc["ord"].via is None
    assert loc["jfk"].direct == 38 and loc["jfk"].via == 34
    assert loc["dfw"].direct is None and loc["dfw"].via == 38


def test_real_cs2_console_log():
    log = read_console_log(FIXTURE)
    assert log.measurements == 1
    assert log.best_dc_ping == 17
    assert log.mm_maxping == 150
    fra = log.routes["fra"]
    assert (fra.total, fra.via, fra.front, fra.back, fra.direct) == (120, "ord", 17, 103, 164)
    assert log.routes["ord"].via is None
    assert log.direct["sto2"] == 139
    assert log.direct_ms("fra") == 164


def test_sessions_and_relay_selection():
    log = read_console_log(FIXTURE)
    sess = [s for s in log.sessions if s.primary]
    assert len(sess) == 1
    p = sess[0].primary
    assert p.relay == "ord#216" and p.ip == "162.254.193.99" and p.port == 27046
    assert (p.ping, p.front, p.interior, p.remote) == (17, 17, 0, 0)
    backup = [s for s in sess[0].selections if s.role.startswith("backup")][0]
    assert (backup.pop, backup.front, backup.interior) == ("atl", 33, 19)
    req = [s for s in sess[0].selections if s.role == "request"]
    assert req[1].back == 19


def test_primary_switch_counting():
    tag = "[SteamNetSockets] [#1 SDR server steamid:1 vport 0]"
    sel = "{tag} Selecting {pop}#1 ({ip}:27020) as primary.  (Ping = 30 = 20+9+1 (front+interior+remote).  Rank=1)"
    text = "\n".join(
        sel.format(tag=tag, pop=pop, ip=ip)
        for pop, ip in (("sto", "1.1.1.1"), ("sto", "1.1.1.1"), ("fra", "2.2.2.2"), ("sto", "1.1.1.1"))
    )
    log = parse_console_log(text)
    assert log.sessions[0].primary_switches == 2
    assert log.sessions[0].primary.pop == "sto"


def test_windows_cs2_console_paths():
    texts = [str(p).replace("/", "\\") for p in windows_cs2_console_candidates()]
    assert texts[0].startswith("C:") and texts[1].startswith("D:")
    for text in texts:
        assert text.endswith("\\".join(CS2_CONSOLE_TAIL))
