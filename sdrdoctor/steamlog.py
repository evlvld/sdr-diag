"""Parse what Steam networking (SteamNetSockets / SDR) prints to the CS2 console.

CS2 writes the console to game/csgo/console.log when launched with -condebug.
Formats this parser relies on (as printed by the CS2 client):

  Ping location: ord=17+1,jfk=38+3/34+1,dfw=/38+1          direct+penalty / via-relay+penalty
    fra: 120ms via ord (front=17ms, back=103ms) 44ms faster than direct ping of 164ms
    ord: 17ms via direct route
  Obtained direct RTT measurements to relays in 35 POPs.  Closest 15 are:
    ord: 17ms
  Confirmed best official datacenter ping: 17 ms
  [#2505917726 SDR server steamid:9017... vport 0] Selecting ord#216 (162.254.193.99:27046) as primary.
      (Ping = 17 = 17+0+0 (front+interior+remote).  Rank=1 Score=18)
  [#2505917726 SDR server steamid:9017... vport 0] Requesting session from atl#166 (162.254.199.173:27042).
      Ping = 52 = 33+19 (front+back).
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

_LOC_RE = re.compile(r"Ping location:\s*(\S+)")
_LOC_ENTRY_RE = re.compile(r"^([a-z0-9]+)=(\d+)?(?:\+(\d+))?(?:/(\d+)\+(\d+))?$")
_ROUTE_VIA_RE = re.compile(
    r"^\s*([a-z0-9]+): (\d+)ms via ([a-z0-9]+) \(front=(\d+)ms, back=(\d+)ms\)"
    r"(?: (\d+)ms faster than direct ping of (\d+)ms)?"
)
_ROUTE_DIRECT_RE = re.compile(r"^\s*([a-z0-9]+): (\d+)ms via direct route")
_DIRECT_HDR_RE = re.compile(r"Obtained direct RTT measurements to relays in (\d+) POPs")
_DIRECT_ROW_RE = re.compile(r"^\s+([a-z0-9]+): (\d+)ms\s*$")
_BEST_DC_RE = re.compile(r"Confirmed best official datacenter ping: (\d+) ms")
_MEASURE_RE = re.compile(r"Ping measurement completed in ([\d.]+)s\.\s*Relays: (.*)$")
_MAXPING_RE = re.compile(r"mm_dedicated_search_maxping=(\d+)")
_STATUS_RE = re.compile(r"SDR RelayNetworkStatus:\s*avail=(\S+)\s+config=(\S+)\s+anyrelay=(\S+)\s*(.*)$")
_CONN_RE = re.compile(r"\[#(\d+) SDR server (\S+) vport \d+\]\s*(.*)$")
_SELECT_RE = re.compile(
    r"Selecting ([a-z0-9]+)#(\d+) \(([\d.]+):(\d+)\) as (primary|backup #\d+)"
    r".*?Ping = (\d+) = (\d+)\+(\d+)\+(\d+) \(front\+interior\+remote\)"
)
_REQUEST_RE = re.compile(
    r"Requesting session from ([a-z0-9]+)#(\d+) \(([\d.]+):(\d+)\).*?Ping = (\d+) = (\d+)\+(\d+) \(front\+back\)"
)
_SESSION_EVENT_WORDS = ("Lost", "problem", "timed out", "Timed out", "Discarding", "closed", "Switch", "switch")


@dataclass
class PopRoute:
    pop: str
    total: int
    via: str | None = None  # None = direct route
    front: int | None = None
    back: int | None = None
    direct: int | None = None


@dataclass
class LocationEntry:
    pop: str
    direct: int | None
    direct_penalty: int | None
    via: int | None
    via_penalty: int | None


@dataclass
class RelaySelection:
    conn_id: str
    role: str  # primary | backup #N | request
    pop: str
    relay: str
    ip: str
    port: int
    ping: int
    front: int
    interior: int | None = None
    remote: int | None = None
    back: int | None = None

    @property
    def beyond_front(self) -> int:
        if self.back is not None:
            return self.back
        return (self.interior or 0) + (self.remote or 0)


@dataclass
class Session:
    conn_id: str
    server: str
    selections: list[RelaySelection] = field(default_factory=list)
    events: list[str] = field(default_factory=list)

    @property
    def primaries(self) -> list[RelaySelection]:
        return [s for s in self.selections if s.role == "primary"]

    @property
    def primary(self) -> RelaySelection | None:
        p = self.primaries
        return p[-1] if p else None

    @property
    def primary_switches(self) -> int:
        """Number of times the primary relay changed to a different relay."""
        n = 0
        prev = None
        for s in self.primaries:
            key = (s.ip, s.port)
            if prev is not None and key != prev:
                n += 1
            prev = key
        return n


@dataclass
class SteamLog:
    path: str | None = None
    measurements: int = 0
    measure_summary: str | None = None
    location: dict[str, LocationEntry] = field(default_factory=dict)
    routes: dict[str, PopRoute] = field(default_factory=dict)
    direct: dict[str, int] = field(default_factory=dict)
    best_dc_ping: int | None = None
    mm_maxping: int | None = None
    sessions: list[Session] = field(default_factory=list)
    status_issues: list[str] = field(default_factory=list)

    @property
    def has_ping_data(self) -> bool:
        return bool(self.routes or self.location or self.direct)

    def direct_ms(self, pop: str) -> int | None:
        """Steam's own UDP RTT to relays in this POP (no extra relay hop)."""
        if pop in self.direct:
            return self.direct[pop]
        r = self.routes.get(pop)
        if r and r.direct is not None:
            return r.direct
        loc = self.location.get(pop)
        if loc and loc.direct is not None:
            return loc.direct
        return None

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "measurements": self.measurements,
            "measure_summary": self.measure_summary,
            "best_dc_ping": self.best_dc_ping,
            "mm_maxping": self.mm_maxping,
            "routes": {k: asdict(v) for k, v in self.routes.items()},
            "direct": self.direct,
            "sessions": [
                {
                    "conn_id": s.conn_id,
                    "server": s.server,
                    "primary_switches": s.primary_switches,
                    "selections": [asdict(x) for x in s.selections],
                    "events": s.events[-20:],
                }
                for s in self.sessions
            ],
            "status_issues": self.status_issues[-20:],
        }


def parse_location_string(s: str) -> dict[str, LocationEntry]:
    out: dict[str, LocationEntry] = {}
    for part in s.strip().strip(",").split(","):
        m = _LOC_ENTRY_RE.match(part.strip())
        if not m:
            continue
        pop, d, dp, v, vp = m.groups()
        out[pop] = LocationEntry(
            pop,
            int(d) if d else None,
            int(dp) if dp else None,
            int(v) if v else None,
            int(vp) if vp else None,
        )
    return out


def parse_console_log(text: str, path: str | None = None) -> SteamLog:
    log = SteamLog(path=path)
    sessions: dict[str, Session] = {}
    in_direct_list = False
    # Each new ping measurement replaces the previous route table.
    pending_routes: dict[str, PopRoute] = {}

    for raw in text.splitlines():
        line = raw.rstrip()
        if not line:
            in_direct_list = False
            continue

        if in_direct_list:
            m = _DIRECT_ROW_RE.match(line)
            if m:
                log.direct[m.group(1)] = int(m.group(2))
                continue
            in_direct_list = False

        m = _MEASURE_RE.search(line)
        if m:
            log.measurements += 1
            log.measure_summary = m.group(2).strip()
            continue
        m = _LOC_RE.search(line)
        if m:
            log.location = parse_location_string(m.group(1))
            continue
        if "Measured RTT to" in line:
            pending_routes = {}
            log.routes = pending_routes
            m = _MAXPING_RE.search(line)
            if m:
                log.mm_maxping = int(m.group(1))
            continue
        m = _ROUTE_VIA_RE.match(line)
        if m:
            pop, total, via, front, back, _, direct = m.groups()
            log.routes[pop] = PopRoute(pop, int(total), via, int(front), int(back), int(direct) if direct else None)
            continue
        m = _ROUTE_DIRECT_RE.match(line)
        if m:
            pop, total = m.group(1), int(m.group(2))
            log.routes[pop] = PopRoute(pop, total, None, total, 0, total)
            continue
        if _DIRECT_HDR_RE.search(line):
            log.direct = {}
            in_direct_list = True
            continue
        m = _BEST_DC_RE.search(line)
        if m:
            log.best_dc_ping = int(m.group(1))
            continue
        m = _STATUS_RE.search(line)
        if m:
            avail, cfg, anyrelay, rest = m.groups()
            if not all(x == "OK" for x in (avail, cfg, anyrelay)) and "Attempting" not in (avail + anyrelay):
                log.status_issues.append(line.strip())
            continue

        m = _CONN_RE.search(line)
        if m:
            conn_id, server, rest = m.groups()
            sess = sessions.get(conn_id)
            if sess is None:
                sess = sessions[conn_id] = Session(conn_id, server)
                log.sessions.append(sess)
            sm = _SELECT_RE.search(rest)
            if sm:
                pop, num, ip, port, role, ping, front, interior, remote = sm.groups()
                sess.selections.append(
                    RelaySelection(
                        conn_id, role, pop, f"{pop}#{num}", ip, int(port), int(ping), int(front),
                        interior=int(interior), remote=int(remote),
                    )
                )
                continue
            rm = _REQUEST_RE.search(rest)
            if rm:
                pop, num, ip, port, ping, front, back = rm.groups()
                sess.selections.append(
                    RelaySelection(conn_id, "request", pop, f"{pop}#{num}", ip, int(port), int(ping), int(front), back=int(back))
                )
                continue
            if any(w in rest for w in _SESSION_EVENT_WORDS):
                sess.events.append(rest.strip())
            continue
        if "problem detected" in line:
            log.status_issues.append(line.strip())

    log.sessions = [s for s in log.sessions if s.selections or s.events]
    return log


def read_console_log(path: str | os.PathLike) -> SteamLog:
    p = Path(path)
    data = p.read_bytes()
    # The file grows forever with -condebug; the tail is what matters.
    if len(data) > 8_000_000:
        data = data[-8_000_000:]
    return parse_console_log(data.decode("utf-8", errors="replace"), str(p))


def _steam_roots() -> list[Path]:
    roots: list[Path] = []
    if sys.platform.startswith("win"):
        try:
            import winreg

            for hive, key in (
                (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam"),
            ):
                try:
                    with winreg.OpenKey(hive, key) as k:
                        for name in ("SteamPath", "InstallPath"):
                            try:
                                roots.append(Path(winreg.QueryValueEx(k, name)[0]))
                            except OSError:
                                pass
                except OSError:
                    pass
        except ImportError:
            pass
        for env in ("ProgramFiles(x86)", "ProgramFiles"):
            if os.environ.get(env):
                roots.append(Path(os.environ[env]) / "Steam")
    else:
        home = Path.home()
        roots += [
            home / ".steam" / "steam",
            home / ".local" / "share" / "Steam",
            home / ".var" / "app" / "com.valvesoftware.Steam" / ".local" / "share" / "Steam",
            home / "Library" / "Application Support" / "Steam",
        ]
    libs: list[Path] = []
    for r in roots:
        if not r.exists():
            continue
        libs.append(r)
        vdf = r / "steamapps" / "libraryfolders.vdf"
        if vdf.exists():
            try:
                for m in re.finditer(r'"path"\s+"([^"]+)"', vdf.read_text("utf-8", errors="replace")):
                    libs.append(Path(m.group(1).replace("\\\\", "\\")))
            except OSError:
                pass
    return list(dict.fromkeys(libs))


# game/csgo/console.log появляется, когда CS2 запущен с -condebug.
CS2_CONSOLE_TAIL = (
    "steamapps", "common", "Counter-Strike Global Offensive", "game", "csgo", "console.log",
)


def windows_cs2_console_candidates() -> list[Path]:
    """Стандартные установки Steam на C: и D:, без обращения к диску."""
    roots = (
        r"C:\Program Files (x86)\Steam",
        r"D:\Program Files (x86)\Steam",
    )
    return [Path(root).joinpath(*CS2_CONSOLE_TAIL) for root in roots]


def find_console_logs() -> list[Path]:
    candidates: list[Path] = []
    if sys.platform.startswith("win"):
        candidates.extend(windows_cs2_console_candidates())
    for lib in _steam_roots():
        candidates.append(lib.joinpath(*CS2_CONSOLE_TAIL))
    found: list[Path] = []
    seen: set[str] = set()
    for p in candidates:
        key = os.path.normcase(str(p))
        if key in seen:
            continue
        seen.add(key)
        try:
            if p.is_file():
                found.append(p)
        except OSError:
            continue
    found.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return found
