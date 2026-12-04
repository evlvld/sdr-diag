"""ICMP echo backends.

Windows: iphlpapi IcmpSendEcho (what ping.exe/tracert use) - works without
admin rights and supports TTL, so traceroute works too.
Linux/macOS: icmplib (raw socket as root, datagram socket otherwise), with
the system `ping` binary as a last resort.
"""
from __future__ import annotations

import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from sdrdoctor.stats import ProbeStats

IS_WINDOWS = sys.platform.startswith("win")
DEFAULT_PAYLOAD = 32
HEAVY_PAYLOAD = 1400  # 20 IP + 8 ICMP + 1400 = 1428, один кадр Ethernet 1500


def clamp_payload(size: int) -> int:
    if size < 8 or size > 1472:
        raise ValueError("размер ICMP-данных должен быть от 8 до 1472 байт, чтобы пакет не фрагментировался")
    return size


@dataclass
class Echo:
    kind: str  # reply | ttl | unreach | timeout | error
    rtt: float | None = None
    responder: str | None = None


class Pinger:
    name = "base"
    can_trace = False

    def echo(self, addr: str, timeout: float = 1.0, ttl: int | None = None,
             payload_size: int = DEFAULT_PAYLOAD) -> Echo:
        raise NotImplementedError


class WindowsPinger(Pinger):
    name = "windows-iphlpapi"
    can_trace = True

    _IP_SUCCESS = 0
    _IP_REQ_TIMED_OUT = 11010
    _IP_TTL_EXPIRED_TRANSIT = 11013
    _IP_TTL_EXPIRED_REASSEM = 11014
    _UNREACHABLE = {11002, 11003, 11004, 11005}

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        class IP_OPTION_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("Ttl", ctypes.c_ubyte),
                ("Tos", ctypes.c_ubyte),
                ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte),
                ("OptionsData", ctypes.c_void_p),
            ]

        class ICMP_ECHO_REPLY(ctypes.Structure):
            _fields_ = [
                ("Address", ctypes.c_ulong),
                ("Status", ctypes.c_ulong),
                ("RoundTripTime", ctypes.c_ulong),
                ("DataSize", ctypes.c_ushort),
                ("Reserved", ctypes.c_ushort),
                ("Data", ctypes.c_void_p),
                ("Options", IP_OPTION_INFORMATION),
            ]

        self._ct = ctypes
        self._Opt = IP_OPTION_INFORMATION
        self._Reply = ICMP_ECHO_REPLY
        lib = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
        self._create = lib.IcmpCreateFile
        self._create.restype = wintypes.HANDLE
        self._create.argtypes = []
        self._close = lib.IcmpCloseHandle
        self._close.argtypes = [wintypes.HANDLE]
        self._send = lib.IcmpSendEcho
        self._send.restype = wintypes.DWORD
        self._send.argtypes = [
            wintypes.HANDLE,
            ctypes.c_ulong,
            ctypes.c_void_p,
            wintypes.WORD,
            ctypes.POINTER(IP_OPTION_INFORMATION),
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
        ]

    def echo(self, addr: str, timeout: float = 1.0, ttl: int | None = None,
             payload_size: int = DEFAULT_PAYLOAD) -> Echo:
        ct = self._ct
        try:
            dest = struct.unpack("=I", socket.inet_aton(addr))[0]
        except OSError:
            return Echo("error")
        handle = self._create()
        if not handle or handle == ct.c_void_p(-1).value:
            return Echo("error")
        try:
            payload = b"sdr-analyse".ljust(payload_size, b".")[:payload_size]
            data = ct.create_string_buffer(payload, len(payload))
            opts = self._Opt(Ttl=ttl or 128)
            size = ct.sizeof(self._Reply) + len(payload) + 8 + 256
            buf = ct.create_string_buffer(size)
            t0 = time.perf_counter()
            n = self._send(handle, dest, data, len(payload), ct.byref(opts), buf, size, int(timeout * 1000))
            elapsed = (time.perf_counter() - t0) * 1000
            reply = self._Reply.from_buffer(buf)
            status = reply.Status if n else ct.get_last_error()
            if status == self._IP_REQ_TIMED_OUT or (not n and status not in (self._IP_TTL_EXPIRED_TRANSIT,)):
                return Echo("timeout")
            responder = socket.inet_ntoa(struct.pack("=I", reply.Address)) if reply.Address else None
            # RoundTripTime has 1 ms resolution; below that the wall clock is more useful.
            rtt = float(reply.RoundTripTime) if reply.RoundTripTime >= 2 else min(elapsed, 2.0)
            if status == self._IP_SUCCESS:
                return Echo("reply", rtt, responder)
            if status in (self._IP_TTL_EXPIRED_TRANSIT, self._IP_TTL_EXPIRED_REASSEM):
                return Echo("ttl", rtt, responder)
            if status in self._UNREACHABLE:
                return Echo("unreach", rtt, responder)
            return Echo("error", None, responder)
        finally:
            self._close(handle)


class IcmplibPinger(Pinger):
    def __init__(self, privileged: bool) -> None:
        import icmplib

        self._lib = icmplib
        self.privileged = privileged
        self.can_trace = privileged
        self.name = "icmplib-raw" if privileged else "icmplib-dgram"

    def echo(self, addr: str, timeout: float = 1.0, ttl: int | None = None,
             payload_size: int = DEFAULT_PAYLOAD) -> Echo:
        lib = self._lib
        if ttl is None or not self.privileged:
            try:
                host = lib.ping(
                    addr, count=1, interval=0, timeout=timeout, privileged=self.privileged,
                    payload_size=payload_size,
                )
            except lib.ICMPLibError:
                return Echo("error")
            if host.is_alive and host.rtts:
                return Echo("reply", host.rtts[0], addr)
            return Echo("timeout")
        try:
            with lib.ICMPv4Socket(privileged=True) as sock:
                req = lib.ICMPRequest(
                    destination=addr, id=random.randint(1, 0xFFFF), sequence=random.randint(1, 0xFFFF),
                    ttl=ttl, payload_size=payload_size,
                )
                sock.send(req)
                rep = sock.receive(req, timeout)
        except lib.TimeoutExceeded:
            return Echo("timeout")
        except lib.ICMPLibError:
            return Echo("error")
        rtt = (rep.time - req.time) * 1000
        kind = {0: "reply", 11: "ttl", 3: "unreach"}.get(rep.type, "error")
        return Echo(kind, rtt, rep.source)


class SystemPinger(Pinger):
    name = "system-ping"
    _TIME_RE = re.compile(r"time[=<]\s*([\d.]+)")

    def echo(self, addr: str, timeout: float = 1.0, ttl: int | None = None,
             payload_size: int = DEFAULT_PAYLOAD) -> Echo:
        wait = str(max(1, round(timeout))) if sys.platform.startswith("linux") else str(int(timeout * 1000))
        try:
            out = subprocess.run(
                ["ping", "-c", "1", "-W", wait, "-s", str(payload_size), addr],
                capture_output=True, text=True, timeout=timeout + 2,
            ).stdout
        except (OSError, subprocess.TimeoutExpired):
            return Echo("error")
        m = self._TIME_RE.search(out)
        return Echo("reply", float(m.group(1)), addr) if m else Echo("timeout")


def get_pinger() -> Pinger:
    if IS_WINDOWS:
        return WindowsPinger()
    import icmplib

    privileged = hasattr(os, "geteuid") and os.geteuid() == 0
    for priv in ([True, False] if privileged else [False]):
        try:
            icmplib.ICMPv4Socket(privileged=priv).close()
            return IcmplibPinger(priv)
        except icmplib.ICMPLibError:
            continue
    if shutil.which("ping"):
        return SystemPinger()
    raise RuntimeError(
        "Не удалось открыть ICMP-сокет. Запустите от root или разрешите ping-сокеты: "
        "sudo sysctl -w net.ipv4.ping_group_range='0 2147483647'"
    )


def run_series(pinger: Pinger, addr: str, count: int, interval: float, timeout: float,
               tick: Callable[[], None] | None = None, payload_size: int = DEFAULT_PAYLOAD) -> ProbeStats:
    samples: list[float | None] = []
    for i in range(count):
        t0 = time.monotonic()
        e = pinger.echo(addr, timeout, payload_size=payload_size)
        samples.append(e.rtt if e.kind == "reply" else None)
        if tick:
            tick()
        if interval > 0 and i < count - 1:
            time.sleep(max(0.0, interval - (time.monotonic() - t0)))
    return ProbeStats.from_samples(addr, samples)


def probe_many(
    pinger: Pinger,
    addrs: list[str],
    count: int,
    interval: float,
    timeout: float,
    workers: int = 48,
    tick: Callable[[], None] | None = None,
    payload_size: int = DEFAULT_PAYLOAD,
) -> dict[str, ProbeStats]:
    uniq = list(dict.fromkeys(addrs))
    if not uniq:
        return {}
    with ThreadPoolExecutor(max_workers=min(workers, len(uniq))) as ex:
        results = ex.map(
            lambda a: run_series(pinger, a, count, interval, timeout, tick, payload_size), uniq,
        )
        return dict(zip(uniq, results))


def resolve_host(host: str) -> str:
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        return socket.gethostbyname(host)
