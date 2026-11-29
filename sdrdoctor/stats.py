from __future__ import annotations

import statistics
from dataclasses import dataclass, field


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        raise ValueError("empty")
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * pct / 100.0
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


@dataclass
class ProbeStats:
    target: str
    sent: int = 0
    received: int = 0
    loss_pct: float = 100.0
    min: float | None = None
    avg: float | None = None
    median: float | None = None
    p95: float | None = None
    max: float | None = None
    jitter: float | None = None
    stdev: float | None = None
    samples: list[float | None] = field(default_factory=list, repr=False)

    @classmethod
    def from_samples(cls, target: str, samples: list[float | None]) -> "ProbeStats":
        ok = [s for s in samples if s is not None]
        st = cls(target=target, sent=len(samples), received=len(ok), samples=list(samples))
        if samples:
            st.loss_pct = 100.0 * (len(samples) - len(ok)) / len(samples)
        if ok:
            srt = sorted(ok)
            st.min = srt[0]
            st.max = srt[-1]
            st.avg = sum(ok) / len(ok)
            st.median = statistics.median(ok)
            st.p95 = percentile(srt, 95)
            # RFC 3550-style: mean absolute difference between consecutive replies.
            st.jitter = (
                sum(abs(b - a) for a, b in zip(ok, ok[1:])) / (len(ok) - 1) if len(ok) > 1 else 0.0
            )
            st.stdev = statistics.pstdev(ok)
        return st

    @property
    def alive(self) -> bool:
        return self.received > 0

    @property
    def spread(self) -> float | None:
        """p95 - min: how far latency spikes above the clean baseline."""
        if self.p95 is None or self.min is None:
            return None
        return self.p95 - self.min

    def to_dict(self, with_samples: bool = False) -> dict:
        d = {
            "target": self.target,
            "sent": self.sent,
            "received": self.received,
            "loss_pct": round(self.loss_pct, 2),
        }
        for k in ("min", "avg", "median", "p95", "max", "jitter", "stdev"):
            v = getattr(self, k)
            d[k] = None if v is None else round(v, 2)
        if with_samples:
            d["samples"] = [None if s is None else round(s, 2) for s in self.samples]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "ProbeStats":
        st = cls(target=d.get("target", "?"))
        for k in ("sent", "received", "loss_pct", "min", "avg", "median", "p95", "max", "jitter", "stdev"):
            if k in d:
                setattr(st, k, d[k])
        st.samples = list(d.get("samples") or [])
        return st
