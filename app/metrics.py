"""Минимальные метрики Prometheus без внешних зависимостей (ТЗ п. 6).

Набор: счётчики запросов по кодам, попадания/промахи кэша отдельно по
success/fail структурам, таймеры LDAP-bind и LDAP-search, метрики rate limiting.
"""
from __future__ import annotations

import threading
from typing import Dict, Iterable, Optional, Tuple

Labels = Tuple[Tuple[str, str], ...]


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _labels_str(labels: Optional[dict]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_escape_label(v)}"' for k, v in sorted(labels.items()))
    return "{" + inner + "}"


class Metrics:
    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._lock = threading.Lock()
        self._counters: Dict[Tuple[str, Labels], int] = {}
        self._gauges: Dict[Tuple[str, Labels], float] = {}
        self._summaries: Dict[str, list] = {}  # name -> [count, total]

    def inc(self, name: str, labels: Optional[dict] = None, value: int = 1) -> None:
        if not self.enabled:
            return
        with self._lock:
            key = (name, tuple(sorted((labels or {}).items())))
            self._counters[key] = self._counters.get(key, 0) + value

    def gauge(self, name: str, value: float, labels: Optional[dict] = None) -> None:
        if not self.enabled:
            return
        with self._lock:
            key = (name, tuple(sorted((labels or {}).items())))
            self._gauges[key] = value

    def observe(self, name: str, seconds: float) -> None:
        if not self.enabled:
            return
        with self._lock:
            rec = self._summaries.setdefault(name, [0, 0.0])
            rec[0] += 1
            rec[1] += seconds

    def render(self) -> str:
        lines: "list[str]" = []
        with self._lock:
            counters = list(self._counters.items())
            gauges = list(self._gauges.items())
            summaries = dict(self._summaries)
        for (name, labels), val in sorted(counters):
            ls = _labels_str(dict(labels))
            lines.append(f"# TYPE {name} counter")
            lines.append(f"{name}{ls} {val}")
        for (name, labels), val in sorted(gauges):
            ls = _labels_str(dict(labels))
            lines.append(f"# TYPE {name} gauge")
            lines.append(f"{name}{ls} {val}")
        for name, (count, total) in sorted(summaries.items()):
            lines.append(f"# TYPE {name} summary")
            lines.append(f"{name}_count {count}")
            lines.append(f"{name}_sum {total:.6f}")
        return "\n".join(lines) + "\n"
