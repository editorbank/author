import time
from collections import OrderedDict
from threading import Lock
from dataclasses import dataclass
from typing import Optional


@dataclass
class _Entry:
    value: bool
    expires_at: float


class TTLCache:
    def __init__(self, max_size: int, ttl_seconds: int):
        self.max_size = max(1, int(max_size))
        self.ttl = float(ttl_seconds)
        self._lock = Lock()
        self._data = OrderedDict()

    def get(self, key: bytes, now: Optional[float] = None) -> Optional[bool]:
        ts = time.monotonic() if now is None else now
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            if entry.expires_at <= ts:
                del self._data[key]
                return None
            self._data.move_to_end(key)
            return entry.value

    def set(self, key: bytes, value: bool, now: Optional[float] = None) -> None:
        ts = time.monotonic() if now is None else now
        expires_at = ts + self.ttl
        with self._lock:
            if key in self._data:
                self._data[key] = _Entry(value=value, expires_at=expires_at)
                self._data.move_to_end(key)
                return
            if len(self._data) >= self.max_size:
                self._purge_expired_locked(ts)
            while len(self._data) >= self.max_size:
                self._data.popitem(last=False)
            self._data[key] = _Entry(value=value, expires_at=expires_at)

    def _purge_expired_locked(self, now: float) -> None:
        expired = [k for k, v in self._data.items() if v.expires_at <= now]
        for k in expired:
            del self._data[k]
