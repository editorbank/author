"""Кэш в памяти инстанса с TTL и вытеснением по размеру (ТЗ п. 5).

Все операции атомарны в рамках одного цикла событий asyncio: методы не содержат
await, поэтому обработчики не могут увидеть промежуточное состояние. При
использовании из нескольких потоков требуется внешний лок.
"""
from __future__ import annotations

import time
from collections import OrderedDict
from typing import Callable, Generic, Optional, TypeVar

V = TypeVar("V")


class TTLCache(Generic[V]):
    """Хэш -> значение; вытеснение: сначала по TTL, затем самые старые записи."""

    def __init__(self, size: int, ttl: float, clock: Callable[[], float] = time.monotonic):
        if size <= 0 or ttl <= 0:
            raise ValueError("TTLCache требует size > 0 и ttl > 0")
        self.size = size
        self.ttl = ttl
        self._clock = clock
        self._d: "OrderedDict[str, tuple[V, float]]" = OrderedDict()

    def get(self, key: str) -> Optional[V]:
        entry = self._d.get(key)
        if entry is None:
            return None
        value, expire_at = entry
        if expire_at <= self._clock():
            del self._d[key]
            return None
        self._d.move_to_end(key)
        return value

    def put(self, key: str, value: V) -> None:
        now = self._clock()
        expire_at = now + self.ttl
        self._d[key] = (value, expire_at)
        self._d.move_to_end(key)
        # Чистим истёкшие с головы (самые старые), потом вытесняем по размеру
        while self._d:
            _, exp = next(iter(self._d.items()))[1]
            if exp <= now:
                self._d.popitem(last=False)
            else:
                break
        while len(self._d) > self.size:
            self._d.popitem(last=False)

    def __len__(self) -> int:
        return len(self._d)

    def clear(self) -> None:
        self._d.clear()
