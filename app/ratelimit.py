"""Rate limiting по нормализованному логину (ТЗ п. 7, ред. 1.11).

После AUTH_RL_MAX_FAILS неудач за скользящее окно AUTH_RL_WINDOW_SEC логин
блокируется на AUTH_RL_BLOCK_SEC. Во время активной блокировки новые попытки
в счётчик не засчитываются. По истечении блокировки счётчик и блокировка
сбрасываются. Состояние хранится в памяти инстанса.
"""
from __future__ import annotations

import time
from collections import deque
from typing import Callable, Dict, Deque


class LoginRateLimiter:
    def __init__(self, max_fails: int, window: float, block: float,
                 clock: Callable[[], float] = time.monotonic):
        self.max_fails = max_fails
        self.window = window
        self.block = block
        self._clock = clock
        self._fails: Dict[str, Deque[float]] = {}
        self._blocked_until: Dict[str, float] = {}

    @property
    def enabled(self) -> bool:
        return self.max_fails > 0

    def is_blocked(self, login: str) -> bool:
        if not self.enabled:
            return False
        now = self._clock()
        until = self._blocked_until.get(login)
        if until is None:
            return False
        if until > now:
            return True
        # Блокировка истекла: сбрасываем блокировку и счётчик
        self._blocked_until.pop(login, None)
        self._fails.pop(login, None)
        return False

    def record_failure(self, login: str) -> None:
        """Засчитать неудачу (вызывается на 49 от AD и на 'не в группах')."""
        if not self.enabled:
            return
        now = self._clock()
        until = self._blocked_until.get(login)
        if until is not None:
            if until > now:
                return  # во время активной блокировки попытки не засчитываются
            self._blocked_until.pop(login, None)
            self._fails.pop(login, None)
        dq = self._fails.setdefault(login, deque())
        cutoff = now - self.window
        while dq and dq[0] <= cutoff:
            dq.popleft()
        dq.append(now)
        if len(dq) >= self.max_fails:
            self._blocked_until[login] = now + self.block
            self._fails.pop(login, None)

    def active_blocks(self) -> int:
        """Число активных блокировок (для метрик)."""
        if not self.enabled:
            return 0
        now = self._clock()
        return sum(1 for t in self._blocked_until.values() if t > now)
