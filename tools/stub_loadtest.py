"""Нагрузочный harness с заглушкой AD (вместо реального контроллера).

Выполняет конвейер ТЗ v1.14 (п. 4, шаги 3-8) на реальных модулях сервиса:
normalize_login, SHA-256-хэш, TTLCache, LoginRateLimiter. Заглушка AD
проверяет пароль и детерминированное членство в группе; неверный пароль
даёт отказ (аналог LDAP 49). HTTP-слой aiohttp и TLS в harness не входят —
это тест логики сервиса, а не сетевого стека (границы применимости и
методика — в doc/loadtest_plan.md).

Задержка заглушки: значения < 1 мс эмулируются busy-wait по perf_counter,
потому что asyncio.sleep округляет таймауты epoll до ~1 мс (в эталонной
среде asyncio.sleep(30e-6) фактически ждал 1235 мкс). Значения >= 1 мс —
честный asyncio.sleep.

Сценарии:
  hot90    — 90% попаданий в кэш (прогретый пул), 10% промахов;
  hot50    — 50/50;
  no-cache — 100% промахов, кэш отключён (дефолт ТЗ 1.13);
  rl-block — rate limiting: порог неудач, отсечение AD, кэшированный 200
             заблокированного логина (следствие ред. 1.14).

Запуск:
    python3 tools/stub_loadtest.py --scenario hot90 --rps 10000 \
        --total 100000 --ad-delay-us 30 --out report_hot90.json
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.cache import TTLCache
from app.normalize import normalize_login
from app.ratelimit import LoginRateLimiter


class AdStub:
    """Заглушка AD: проверка пароля + детерминированное членство в группе.

    Неверный пароль даёт отказ (аналог LDAP 49): 401 и запись в fail-кэш,
    если тот включён. Верный пароль у не-члена группы — тоже 401 («не найден
    ни в одной группе»). members — множество логинов-членов группы.
    """

    def __init__(self, delay_us: float, members):
        self.delay_us = float(delay_us)
        self.members = set(members)
        self.calls = 0

    async def authenticate(self, login_norm: str, password: str) -> bool:
        self.calls += 1
        d = self.delay_us
        if d <= 0:
            pass
        elif d < 1000:
            t_end = time.perf_counter() + d / 1_000_000
            while time.perf_counter() < t_end:
                pass
        else:
            await asyncio.sleep(d / 1000)
        return login_norm in self.members and password == "correct"


class Pipeline:
    """Конвейер п. 4 ТЗ v1.14 в порядке шагов: кэш -> RL -> AD (ред. 1.14).

    Шаги 1-3 (маршрутизация, извлечение, длины) в harness не входят:
    логин и пароль уже извлечены. Кэш-условие — только `is not None`:
    у TTLCache определён __len__, проверка по логической истинности
    отфильтровывала бы пустой (но включённый!) кэш.
    """

    def __init__(self, ad: AdStub, cache_ok, cache_fail, rl, salt: bytes):
        self.ad = ad
        self.cache_ok = cache_ok
        self.cache_fail = cache_fail
        self.rl = rl
        self.salt = salt
        self.codes: Counter = Counter()
        self.ad_calls = 0

    def _key(self, login_norm: str, password: str) -> str:
        raw = self.salt + b"\x00" + login_norm.encode() + b"\x00" + password.encode()
        return hashlib.sha256(raw).hexdigest()

    async def request(self, login_raw: str, password: str) -> None:
        login_norm = normalize_login(login_raw)
        k = self._key(login_norm, password)

        # шаг 5: кэш (до RL); отключённая структура считается промахом
        if self.cache_ok is not None:
            hit = self.cache_ok.get(k)
            if hit is not None:
                self.codes["200" if hit else "401"] += 1
                return
        if self.cache_fail is not None:
            hit = self.cache_fail.get(k)
            if hit is not None:
                self.codes["200" if hit else "401"] += 1
                return

        # шаг 6: rate limiting после промаха кэша
        if self.rl.is_blocked(login_norm):
            self.codes["401"] += 1
            return

        # шаги 7-8: заглушка AD (bind + проверка членства)
        self.ad_calls += 1
        ok = await self.ad.authenticate(login_norm, password)
        if ok:
            if self.cache_ok is not None:
                self.cache_ok.put(k, True)
            self.codes["200"] += 1
        else:
            if self.cache_fail is not None:
                self.cache_fail.put(k, False)
            self.rl.record_failure(login_norm)
            self.codes["401"] += 1


def percentile(sorted_lat: list, p: float) -> float:
    if not sorted_lat:
        return 0.0
    idx = min(len(sorted_lat) - 1, int(p / 100.0 * (len(sorted_lat) - 1) + 0.5))
    return sorted_lat[idx]


async def warm_up(pipe: Pipeline, n_good: int, n_bad: int) -> None:
    """Прогрев кэша: n_good верных пар (200) и n_bad неверных (401)."""
    for i in range(n_good):
        await pipe.request(f"warm{i:06d}", "correct")
    for i in range(n_bad):
        await pipe.request(f"warmbad{i:06d}", "wrong")


def make_hot_generator(share_hits: float, pool: int):
    """hot-профиль: доля share_hits — запросы прогретого пула (round-robin),
    остальное — уникальные новые пары с неверным паролем (промах -> 401).
    Прогретый пул — только верные пары членов группы: попадания дают 200,
    промахи дают 401, итоговое распределение кодов = share_hits / 1-share.
    Первая обкатка пула добавляет pool вызовов AD (пары кэшируются) —
    счёт AD-вызовов в отчёте это отражает.
    """
    i_hit = 0
    i_miss = 0

    def next_req(i: int):
        nonlocal i_hit, i_miss
        if i % 100 < share_hits * 100:
            login = f"warm{i_hit % pool:06d}"
            pw = "correct"
            i_hit += 1
        else:
            login = f"user{i_miss:06d}"
            pw = "wrong"
            i_miss += 1
        return login, pw

    return next_req


async def run_hot(pipe: Pipeline, name: str, rps: float, total: int,
                  share_hits: float, pool: int):
    next_req = make_hot_generator(share_hits, pool)
    lat = []
    interval = 1.0 / rps
    start = time.perf_counter()
    for i in range(total):
        target = start + i * interval
        now = time.perf_counter()
        if now < target:
            await asyncio.sleep(target - now)
        login, pw = next_req(i)
        t0 = time.perf_counter()
        await pipe.request(login, pw)
        lat.append((time.perf_counter() - t0) * 1000.0)
    elapsed = time.perf_counter() - start
    return lat, elapsed


async def run_rl_block(pipe_cfg, ad: AdStub, rps: float, total: int,
                       max_fails: int, salt: bytes, pool: int = 100):
    """Сценарий rl-block: жертва victim (член группы, пароль correct).
    1 запрос верной пары (прогрев кэша), затем max_fails неверных попыток
    (достижение порога, блокировка), затем чередование неверных попыток
    (401 без AD во время блокировки) и запросов верной пары (кэшированный
    200 — следствие ред. 1.14: попадание в кэш не проверяет RL).
    """
    cache_ok = TTLCache(10000, 300.0)
    cache_fail = TTLCache(10000, 60.0)
    rl = LoginRateLimiter(max_fails, 60.0, 30.0)
    pipe = Pipeline(ad, cache_ok, cache_fail, rl, salt)

    lat = []
    codes_expected = Counter()
    interval = 1.0 / rps
    start = time.perf_counter()

    async def do(login, pw):
        t0 = time.perf_counter()
        await pipe.request(login, pw)
        lat.append((time.perf_counter() - t0) * 1000.0)

    # прогрев верной пары жертвы
    await do("victim", "correct")
    codes_expected["200"] += 1
    # достижение порога
    for _ in range(max_fails):
        await do("victim", "wrong")
    codes_expected["401"] += max_fails
    # основная фаза: чередование неверных и верных (кэшированных)
    remaining = total - 1 - max_fails
    for j in range(remaining):
        target = start + (j + 1 + max_fails) * interval
        now = time.perf_counter()
        if now < target:
            await asyncio.sleep(target - now)
        if j % 2 == 0:
            await do("victim", "wrong")
            codes_expected["401"] += 1
        else:
            await do("victim", "correct")
            codes_expected["200"] += 1
    elapsed = time.perf_counter() - start
    return lat, elapsed, pipe, codes_expected


def make_pipe(args, salt: bytes):
    cache_ok = cache_fail = None
    if args.cache:
        cache_ok = TTLCache(10000, 300.0)
        cache_fail = TTLCache(10000, 60.0)
    rl = LoginRateLimiter(0, 0, 0)  # в hot-сценариях RL не включается
    ad = AdStub(args.ad_delay_us, args.members)
    return Pipeline(ad, cache_ok, cache_fail, rl, salt), ad


async def main_async(args):
    salt = args.salt.encode()
    results = {}

    if args.scenario == "rl-block":
        ad = AdStub(args.ad_delay_us, args.members)
        lat, elapsed, pipe, expected = await run_rl_block(
            None, ad, args.rps, args.total, args.rl_max_fails, salt)
        results = {
            "scenario": "rl-block", "rps_target": args.rps, "total": args.total,
            "achieved_rps": round(args.total / elapsed, 1),
            "codes": dict(sorted(pipe.codes.items())),
            "codes_expected": dict(sorted(expected.items())),
            "ad_calls": pipe.ad_calls,
            "latency_ms": {
                "p50": round(percentile(sorted(lat), 50), 3),
                "p95": round(percentile(sorted(lat), 95), 3),
                "p99": round(percentile(sorted(lat), 99), 3),
                "max": round(max(lat), 3) if lat else 0.0,
            },
            "ad_delay_us": args.ad_delay_us,
        }
    else:
        share = {"hot90": 0.9, "hot50": 0.5, "no-cache": 0.0}[args.scenario]
        pipe, ad = make_pipe(args, salt)
        # прогрев: в hot-сценариях пул прогревается сам при первой обкатке;
        # в no-cache кэша нет — прогрев не нужен
        if args.warm and share > 0:
            await warm_up(pipe, max(1, int(share * 100)), 0)
        lat, elapsed = await run_hot(pipe, args.scenario, args.rps,
                                     args.total, share, args.pool)
        results = {
            "scenario": args.scenario, "rps_target": args.rps, "total": args.total,
            "achieved_rps": round(args.total / elapsed, 1),
            "codes": dict(sorted(pipe.codes.items())),
            "ad_calls": pipe.ad_calls,
            "latency_ms": {
                "p50": round(percentile(sorted(lat), 50), 3),
                "p95": round(percentile(sorted(lat), 95), 3),
                "p99": round(percentile(sorted(lat), 99), 3),
                "max": round(max(lat), 3) if lat else 0.0,
            },
            "ad_delay_us": args.ad_delay_us,
            "cache_enabled": bool(args.cache),
        }

    out = json.dumps(results, ensure_ascii=False, indent=2)
    print(out)
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
        print(f"Отчёт: {args.out}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", required=True,
                    choices=["hot90", "hot50", "no-cache", "rl-block"])
    ap.add_argument("--rps", type=float, default=10000.0)
    ap.add_argument("--total", type=int, default=100000)
    ap.add_argument("--ad-delay-us", type=float, default=30.0,
                    help="задержка заглушки AD, мкс (< 1000 — busy-wait, >= 1000 — sleep)")
    ap.add_argument("--pool", type=int, default=100,
                    help="размер прогретого пула попаданий")
    ap.add_argument("--cache", action="store_true", default=False)
    ap.add_argument("--warm", action="store_true", default=False)
    ap.add_argument("--rl-max-fails", type=int, default=3)
    ap.add_argument("--members", type=str,
                    default=",".join([f"warm{i:06d}" for i in range(100)]
                                     + ["victim"] + [f"user{i:06d}" for i in range(100)]),
                    help="логины-члены группы через запятую")
    ap.add_argument("--salt", default="0123456789abcdef0123456789abcdef")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    # в hot-сценариях кэш обязателен (иначе профиль бессмыслен)
    if args.scenario in ("hot90", "hot50") and not args.cache:
        args.cache = True
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()
