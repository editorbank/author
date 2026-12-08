"""HTTP-генератор нагрузки для end-to-end прогона в реальной среде.

Открытый цикл с пейсированием: запросы отправляются по плановому расписанию
независимо от получения ответов; число одновременно неотвеченных запросов
ограничено semaphore. Требует aiohttp (входит в requirements.txt сервиса).

Для 10 000 rps генератору нужен один мощный хост или 2-3 машины — иначе
узким местом станет сам генератор (см. doc/loadtest_plan.md).

Сценарии: hot90, hot50, no-cache, rl-block, no-creds (400 без данных).

Запуск:
    python3 tools/loadtest.py --target http://auth-svc:8080 --scenario hot90 \
        --rps 10000 --duration 300 --out report_hot90.json
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import random
import time
from collections import Counter

import aiohttp


def percentile(sorted_lat: list, p: float) -> float:
    if not sorted_lat:
        return 0.0
    idx = min(len(sorted_lat) - 1, int(p / 100.0 * (len(sorted_lat) - 1) + 0.5))
    return sorted_lat[idx]


def basic_header(login: str, pw: str) -> dict:
    return {"Authorization": "Basic " +
            base64.b64encode(f"{login}:{pw}".encode()).decode()}


class Scenario:
    """Генератор пар для сценария. Прогрев — отдельным проходом warm()."""

    def __init__(self, name: str, share_hits: float = 0.0, pool: int = 100):
        self.name = name
        self.share_hits = share_hits
        self.pool = pool
        self._i_hit = 0
        self._i_miss = 0

    def warm(self):
        """Прогрев кэша сервиса верными парами прогретого пула."""
        return [(f"warm{i:06d}", "WarmPass1!") for i in range(self.pool)]

    def next_request(self):
        if random.random() < self.share_hits:
            login, pw = f"warm{self._i_hit % self.pool:06d}", "WarmPass1!"
            self._i_hit += 1
        else:
            login, pw = f"user{self._i_miss:06d}", "WrongPass"
            self._i_miss += 1
        return login, pw


async def run(args) -> dict:
    connector = aiohttp.TCPConnector(limit=args.concurrency, limit_per_host=args.concurrency)
    timeout = aiohttp.ClientTimeout(total=args.request_timeout)
    sem = asyncio.Semaphore(args.concurrency)
    scen = Scenario(args.scenario,
                    share_hits={"hot90": 0.9, "hot50": 0.5, "no-cache": 0.0,
                                "rl-block": 0.0, "no-creds": 0.0}[args.scenario],
                    pool=args.pool)

    lat: list = []
    codes: Counter = Counter()
    total = int(args.rps * args.duration)
    interval = 1.0 / args.rps
    done = asyncio.Event()

    async def one(login: str, pw: str):
        async with sem:
            t0 = time.perf_counter()
            try:
                async with session.post(args.target, headers=basic_header(login, pw)) as r:
                    await r.read()
                    codes[r.status] += 1
            except Exception:
                codes["error"] += 1
            lat.append((time.perf_counter() - t0) * 1000.0)

    async def pacer():
        start = time.perf_counter()
        tasks = []
        for i in range(total):
            target = start + i * interval
            now = time.perf_counter()
            if now < target:
                await asyncio.sleep(target - now)
            if args.scenario == "no-creds":
                tasks.append(asyncio.create_task(one("", "")))
            else:
                login, pw = scen.next_request()
                tasks.append(asyncio.create_task(one(login, pw)))
        await asyncio.gather(*tasks)
        done.set()

    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        # прогрев кэша сервиса
        for login, pw in scen.warm():
            async with session.post(args.target, headers=basic_header(login, pw)) as r:
                await r.read()
        start = time.perf_counter()
        await asyncio.wait_for(pacer(), timeout=args.duration + 120)
        elapsed = time.perf_counter() - start

    report = {
        "scenario": args.scenario,
        "target": args.target,
        "rps_target": args.rps,
        "duration": args.duration,
        "total": total,
        "achieved_rps": round(total / elapsed, 1) if elapsed else 0.0,
        "codes": dict(sorted(codes.items())),
        "latency_ms": {
            "p50": round(percentile(sorted(lat), 50), 3),
            "p95": round(percentile(sorted(lat), 95), 3),
            "p99": round(percentile(sorted(lat), 99), 3),
            "max": round(max(lat), 3) if lat else 0.0,
        },
        "inflight_limit": args.concurrency,
    }
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True, help="URL аутентификационного эндпоинта")
    ap.add_argument("--scenario", required=True,
                    choices=["hot90", "hot50", "no-cache", "rl-block", "no-creds"])
    ap.add_argument("--rps", type=float, default=10000.0)
    ap.add_argument("--duration", type=float, default=300.0)
    ap.add_argument("--pool", type=int, default=100, help="размер прогретого пула")
    ap.add_argument("--concurrency", type=int, default=2000,
                    help="максимум одновременно неотвеченных запросов")
    ap.add_argument("--request-timeout", type=float, default=10.0)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    report = asyncio.run(run(args))
    out = json.dumps(report, ensure_ascii=False, indent=2)
    print(out)
    if args.out:
        from pathlib import Path
        Path(args.out).write_text(out, encoding="utf-8")
        print(f"Отчёт: {args.out}")


if __name__ == "__main__":
    main()
