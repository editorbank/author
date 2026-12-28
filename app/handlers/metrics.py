"""Хендлер метрик Prometheus."""
from __future__ import annotations

from aiohttp import web

from ..metrics import Metrics


async def handle_metrics(request: web.Request) -> web.Response:
    metrics: Metrics = request.app["metrics"]
    metrics.inc("author_requests_total", {"code": "200", "kind": "metrics"})
    return web.Response(
        text=metrics.render(), content_type="text/plain", charset="utf-8"
    )
