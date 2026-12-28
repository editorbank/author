"""Хендлер health-check."""
from __future__ import annotations

from aiohttp import web

from ..metrics import Metrics


async def handle_health(request: web.Request) -> web.Response:
    metrics: Metrics = request.app["metrics"]
    metrics.inc("author_requests_total", {"code": "200", "kind": "health"})
    return web.json_response({"status": "ok"})
