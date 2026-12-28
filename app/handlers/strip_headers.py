"""Хендлер on_response_prepare: удаление служебных заголовков ответа."""
from __future__ import annotations

from aiohttp import web


async def strip_server_headers(request: web.Request, response: web.StreamResponse) -> None:
    """Удаляет заголовки Server и Date из ответа (STRIP_SERVER_HEADERS)."""
    response.headers.popall("Server", None)
    response.headers.popall("Date", None)
