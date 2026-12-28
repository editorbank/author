"""Хендлер получения учётных данных из HTTP-заголовков."""
from __future__ import annotations

from typing import Optional, Tuple

from aiohttp import web

from ..config import Config
from .credentials import process_credentials


def extract_headers(request: web.Request) -> Optional[Tuple[str, str]]:
    cfg: Config = request.app["cfg"]
    if not (cfg.header_login and cfg.header_password):
        return None
    login = request.headers.get(cfg.header_login)
    password = request.headers.get(cfg.header_password)
    if login and password:
        return login, password
    return None


async def handle_headers(request: web.Request) -> web.Response:
    return await process_credentials(request, extract_headers(request))
