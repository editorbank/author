"""Хендлер получения учётных данных из POST-формы."""
from __future__ import annotations

from typing import Optional, Tuple

from aiohttp import web

from ..config import Config
from .credentials import process_credentials


async def extract_form(request: web.Request) -> Optional[Tuple[str, str]]:
    cfg: Config = request.app["cfg"]
    if not (cfg.form_login and cfg.form_password):
        return None
    ctype = request.headers.get("Content-Type", "")
    if "application/x-www-form-urlencoded" not in ctype and "multipart/form-data" not in ctype:
        return None
    try:
        data = await request.post()
    except Exception:  # noqa: BLE001 — некорректное тело не должно ронять сервис
        return None
    login = data.get(cfg.form_login)
    password = data.get(cfg.form_password)
    if login and password:
        return str(login), str(password)
    return None


async def handle_form(request: web.Request) -> web.Response:
    return await process_credentials(request, await extract_form(request))
