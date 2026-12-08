"""Извлечение учётных данных (ТЗ п. 2): Basic -> HTTP-заголовки -> POST-форма."""
from __future__ import annotations

import base64
import binascii
from typing import Optional, Tuple

from aiohttp import web

from .config import Config


async def extract_credentials(request: web.Request, cfg: Config) -> Optional[Tuple[str, str]]:
    """Возвращает (логин, пароль) или None, если активные способы ничего не нашли.

    Порядок проверки фиксирован ТЗ: Basic, затем заголовки, затем форма.
    Данные из отключённых способов игнорируются. Некорректный Basic-заголовок
    считается отсутствующими данными (проверяются следующие способы).
    """
    # 1. Basic
    if cfg.basic_active:
        auth = request.headers.get("Authorization")
        if auth:
            parts = auth.split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "basic":
                try:
                    decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
                except (binascii.Error, UnicodeDecodeError):
                    decoded = None
                if decoded is not None:
                    login, sep, password = decoded.partition(":")
                    if sep:
                        return login, password

    # 2. HTTP-заголовки (оба имени заданы и непусты)
    if cfg.headers_active:
        login = request.headers.get(cfg.header_login)
        password = request.headers.get(cfg.header_password)
        if login and password:
            return login, password

    # 3. POST-форма (оба имени полей заданы и непусты)
    if cfg.form_active:
        ctype = request.headers.get("Content-Type", "")
        if "application/x-www-form-urlencoded" in ctype or "multipart/form-data" in ctype:
            try:
                data = await request.post()
            except Exception:  # noqa: BLE001 — некорректное тело не должно ронять сервис
                data = {}
            login = data.get(cfg.form_login)
            password = data.get(cfg.form_password)
            if login and password:
                return str(login), str(password)

    return None
