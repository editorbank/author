"""Хендлер получения учётных данных из Authorization: Basic."""
from __future__ import annotations

import base64
import binascii
from typing import Optional, Tuple

from aiohttp import web

from .credentials import process_credentials


def extract_basic(request: web.Request) -> Optional[Tuple[str, str]]:
    auth = request.headers.get("Authorization")
    if not auth:
        return None
    parts = auth.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    login, sep, password = decoded.partition(":")
    if not sep:
        return None
    return login, password


async def handle_basic(request: web.Request) -> web.Response:
    return await process_credentials(request, extract_basic(request))
