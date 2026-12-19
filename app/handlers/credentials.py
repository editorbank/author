"""Общий пайплайн аутентификации по извлечённым учётным данным."""
from __future__ import annotations

import hashlib
import logging
from typing import Optional, Tuple

from aiohttp import web

from ..config import Config
from ..ldap_client import AdClient, InvalidCredentials, LdapUnavailable
from ..metrics import Metrics
from ..normalize import normalize_login
from ..ratelimit import LoginRateLimiter

log = logging.getLogger("author")


async def process_credentials(
    request: web.Request, creds: Optional[Tuple[str, str]]
) -> web.Response:
    cfg: Config = request.app["cfg"]
    metrics: Metrics = request.app["metrics"]

    if creds is None:
        metrics.inc("author_requests_total", {"code": "400", "kind": "auth"})
        return web.json_response({"error": "credentials required"}, status=400)
    login_raw, password = creds

    if len(login_raw) > cfg.login_max_len or len(password) > cfg.password_max_len:
        metrics.inc("author_requests_total", {"code": "400", "kind": "auth"})
        return web.json_response({"error": "credentials too long"}, status=400)

    norm = normalize_login(login_raw)
    key = hashlib.sha256(
        cfg.salt + b"\x00" + norm.encode("utf-8") + b"\x00" + password.encode("utf-8")
    ).hexdigest()

    if cfg.cache_ok_enabled and request.app["cache_ok"].get(key) is not None:
        metrics.inc("author_cache_hits_total", {"kind": "ok"})
        metrics.inc("author_requests_total", {"code": "200", "kind": "auth"})
        return web.Response(status=200)
    if cfg.cache_fail_enabled and request.app["cache_fail"].get(key) is not None:
        metrics.inc("author_cache_hits_total", {"kind": "fail"})
        metrics.inc("author_requests_total", {"code": "401", "kind": "auth"})
        return web.Response(status=401)
    if cfg.cache_ok_enabled:
        metrics.inc("author_cache_misses_total", {"kind": "ok"})
    if cfg.cache_fail_enabled:
        metrics.inc("author_cache_misses_total", {"kind": "fail"})

    rl: LoginRateLimiter = request.app["rl"]
    if rl.is_blocked(norm):
        metrics.inc("author_requests_total", {"code": "401", "kind": "auth"})
        metrics.inc("author_rl_blocked_responses_total")
        log.info("result=401 reason=rate_limited")
        return web.Response(status=401)

    bind_user = f"{norm}@{cfg.ldap_domain}" if cfg.ldap_domain else login_raw
    ad: AdClient = request.app["ad"]
    try:
        found = await ad.authenticate(bind_user, password, norm)
    except InvalidCredentials:
        metrics.inc("author_requests_total", {"code": "401", "kind": "auth"})
        if cfg.cache_fail_enabled:
            request.app["cache_fail"].put(key, True)
        rl.record_failure(norm)
        log.info("result=401 reason=invalid_credentials")
        return web.Response(status=401)
    except LdapUnavailable as exc:
        metrics.inc("author_requests_total", {"code": "503", "kind": "auth"})
        log.info("result=503 reason=ldap_unavailable error=%s", type(exc).__name__)
        return web.json_response({"error": "ad unavailable"}, status=503)

    if found:
        metrics.inc("author_requests_total", {"code": "200", "kind": "auth"})
        if cfg.cache_ok_enabled:
            request.app["cache_ok"].put(key, True)
        return web.Response(status=200)

    metrics.inc("author_requests_total", {"code": "401", "kind": "auth"})
    if cfg.cache_fail_enabled:
        request.app["cache_fail"].put(key, True)
    rl.record_failure(norm)
    log.info("result=401 reason=not_in_groups")
    return web.Response(status=401)
