"""Точка входа и обработчики aiohttp (ТЗ п. 4 — алгоритм обработки запроса)."""
from __future__ import annotations

import hashlib
import logging
import sys

from aiohttp import web

from .cache import TTLCache
from .config import Config, ConfigError, load_config
from .extraction import extract_credentials
from .ldap_client import AdClient, InvalidCredentials, LdapUnavailable
from .metrics import Metrics
from .normalize import normalize_login  # noqa: F401 (реэкспорт для тестов)
from .ratelimit import LoginRateLimiter

log = logging.getLogger("author")


def create_app(cfg: Config, ad_client: AdClient, metrics: Optional[Metrics] = None) -> web.Application:
    """Собирает aiohttp-приложение по готовой конфигурации."""
    app = web.Application(client_max_size=64 * 1024)
    app["cfg"] = cfg
    app["ad"] = ad_client
    app["metrics"] = metrics or Metrics(enabled=cfg.metrics_enabled)
    app["cache_ok"] = (
        TTLCache(cfg.cache_ok_size, cfg.cache_ok_ttl) if cfg.cache_ok_enabled else None
    )
    app["cache_fail"] = (
        TTLCache(cfg.cache_fail_size, cfg.cache_fail_ttl) if cfg.cache_fail_enabled else None
    )
    app["rl"] = LoginRateLimiter(cfg.rl_max_fails, cfg.rl_window, cfg.rl_block)
    if cfg.strip_server_headers:
        app.on_response_prepare.append(strip_server_headers)
    app.router.add_route("*", "/{tail:.*}", handle)
    return app


async def strip_server_headers(request: web.Request, response: web.StreamResponse) -> None:
    """Удаляет заголовки Server и Date из ответа (STRIP_SERVER_HEADERS)."""
    response.headers.popall("Server", None)
    response.headers.popall("Date", None)


async def handle(request: web.Request) -> web.Response:
    cfg: Config = request.app["cfg"]
    metrics: Metrics = request.app["metrics"]
    path = request.path

    # Шаг 1: маршрутизация
    if path == cfg.health_path:
        metrics.inc("author_requests_total", {"code": "200", "kind": "health"})
        return web.json_response({"status": "ok"})
    if cfg.metrics_enabled and path == cfg.metrics_path:
        return web.Response(
            text=metrics.render(), content_type="text/plain", charset="utf-8"
        )
    if cfg.auth_path != "*" and path != cfg.auth_path:
        metrics.inc("author_requests_total", {"code": "404", "kind": "auth"})
        return web.json_response({"error": "not found"}, status=404)

    # Шаг 2: извлечение учётных данных
    creds = await extract_credentials(request, cfg)
    if creds is None:
        metrics.inc("author_requests_total", {"code": "400", "kind": "auth"})
        return web.json_response({"error": "credentials required"}, status=400)
    login_raw, password = creds

    # Шаг 3: ограничения длины (по переданной форме логина)
    if len(login_raw) > cfg.login_max_len or len(password) > cfg.password_max_len:
        metrics.inc("author_requests_total", {"code": "400", "kind": "auth"})
        return web.json_response({"error": "credentials too long"}, status=400)

    # Шаг 4: нормализация и хэш-ключ кэша
    norm = normalize_login(login_raw)
    key = hashlib.sha256(
        cfg.salt + b"\x00" + norm.encode("utf-8") + b"\x00" + password.encode("utf-8")
    ).hexdigest()

    # Шаг 5: кэш (до rate limiting, ред. 1.14)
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

    # Шаг 6: rate limiting (после промаха кэша)
    rl: LoginRateLimiter = request.app["rl"]
    if rl.is_blocked(norm):
        metrics.inc("author_requests_total", {"code": "401", "kind": "auth"})
        metrics.inc("author_rl_blocked_responses_total")
        log.info("result=401 reason=rate_limited")
        return web.Response(status=401)

    # Шаг 7: bind к AD учётными данными пользователя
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

    # Шаг 8: результат поиска членства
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


def _setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )


def run() -> None:
    try:
        cfg, warnings = load_config()
    except ConfigError as exc:
        _setup_logging("INFO")
        log.error("ошибка конфигурации: %s", exc)
        sys.exit(2)
    _setup_logging(cfg.log_level)
    for wtext in warnings:
        log.warning(wtext)
    metrics = Metrics(enabled=cfg.metrics_enabled)
    ad = AdClient(
        cfg.ldap_url,
        cfg.base_dn,
        cfg.groups,
        cfg.ldap_timeout,
        ca_file=cfg.ldap_ca_file,
        cert_ignore=cfg.ldap_cert_ignore,
        metrics=metrics,
    )
    app = create_app(cfg, ad, metrics=metrics)
    log.info("service starting on port %d", cfg.port)
    web.run_app(app, host="0.0.0.0", port=cfg.port, access_log=None)

if __name__ == "__main__":
    run()
