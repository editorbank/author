"""Точка входа и сборка aiohttp-приложения (ТЗ п. 4)."""
from __future__ import annotations

import logging
import sys
from typing import Optional

from aiohttp import web

from .cache import TTLCache
from .config import Config, ConfigError, load_config
from .handlers.basic import handle_basic
from .handlers.form import handle_form
from .handlers.headers import handle_headers
from .handlers.health import handle_health
from .handlers.metrics import handle_metrics
from .handlers.strip_headers import strip_server_headers
from .ldap_client import AdClient
from .metrics import Metrics
from .ratelimit import LoginRateLimiter
from .sema_client import SemaClient

log = logging.getLogger("author")


def create_app(
    cfg: Config,
    ad_client: AdClient,
    metrics: Optional[Metrics] = None,
    sema_client: Optional[SemaClient] = None,
) -> web.Application:
    """Собирает aiohttp-приложение по готовой конфигурации."""
    app = web.Application(client_max_size=64 * 1024)
    app["cfg"] = cfg
    app["ad"] = ad_client
    app["metrics"] = metrics or Metrics(enabled=bool(cfg.metrics_path))
    if sema_client is None and cfg.sema_create_url and cfg.sema_api_key:
        sema_client = SemaClient(
            cfg.sema_create_url, cfg.sema_api_key, cfg.sema_timeout,
            metrics=app["metrics"], method=cfg.sema_method
        )
    app["sema"] = sema_client
    app["cache_ok"] = (
        TTLCache(cfg.cache_ok_size, cfg.cache_ok_ttl) if cfg.cache_ok_enabled else None
    )
    app["cache_fail"] = (
        TTLCache(cfg.cache_fail_size, cfg.cache_fail_ttl) if cfg.cache_fail_enabled else None
    )
    app["rl"] = LoginRateLimiter(cfg.rl_max_fails, cfg.rl_window, cfg.rl_block)
    if cfg.strip_server_headers:
        app.on_response_prepare.append(strip_server_headers)

    app.router.add_route("*", cfg.health_path, handle_health)
    if cfg.metrics_path:
        app.router.add_route("*", cfg.metrics_path, handle_metrics)
    if cfg.basic_active:
        app.router.add_route("*", cfg.basic_path, handle_basic)
    if cfg.headers_active:
        app.router.add_route("*", cfg.header_path, handle_headers)
    if cfg.form_active:
        app.router.add_route("*", cfg.form_path, handle_form)
    return app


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
    metrics = Metrics(enabled=bool(cfg.metrics_path))
    ad = AdClient(
        cfg.ldap_url,
        cfg.base_dn,
        cfg.groups,
        cfg.ldap_timeout,
        ca_file=cfg.ldap_ca_file,
        cert_ignore=cfg.ldap_cert_ignore,
        metrics=metrics,
        include_memberof=cfg.sema_meta_groups,
    )
    app = create_app(cfg, ad, metrics=metrics)
    log.info("service starting on port %d", cfg.port)
    web.run_app(app, host="0.0.0.0", port=cfg.port, access_log=None)

if __name__ == "__main__":
    run()
