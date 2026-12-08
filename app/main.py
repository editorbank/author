import logging
import os
from aiohttp import web

from .config import Config
from .ldap_client import LDAPClient
from .auth import AuthService


def setup_logging() -> None:
    level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s %(levelname)s %(message)s",
    )


async def handle_health(request: web.Request) -> web.Response:
    return web.Response(status=200, text="ok\n")


async def strip_server_headers(request: web.Request, response: web.StreamResponse) -> None:
    response.headers.popall("Server", None)
    response.headers.popall("Date", None)


def _is_auth_path(request_path: str, auth_path: str) -> bool:
    if auth_path == "*":
        return True
    return request_path == auth_path


def create_app() -> web.Application:
    setup_logging()
    cfg = Config.load()
    ldap_client = LDAPClient(cfg.ldap_url, cfg.ldap_base_dn, cfg.ldap_groups, cfg.ldap_timeout, cfg.ldap_domain)
    auth_service = AuthService(cfg, ldap_client)

    async def handle_request(request: web.Request) -> web.Response:
        path = request.path
        if path == cfg.health_path:
            return web.Response(status=200, text="ok\n")
        # metrics path is reserved; metrics are optional/not implemented -> 404 unless it is auth path
        if path == cfg.metrics_path and cfg.metrics_path != cfg.auth_path and cfg.auth_path != "*":
            return web.Response(status=404)
        if _is_auth_path(path, cfg.auth_path):
            # prevent accidental auth handling on reserved paths when AUTH_PATH="*"
            if path == cfg.health_path or path == cfg.metrics_path:
                if path == cfg.health_path:
                    return web.Response(status=200, text="ok\n")
                return web.Response(status=404)
            status = await auth_service.authenticate_request(request)
            return web.Response(status=status)
        return web.Response(status=404)

    app = web.Application()
    app.on_response_prepare.append(strip_server_headers)
    app["config"] = cfg
    app["auth_service"] = auth_service
    app.router.add_route("*", "/{tail:.*}", handle_request)
    return app


def main() -> None:
    app = create_app()
    cfg = app["config"]
    logging.info("author listening on %s:%s", cfg.listen_host, cfg.listen_port)
    web.run_app(app, host=cfg.listen_host, port=cfg.listen_port, access_log=None)


if __name__ == "__main__":
    main()
