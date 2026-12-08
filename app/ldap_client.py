"""Клиент AD по LDAPS на ldap3 (ТЗ п. 4, п. 7, п. 9).

Без пула соединений (ред. 1.11): на каждый запрос-промах устанавливается
новое TLS-соединение, выполняется bind учётными данными пользователя и один
поисковый запрос с серверной проверкой членства в группах.

ldap3 — синхронная библиотека, поэтому все обращения выполняются в отдельном
потоке (asyncio.to_thread), чтобы не блокировать цикл событий.
"""
from __future__ import annotations

import asyncio
import ssl
import time
from typing import Optional

from ldap3 import SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

from .metrics import Metrics
from .normalize import escape_ldap_filter, escape_dn


class InvalidCredentials(Exception):
    """Ошибка LDAP 49: неверный логин или пароль."""


class LdapUnavailable(Exception):
    """Иная ошибка LDAP: недоступность, таймаут, отказ сертификата и т. п."""


class AdClient:
    """Синхронный клиент AD; вызывается из async-кода через authenticate()."""

    def __init__(self, ldap_url: str, base_dn: str, groups, timeout: float,
                 ca_file: Optional[str] = None, metrics: Optional[Metrics] = None):
        self.ldap_url = ldap_url
        self.base_dn = base_dn
        self.timeout = timeout
        self._metrics = metrics
        # Фильтр собирается один раз: DN групп экранируются по RFC 4514,
        # на каждый запрос подставляется только экранированный логин (ТЗ п. 8).
        group_clause = "(|" + "".join(f"(memberOf={escape_dn(g)})" for g in groups) + ")"
        self._filter_template = f"(&(objectClass=user)(sAMAccountName={{LOGIN}}){group_clause})"
        self._tls_kwargs = {"ca_certs_file": ca_file} if ca_file else {}

    # ---- синхронное ядро (выполняется в потоке) ----

    def _check_sync(self, bind_user: str, password: str, login_norm: str) -> bool:
        tls = Tls(validate=ssl.CERT_REQUIRED, **self._tls_kwargs)
        server = Server(
            self.ldap_url,
            use_ssl=True,
            tls=tls,
            connect_timeout=self.timeout,
            get_info=None,  # без чтения схемы: экономим round-trip
        )
        conn = Connection(
            server,
            user=bind_user,
            password=password,
            auto_bind=False,
            raise_exceptions=False,
            receive_timeout=self.timeout,
        )
        try:
            t0 = time.monotonic()
            try:
                bound = conn.bind()
            except LDAPException as exc:
                self._observe("author_ldap_bind_seconds", time.monotonic() - t0)
                raise LdapUnavailable(f"ldap exception: {type(exc).__name__}") from exc
            self._observe("author_ldap_bind_seconds", time.monotonic() - t0)
            if not bound:
                result = getattr(conn.result, "result", None) or {}
                code = result.get("result")
                desc = result.get("description", "")
                if code == 49 or desc == "invalidCredentials":
                    raise InvalidCredentials("invalid credentials")
                raise LdapUnavailable(f"ldap bind error: code={code} desc={desc}")

            flt = self._filter_template.replace("{LOGIN}", escape_ldap_filter(login_norm))
            t1 = time.monotonic()
            try:
                found = conn.search(
                    self.base_dn,
                    flt,
                    search_scope=SUBTREE,
                    attributes=["objectClass"],
                    size_limit=1,
                )
            except LDAPException as exc:
                self._observe("author_ldap_search_seconds", time.monotonic() - t1)
                raise LdapUnavailable(f"ldap exception: {type(exc).__name__}") from exc
            self._observe("author_ldap_search_seconds", time.monotonic() - t1)
            if not found:
                result = getattr(conn.result, "result", None) or {}
                desc = result.get("description", "")
                if desc not in ("success",):
                    raise LdapUnavailable(f"ldap search error: desc={desc}")
                return False
            return len(conn.entries) > 0
        finally:
            try:
                conn.unbind()
            except Exception:  # noqa: BLE001 — закрытие не должно маскировать результат
                pass

    def _observe(self, name: str, seconds: float) -> None:
        if self._metrics is not None:
            self._metrics.observe(name, seconds)

    # ---- асинхронная обёртка ----

    async def authenticate(self, bind_user: str, password: str, login_norm: str) -> bool:
        """True — пользователь найден фильтром членства; InvalidCredentials/LdapUnavailable."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, self._check_sync, bind_user, password, login_norm
        )
