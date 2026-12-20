"""Клиент AD по LDAPS на ldap3 (ТЗ п. 4, п. 7, п. 9).

Без пула соединений (ред. 1.11): на каждый запрос-промах устанавливается
новое TLS-соединение, выполняется bind учётными данными пользователя и один
поисковый запрос с серверной проверкой членства в группах.

ldap3 — синхронная библиотека, поэтому все обращения выполняются в отдельном
потоке (asyncio.to_thread), чтобы не блокировать цикл событий.
"""
from __future__ import annotations

import asyncio
import logging
import ssl
import time
from typing import List, Optional, Tuple

from ldap3 import SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

from .metrics import Metrics
from .normalize import escape_ldap_filter, escape_dn
import os
from ldap3.utils.log import set_library_log_detail_level, OFF, ERROR, BASIC, PROTOCOL, NETWORK, EXTENDED #, EXTENDED,PROTOCOL,NETWORK
ldap3_log_level = (os.environ.get('LDAP3_LOG_LEVEL') or '').strip().upper()
ldap3_log_levels = {"OFF":OFF, "ERROR":ERROR, "BASIC":BASIC, "PROTOCOL":PROTOCOL, "NETWORK":NETWORK, "EXTENDED":EXTENDED}

if ldap3_log_level and ldap3_log_level in ldap3_log_levels:
    set_library_log_detail_level(ldap3_log_levels[ldap3_log_level])

logger = logging.getLogger(__name__)


class InvalidCredentials(Exception):
    """Ошибка LDAP 49: неверный логин или пароль."""


class LdapUnavailable(Exception):
    """Иная ошибка LDAP: недоступность, таймаут, отказ сертификата и т. п."""


class AdClient:
    """Синхронный клиент AD; вызывается из async-кода через authenticate()."""

    def __init__(self, ldap_url: str, base_dn: str, groups, timeout: int,
                 ca_file: Optional[str] = None, cert_ignore: bool = False,
                 metrics: Optional[Metrics] = None, include_memberof: bool = False):
        self.ldap_url = ldap_url
        self.base_dn = base_dn
        self.groups = groups
        self.timeout = int(timeout)
        self._metrics = metrics
        self._include_memberof = include_memberof
        # Фильтр собирается один раз: DN групп экранируются по RFC 4514,
        # на каждый запрос подставляется только экранированный логин (ТЗ п. 8).
        group_clause = "(|" + "".join(f"(memberOf={escape_dn(g)})" for g in groups) + ")"
        self._filter_template = f"(&(objectClass=user)(sAMAccountName={{LOGIN}}){group_clause})"
        try:
            _tls_kwargs = {
                "validate": ssl.CERT_REQUIRED
                 }
            if ca_file:
                _tls_kwargs["ca_certs_file"] = ca_file
            if cert_ignore:
                _tls_kwargs["validate"] = ssl.CERT_NONE
            logger.debug("LDAP TLS(%s)", _tls_kwargs)
            self.tls = Tls(**_tls_kwargs)
        except Exception as exc:    
            logger.warning("LDAP TLS(%s) exception: %s", _tls_kwargs, exc)

    # ---- синхронное ядро (выполняется в потоке) ----

    def _check_sync(self, bind_user: str, password: str, login_norm: str) -> Tuple[bool, List[str]]:
        logger.debug(
            "LDAP request: url=%s base_dn=%s bind_user=%s login=%s timeout=%s",
            self.ldap_url,
            self.base_dn,
            bind_user,
            login_norm,
            self.timeout,
        )
        server = Server(
            self.ldap_url,
            use_ssl=True,
            tls=self.tls,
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
                logger.debug("LDAP bind exception: user=%s error=%s", bind_user, exc)
                raise LdapUnavailable(f"ldap exception: {type(exc).__name__}") from exc
            self._observe("author_ldap_bind_seconds", time.monotonic() - t0)
            if not bound:
                result = getattr(conn.result, "result", None) or {}
                code = result.get("result")
                desc = result.get("description", "")
                logger.debug(
                    "LDAP bind rejected: user=%s code=%s description=%s",
                    bind_user,
                    code,
                    desc,
                )
                if code == 49 or desc == "invalidCredentials":
                    raise InvalidCredentials("invalid credentials")
                raise LdapUnavailable(f"ldap bind error: code={code} desc={desc}")
            logger.debug("LDAP bind succeeded: user=%s", bind_user)

            flt = self._filter_template.replace("{LOGIN}", escape_ldap_filter(login_norm))
            attributes = ["objectClass", "memberOf"] if self._include_memberof else ["objectClass"]
            logger.debug(
                "LDAP search: base_dn=%s filter=%s attributes=%r size_limit=1",
                self.base_dn,
                flt,
                attributes,
            )
            t1 = time.monotonic()
            try:
                found = conn.search(
                    self.base_dn,
                    flt,
                    search_scope=SUBTREE,
                    attributes=attributes,
                    size_limit=1,
                )
            except LDAPException as exc:
                self._observe("author_ldap_search_seconds", time.monotonic() - t1)
                logger.debug("LDAP search exception: user=%s filter=%s error=%s", bind_user, flt, exc)
                raise LdapUnavailable(f"ldap exception: {type(exc).__name__}") from exc
            self._observe("author_ldap_search_seconds", time.monotonic() - t1)
            if not found:
                result = getattr(conn.result, "result", None) or {}
                desc = result.get("description", "")
                logger.debug("LDAP search rejected: user=%s description=%s", bind_user, desc)
                if desc not in ("success",):
                    raise LdapUnavailable(f"ldap search error: desc={desc}")
                return False, []
            matched = len(conn.entries) > 0
            groups: List[str] = []
            if matched and self._include_memberof:
                entry = conn.entries[0]
                raw = getattr(entry, "memberOf", None)
                if raw is not None:
                    vals = raw.values if hasattr(raw, "values") else raw
                    if isinstance(vals, (list, tuple)):
                        groups = [str(v) for v in vals if str(v) in self.groups]
                    elif vals:
                        groups = [str(vals)] if str(vals) in self.groups else []
            logger.debug(
                "LDAP search completed: user=%s entries=%d matched=%s groups=%r",
                bind_user,
                len(conn.entries),
                matched,
                groups,
            )
            return matched, groups
        finally:
            try:
                conn.unbind()
            except Exception as exc:  # noqa: BLE001 — закрытие не должно маскировать результат
                logger.debug("LDAP unbind failed: url=%s error=%s", self.ldap_url, exc)

    def _observe(self, name: str, seconds: float) -> None:
        if self._metrics is not None:
            self._metrics.observe(name, seconds)

    # ---- асинхронная обёртка ----

    async def authenticate(
        self, bind_user: str, password: str, login_norm: str
    ) -> Tuple[bool, List[str]]:
        """(found, groups) — пользователь найден фильтром членства; InvalidCredentials/LdapUnavailable."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, self._check_sync, bind_user, password, login_norm
        )
