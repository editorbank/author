import logging
import ssl
from typing import List

from ldap3 import Server, Connection, Tls, SUBTREE, NONE
from ldap3.core.exceptions import (
    LDAPInvalidCredentialsResult,
    LDAPException,
    LDAPSocketOpenError,
    LDAPCommunicationError,
    LDAPBindError,
)
from ldap3.utils.conv import escape_filter_chars


logger = logging.getLogger(__name__)


class LDAPInvalidCredentials(Exception):
    pass


class LDAPUnavailable(Exception):
    pass


class LDAPClient:
    def __init__(self, url: str, base_dn: str, groups: List[str], timeout: int, domain: str = ""):
        self.url = url
        self.base_dn = base_dn
        self.domain = (domain or "").strip()
        self.timeout = int(timeout)
        self.filter_template = self._build_filter_template(groups)

        tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT)
        self.server = Server(self.url, use_ssl=True, tls=tls, get_info=NONE, connect_timeout=self.timeout)
        logger.debug(
            "LDAP client configured: url=%s base_dn=%s groups=%s timeout=%s domain=%s",
            self.url,
            self.base_dn,
            groups,
            self.timeout,
            self.domain or "<none>",
        )

    @staticmethod
    def _build_filter_template(groups: List[str]) -> str:
        if not groups:
            raise ValueError("no groups configured")
        # DN groups are taken from config as-is (per TZ). Escape sAMAccountName at query time.
        if len(groups) == 1:
            group_part = f"(memberOf={groups[0]})"
        else:
            group_part = "(|" + "".join(f"(memberOf={g})" for g in groups) + ")"
        return "(&(objectClass=user)(sAMAccountName=%s)" + group_part + ")"

    def _bind_identity(self, normalized_login: str, raw_login: str) -> str:
        # TZ 1.12/1.14: bind uses normalized login (lowercase sAMAccountName).
        # If AUTH_LDAP_DOMAIN is set, bind as user@domain. Domain from client is ignored.
        if self.domain:
            return f"{normalized_login}@{self.domain}"
        return raw_login

    def authenticate(self, raw_login: str, password: str, normalized_login: str) -> bool:
        escaped_login = escape_filter_chars(normalized_login)
        search_filter = self.filter_template % escaped_login
        bind_identity = self._bind_identity(normalized_login, raw_login)
        conn = None
        logger.debug("LDAP bind: url=%s user=%s", self.url, bind_identity)
        try:
            conn = Connection(
                self.server,
                user=bind_identity,
                password=password,
                auto_bind=False,
                receive_timeout=self.timeout,
                lazy=False,
                read_only=True,
            )
            try:
                ok = conn.bind()
            except LDAPInvalidCredentialsResult as exc:
                logger.debug("LDAP bind rejected: user=%s error=%s", bind_identity, exc)
                raise LDAPInvalidCredentials("invalid credentials") from exc
            except (LDAPSocketOpenError, LDAPCommunicationError) as exc:
                logger.debug("LDAP bind communication error: user=%s error=%s", bind_identity, exc)
                raise LDAPUnavailable(str(exc)) from exc
            except LDAPBindError as exc:
                desc = (conn.result or {}).get("description", "") if conn else ""
                msg = str(exc)
                logger.debug("LDAP bind error: user=%s description=%s error=%s", bind_identity, desc, msg)
                if desc in ("invalidCredentials", "invalidDNSyntax", "inappropriateAuthentication", "unwillingToPerform") or "invalidCredentials" in msg:
                    raise LDAPInvalidCredentials("invalid credentials") from exc
                raise LDAPUnavailable(msg) from exc
            except LDAPException as exc:
                desc = (conn.result or {}).get("description", "") if conn else ""
                msg = str(exc)
                logger.debug("LDAP bind exception: user=%s description=%s error=%s", bind_identity, desc, msg)
                if desc in ("invalidCredentials", "invalidDNSyntax", "inappropriateAuthentication", "unwillingToPerform") or "invalidCredentials" in msg:
                    raise LDAPInvalidCredentials("invalid credentials") from exc
                raise LDAPUnavailable(msg) from exc

            if not ok:
                desc = (conn.result or {}).get("description", "")
                logger.debug("LDAP bind failed: user=%s description=%s", bind_identity, desc)
                if desc in ("invalidCredentials", "invalidDNSyntax", "inappropriateAuthentication", "unwillingToPerform"):
                    raise LDAPInvalidCredentials("invalid credentials")
                raise LDAPUnavailable(f"bind failed: {desc}")

            attributes=["1.1"]
            logger.debug("LDAP bind succeeded: user=%s", bind_identity)
            logger.debug(
                "LDAP search: base=%s filter=%s scope=SUBTREE attributes=%s size_limit=1",
                self.base_dn,
                search_filter,
                attributes
            )
            try:
                conn.search(
                    search_base=self.base_dn,
                    search_filter=search_filter,
                    search_scope=SUBTREE,
                    attributes=attributes,
                    size_limit=1,
                    time_limit=int(self.timeout) if self.timeout >= 1 else 1,
                )
            except (LDAPSocketOpenError, LDAPCommunicationError) as exc:
                logger.debug("LDAP search communication error: user=%s error=%s", bind_identity, exc)
                raise LDAPUnavailable(str(exc)) from exc
            except LDAPInvalidCredentialsResult as exc:
                logger.debug("LDAP search rejected: user=%s error=%s", bind_identity, exc)
                raise LDAPInvalidCredentials("invalid credentials") from exc
            except LDAPException as exc:
                logger.debug("LDAP search exception: user=%s error=%s", bind_identity, exc)
                raise LDAPUnavailable(str(exc)) from exc

            count_entries = len(conn.entries)
            logger.debug("LDAP search completed: user=%s count_entries=%s", bind_identity, count_entries)
            return count_entries > 0
        except (LDAPInvalidCredentials, LDAPUnavailable) as exc:
            logger.debug("LDAP authentication failed: user=%s error=%s", bind_identity, exc)
            raise
        except (LDAPSocketOpenError, LDAPCommunicationError, OSError) as exc:
            logger.debug("LDAP connection error: user=%s error=%s", bind_identity, exc)
            raise LDAPUnavailable(str(exc)) from exc
        except Exception as exc:
            logger.debug("LDAP unexpected error: user=%s error=%s", bind_identity, exc)
            raise LDAPUnavailable(str(exc)) from exc
        finally:
            if conn is not None:
                logger.debug("LDAP unbind: url=%s", self.url)
                try:
                    conn.unbind()
                except Exception as exc:
                    logger.debug("LDAP unbind failed: url=%s error=%s", self.url, exc)
                    try:
                        conn.close()
                    except Exception as close_exc:
                        logger.debug("LDAP close failed: url=%s error=%s", self.url, close_exc)
