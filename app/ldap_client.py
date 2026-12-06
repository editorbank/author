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


class LDAPInvalidCredentials(Exception):
    pass


class LDAPUnavailable(Exception):
    pass


class LDAPClient:
    def __init__(self, url: str, base_dn: str, groups: List[str], timeout: float, domain: str = ""):
        self.url = url
        self.base_dn = base_dn
        self.domain = (domain or "").strip()
        self.timeout = float(timeout)
        self.filter_template = self._build_filter_template(groups)

        tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT)
        self.server = Server(self.url, use_ssl=True, tls=tls, get_info=NONE, connect_timeout=self.timeout)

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
        return normalized_login

    def authenticate(self, raw_login: str, password: str, normalized_login: str) -> bool:
        escaped_login = escape_filter_chars(normalized_login)
        search_filter = self.filter_template % escaped_login
        bind_identity = self._bind_identity(normalized_login, raw_login)
        conn = None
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
                raise LDAPInvalidCredentials("invalid credentials") from exc
            except (LDAPSocketOpenError, LDAPCommunicationError) as exc:
                raise LDAPUnavailable(str(exc)) from exc
            except LDAPBindError as exc:
                desc = (conn.result or {}).get("description", "") if conn else ""
                msg = str(exc)
                if desc in ("invalidCredentials", "invalidDNSyntax", "inappropriateAuthentication", "unwillingToPerform") or "invalidCredentials" in msg:
                    raise LDAPInvalidCredentials("invalid credentials") from exc
                raise LDAPUnavailable(msg) from exc
            except LDAPException as exc:
                desc = (conn.result or {}).get("description", "") if conn else ""
                msg = str(exc)
                if desc in ("invalidCredentials", "invalidDNSyntax", "inappropriateAuthentication", "unwillingToPerform") or "invalidCredentials" in msg:
                    raise LDAPInvalidCredentials("invalid credentials") from exc
                raise LDAPUnavailable(msg) from exc

            if not ok:
                desc = (conn.result or {}).get("description", "")
                if desc in ("invalidCredentials", "invalidDNSyntax", "inappropriateAuthentication", "unwillingToPerform"):
                    raise LDAPInvalidCredentials("invalid credentials")
                raise LDAPUnavailable(f"bind failed: {desc}")

            try:
                conn.search(
                    search_base=self.base_dn,
                    search_filter=search_filter,
                    search_scope=SUBTREE,
                    attributes=["dn"],
                    size_limit=1,
                    time_limit=int(self.timeout) if self.timeout >= 1 else 1,
                )
            except (LDAPSocketOpenError, LDAPCommunicationError) as exc:
                raise LDAPUnavailable(str(exc)) from exc
            except LDAPInvalidCredentialsResult as exc:
                raise LDAPInvalidCredentials("invalid credentials") from exc
            except LDAPException as exc:
                raise LDAPUnavailable(str(exc)) from exc

            return len(conn.entries) > 0
        except (LDAPInvalidCredentials, LDAPUnavailable):
            raise
        except (LDAPSocketOpenError, LDAPCommunicationError, OSError) as exc:
            raise LDAPUnavailable(str(exc)) from exc
        except Exception as exc:
            raise LDAPUnavailable(str(exc)) from exc
        finally:
            if conn is not None:
                try:
                    conn.unbind()
                except Exception:
                    try:
                        conn.close()
                    except Exception:
                        pass
