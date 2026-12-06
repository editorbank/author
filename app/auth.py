import asyncio
import base64
import hashlib
import time
from dataclasses import dataclass
from threading import Lock
from typing import Optional, Tuple

from aiohttp import web

from .config import Config
from .cache import TTLCache
from .ldap_client import LDAPClient, LDAPInvalidCredentials, LDAPUnavailable


@dataclass
class Credentials:
    login: str
    password: str


def normalize_login(login: str) -> str:
    # If login contains '\', take part after last '\'; then if remainder contains '@', take before first '@'.
    if "\\" in login:
        login = login.rsplit("\\", 1)[-1]
    if "@" in login:
        login = login.split("@", 1)[0]
    return login.lower()


def hash_key(salt: str, normalized_login: str, password: str) -> bytes:
    data = (
        salt.encode("utf-8")
        + b"\x00"
        + normalized_login.encode("utf-8")
        + b"\x00"
        + password.encode("utf-8")
    )
    return hashlib.sha256(data).digest()


def parse_basic(auth_header: Optional[str]) -> Optional[Credentials]:
    if not auth_header:
        return None
    if len(auth_header) < 6 or auth_header[:6].lower() != "basic ":
        return None
    encoded = auth_header[6:].strip()
    if not encoded:
        return None
    decoded = None
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(encoded.encode("ascii"), validate=False)
            break
        except Exception:
            decoded = None
    if decoded is None:
        return None
    try:
        s = decoded.decode("utf-8")
    except UnicodeDecodeError:
        try:
            s = decoded.decode("latin-1")
        except Exception:
            return None
    if ":" not in s:
        return None
    login, password = s.split(":", 1)
    if not login or not password:
        return None
    return Credentials(login=login, password=password)


class RateLimiter:
    def __init__(self, max_fails: int, window_sec: int, block_sec: int):
        self.max_fails = max_fails
        self.window_sec = float(window_sec)
        self.block_sec = float(block_sec)
        self._lock = Lock()
        self._state = {}  # login -> [count, window_start, blocked_until]

    def is_blocked(self, login: str, now: Optional[float] = None) -> bool:
        ts = time.monotonic() if now is None else now
        with self._lock:
            st = self._state.get(login)
            if not st:
                return False
            blocked_until = st[2]
            if blocked_until > ts:
                return True
            if blocked_until != 0 and blocked_until <= ts:
                del self._state[login]
            return False

    def register_failure(self, login: str, now: Optional[float] = None) -> None:
        ts = time.monotonic() if now is None else now
        with self._lock:
            st = self._state.get(login)
            if st is None:
                st = [0, ts, 0.0]
                self._state[login] = st
            count, window_start, blocked_until = st
            if blocked_until > ts:
                return
            if window_start == 0 or (ts - window_start) > self.window_sec:
                count = 0
                window_start = ts
                blocked_until = 0.0
            count += 1
            if count >= self.max_fails:
                blocked_until = ts + self.block_sec
                count = 0
                window_start = 0.0
            st[0], st[1], st[2] = count, window_start, blocked_until


class AuthService:
    def __init__(self, cfg: Config, ldap_client: LDAPClient):
        self.cfg = cfg
        self.ldap = ldap_client
        self.ok_cache = TTLCache(cfg.cache_ok_size, cfg.cache_ok_ttl) if cfg.cache_ok_enabled else None
        self.fail_cache = TTLCache(cfg.cache_fail_size, cfg.cache_fail_ttl) if cfg.cache_fail_enabled else None
        self.rate_limiter = RateLimiter(cfg.rl_max_fails, cfg.rl_window_sec, cfg.rl_block_sec) if cfg.rl_enabled else None

    async def authenticate_request(self, request: web.Request) -> int:
        creds, found, _disabled_present = await self._extract_credentials(request)
        if not found:
            return 400

        if len(creds.login) > self.cfg.login_max_len or len(creds.password) > self.cfg.password_max_len:
            return 400

        normalized = normalize_login(creds.login)
        if normalized == "":
            return 400

        key = hash_key(self.cfg.hash_salt, normalized, creds.password)

        # Step 5: cache check before rate limiting (TZ 1.14)
        if self.ok_cache is not None and self.ok_cache.get(key) is True:
            return 200
        if self.fail_cache is not None and self.fail_cache.get(key) is not None:
            return 401

        # Step 6: rate limit check only on cache miss
        if self.rate_limiter is not None and self.rate_limiter.is_blocked(normalized):
            return 401

        try:
            loop = asyncio.get_running_loop()
            allowed = await loop.run_in_executor(
                None, self.ldap.authenticate, creds.login, creds.password, normalized
            )
        except LDAPInvalidCredentials:
            if self.fail_cache is not None:
                self.fail_cache.set(key, False)
            if self.rate_limiter is not None:
                self.rate_limiter.register_failure(normalized)
            return 401
        except LDAPUnavailable:
            return 503
        except Exception:
            return 503

        if allowed:
            if self.ok_cache is not None:
                self.ok_cache.set(key, True)
            return 200

        if self.fail_cache is not None:
            self.fail_cache.set(key, False)
        if self.rate_limiter is not None:
            self.rate_limiter.register_failure(normalized)
        return 401

    async def _extract_credentials(self, request: web.Request) -> Tuple[Optional[Credentials], bool, bool]:
        # 1. Basic
        basic_creds = parse_basic(request.headers.get("Authorization"))
        if self.cfg.basic_enabled and basic_creds is not None:
            return basic_creds, True, False

        # 2. Headers
        if self.cfg.headers_enabled:
            login = request.headers.get(self.cfg.header_login)
            password = request.headers.get(self.cfg.header_password)
            if login is not None and password is not None and login != "" and password != "":
                return Credentials(login=login, password=password), True, False

        # 3. Form (POST only)
        if self.cfg.form_enabled and request.method == "POST":
            try:
                data = await request.post()
            except Exception:
                data = None
            if data is not None:
                login = data.get(self.cfg.form_login_field)
                password = data.get(self.cfg.form_password_field)
                if isinstance(login, str) and isinstance(password, str) and login != "" and password != "":
                    return Credentials(login=login, password=password), True, False

        # No active credentials found.
        if (not self.cfg.basic_enabled) and basic_creds is not None:
            return None, False, True
        # If a disabled header method still has configured names, detect presence.
        if not self.cfg.headers_enabled:
            h_login = self.cfg.header_login
            h_pass = self.cfg.header_password
            if h_login and h_pass:
                login = request.headers.get(h_login)
                password = request.headers.get(h_pass)
                if login not in (None, "") and password not in (None, ""):
                    return None, False, True
        # Disabled form method with known names.
        if not self.cfg.form_enabled and request.method == "POST":
            f_login = self.cfg.form_login_field
            f_pass = self.cfg.form_password_field
            if f_login and f_pass:
                try:
                    data = await request.post()
                except Exception:
                    data = None
                if data is not None:
                    login = data.get(f_login)
                    password = data.get(f_pass)
                    if isinstance(login, str) and isinstance(password, str) and login != "" and password != "":
                        return None, False, True
        return None, False, False
