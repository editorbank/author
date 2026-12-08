import os
import secrets
import logging
from dataclasses import dataclass, field
from typing import List, Optional


def _env_bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None or val.strip() == "":
        return default
    v = val.strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    return default


def _env_int(name: str, default: Optional[int], required: bool = False) -> Optional[int]:
    val = os.environ.get(name)
    if val is None or val.strip() == "":
        if required:
            raise ValueError(f"{name} is required")
        return default
    try:
        return int(val.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc


@dataclass
class Config:
    auth_path: str = "*"
    health_path: str = "/health"
    metrics_path: str = "/metrics"

    basic_enabled: bool = True
    header_login: str = "X-Auth-User"
    header_password: str = "X-Auth-Password"
    headers_enabled: bool = True
    form_login_field: str = "user"
    form_password_field: str = "password"
    form_enabled: bool = True

    ldap_url: str = ""
    ldap_base_dn: str = ""
    ldap_domain: str = ""
    ldap_groups: List[str] = field(default_factory=list)
    ldap_timeout: int = 5

    rl_max_fails: int = 0
    rl_window_sec: int = 0
    rl_block_sec: int = 0
    rl_enabled: bool = False

    cache_ok_size: int = 0
    cache_ok_ttl: int = 0
    cache_fail_size: int = 0
    cache_fail_ttl: int = 0
    cache_ok_enabled: bool = False
    cache_fail_enabled: bool = False

    login_max_len: int = 256
    password_max_len: int = 256
    hash_salt: str = ""

    listen_host: str = "0.0.0.0"
    listen_port: int = 8080

    @classmethod
    def load(cls) -> "Config":
        cfg = cls()
        errs = []

        auth_path = os.environ.get("AUTH_PATH")
        cfg.auth_path = "*" if auth_path is None or auth_path.strip() == "" else auth_path.strip()
        health_path = os.environ.get("AUTH_HEALTH_PATH")
        cfg.health_path = "/health" if health_path is None or health_path.strip() == "" else health_path.strip()
        metrics_path = os.environ.get("AUTH_METRICS_PATH")
        cfg.metrics_path = "/metrics" if metrics_path is None or metrics_path.strip() == "" else metrics_path.strip()

        cfg.basic_enabled = _env_bool("AUTH_BASIC_ENABLED", True)

        header_login = os.environ.get("AUTH_HEADER_LOGIN")
        header_password = os.environ.get("AUTH_HEADER_PASSWORD")
        cfg.header_login = "X-Auth-User" if header_login is None else header_login.strip()
        cfg.header_password = "X-Auth-Password" if header_password is None else header_password.strip()
        cfg.headers_enabled = bool(cfg.header_login and cfg.header_password)
        if bool(cfg.header_login) != bool(cfg.header_password):
            logging.warning("only one of AUTH_HEADER_LOGIN/AUTH_HEADER_PASSWORD is set; header auth disabled")

        form_login = os.environ.get("AUTH_FORM_LOGIN_FIELD")
        form_password = os.environ.get("AUTH_FORM_PASSWORD_FIELD")
        cfg.form_login_field = "user" if form_login is None else form_login.strip()
        cfg.form_password_field = "password" if form_password is None else form_password.strip()
        cfg.form_enabled = bool(cfg.form_login_field and cfg.form_password_field)
        if bool(cfg.form_login_field) != bool(cfg.form_password_field):
            logging.warning("only one of AUTH_FORM_LOGIN_FIELD/AUTH_FORM_PASSWORD_FIELD is set; form auth disabled")

        if not cfg.basic_enabled and not cfg.headers_enabled and not cfg.form_enabled:
            logging.warning("no authentication input methods are enabled; all requests will return 400")

        cfg.ldap_url = (os.environ.get("AUTH_LDAP_URL") or "").strip()
        cfg.ldap_base_dn = (os.environ.get("AUTH_LDAP_BASE_DN") or "").strip()
        cfg.ldap_domain = (os.environ.get("AUTH_LDAP_DOMAIN") or "").strip()
        groups_raw = (os.environ.get("AUTH_LDAP_GROUPS") or "").strip()

        if not cfg.ldap_url:
            errs.append("AUTH_LDAP_URL is required")
        if not cfg.ldap_base_dn:
            errs.append("AUTH_LDAP_BASE_DN is required")
        if not groups_raw:
            errs.append("AUTH_LDAP_GROUPS is required")
        else:
            cfg.ldap_groups = [g.strip() for g in groups_raw.split(r"[:;|\n\r]+") if g.strip()]
            if not cfg.ldap_groups:
                errs.append("AUTH_LDAP_GROUPS must contain at least one group DN")

        try:
            timeout = _env_int("AUTH_TIMEOUT_LDAP", None, required=False)
            if timeout is None:
                cfg.ldap_timeout = 5
                logging.warning("AUTH_TIMEOUT_LDAP is not set; using default %s", cfg.ldap_timeout)
            elif timeout <= 0:
                errs.append("AUTH_TIMEOUT_LDAP must be a positive integer (seconds)")
            else:
                cfg.ldap_timeout = timeout
        except ValueError as exc:
            errs.append(str(exc))

        for name, attr, default in [
            ("AUTH_RL_MAX_FAILS", "rl_max_fails", 0),
            ("AUTH_RL_WINDOW_SEC", "rl_window_sec", 0),
            ("AUTH_RL_BLOCK_SEC", "rl_block_sec", 0),
            ("CACHE_OK_SIZE", "cache_ok_size", 0),
            ("CACHE_OK_TTL", "cache_ok_ttl", 0),
            ("CACHE_FAIL_SIZE", "cache_fail_size", 0),
            ("CACHE_FAIL_TTL", "cache_fail_ttl", 0),
            ("AUTH_LOGIN_MAX_LEN", "login_max_len", 256),
            ("AUTH_PASSWORD_MAX_LEN", "password_max_len", 256),
        ]:
            try:
                val = _env_int(name, default, required=False)
            except ValueError as exc:
                errs.append(str(exc))
                continue
            if val is None or val < 0:
                errs.append(f"{name} must be >= 0")
            else:
                setattr(cfg, attr, val)

        if cfg.login_max_len <= 0:
            errs.append("AUTH_LOGIN_MAX_LEN must be a positive integer")
        if cfg.password_max_len <= 0:
            errs.append("AUTH_PASSWORD_MAX_LEN must be a positive integer")

        cfg.rl_enabled = cfg.rl_max_fails > 0
        if cfg.rl_enabled:
            if cfg.rl_window_sec <= 0:
                errs.append("AUTH_RL_WINDOW_SEC must be a positive integer when rate limiting is enabled")
            if cfg.rl_block_sec <= 0:
                errs.append("AUTH_RL_BLOCK_SEC must be a positive integer when rate limiting is enabled")

        cfg.cache_ok_enabled = cfg.cache_ok_size > 0 and cfg.cache_ok_ttl > 0
        cfg.cache_fail_enabled = cfg.cache_fail_size > 0 and cfg.cache_fail_ttl > 0
        if not cfg.cache_ok_enabled and not cfg.cache_fail_enabled:
            logging.warning("cache is disabled (default or incomplete settings); every request will query AD")
        else:
            if (cfg.cache_ok_size > 0) != (cfg.cache_ok_ttl > 0):
                logging.warning("success cache partially configured and therefore disabled; set both CACHE_OK_SIZE and CACHE_OK_TTL > 0")
            if (cfg.cache_fail_size > 0) != (cfg.cache_fail_ttl > 0):
                logging.warning("fail cache partially configured and therefore disabled; set both CACHE_FAIL_SIZE and CACHE_FAIL_TTL > 0")

        cfg.hash_salt = os.environ.get("AUTH_HASH_SALT")
        if cfg.hash_salt is None or cfg.hash_salt == "":
            cfg.hash_salt = secrets.token_hex(32)
            logging.warning("AUTH_HASH_SALT is not set; generated ephemeral salt, cache will reset on restart")
        elif len(cfg.hash_salt) < 16:
            errs.append("AUTH_HASH_SALT must be at least 16 characters")

        listen_addr = (os.environ.get("AUTH_LISTEN_ADDR") or ":8080").strip()
        if ":" in listen_addr:
            host, port_s = listen_addr.rsplit(":", 1)
            cfg.listen_host = host or "0.0.0.0"
            try:
                cfg.listen_port = int(port_s)
            except ValueError:
                errs.append("AUTH_LISTEN_ADDR has invalid port")
        else:
            errs.append("AUTH_LISTEN_ADDR must be in host:port form")

        if errs:
            raise ValueError("; ".join(errs))
        return cfg
