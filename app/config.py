"""Разбор и валидация конфигурации из переменных окружения (ТЗ v1.17, п. 3)."""
from __future__ import annotations

import os,re
import secrets
from dataclasses import dataclass, field
from typing import List, Optional


class ConfigError(Exception):
    """Ошибка конфигурации при старте (фатальная)."""


_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}
_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def _env_int(name: str, default: int, allow_zero: bool = True) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        raise ConfigError(f"{name}: некорректное целое значение {raw!r}")
    if val < 0:
        raise ConfigError(f"{name}: значение не может быть отрицательным ({val})")
    if val == 0 and not allow_zero:
        raise ConfigError(f"{name}: значение должно быть больше 0")
    return val


def _env_float(name: str, default: float, allow_zero: bool = True) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        val = float(raw.strip())
    except ValueError:
        raise ConfigError(f"{name}: некорректное числовое значение {raw!r}")
    if val < 0:
        raise ConfigError(f"{name}: значение не может быть отрицательным ({val})")
    if val == 0 and not allow_zero:
        raise ConfigError(f"{name}: значение должно быть больше 0")
    return val


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    low = raw.strip().lower()
    if low in _TRUE:
        return True
    if low in _FALSE:
        return False
    raise ConfigError(f"{name}: ожидалось true/false, получено {raw!r}")


def _env_log_level(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    level = raw.strip().upper()
    if level not in _LOG_LEVELS:
        raise ConfigError(
            f"{name}: неизвестный уровень {raw!r}, допустимо: {', '.join(_LOG_LEVELS)}"
        )
    return level


def _parse_groups(raw: str) -> List[str]:
    """Разбор AUTH_LDAP_GROUPS: DN групп содержат запятые, поэтому разделителями
    могут быть точка с запятой, двоеточие, вертикальная черта и переводы строк"""
    if raw is None:
        return []
    groups: List[str] = [ i.strip() for i in re.split(r"[:;|\n\r]+",raw) if i.strip() ]
    return groups


@dataclass
class Config:
    """Конфигурация сервиса. Значения по умолчанию — из таблицы п. 3 ТЗ v1.17."""

    # Маршрутизация
    health_path: str = "/health"
    metrics_path: Optional[str] = "/metrics"
    basic_path: Optional[str] = "/basic"
    header_path: Optional[str] = "/header"
    form_path: Optional[str] = "/form"
    # Способы приёма учётных данных
    header_login: Optional[str] = "X-Auth-User"
    header_password: Optional[str] = "X-Auth-Password"
    form_login: Optional[str] = "user"
    form_password: Optional[str] = "password"
    # LDAP
    ldap_url: str = ""
    base_dn: str = ""
    ldap_domain: Optional[str] = None
    groups: List[str] = field(default_factory=list)
    ldap_timeout: int = 10
    ldap_ca_file: Optional[str] = None
    ldap_cert_ignore: bool = False
    # SeMa
    sema_create_url: Optional[str] = None
    sema_api_key: Optional[str] = None
    sema_timeout: float = 3.0
    sema_meta_groups: bool = False
    sema_method: str = "POST"
    # Rate limiting
    rl_max_fails: int = 0
    rl_window: float = 0.0
    rl_block: float = 0.0
    # Кэш
    cache_ok_size: int = 0
    cache_ok_ttl: float = 0.0
    cache_fail_size: int = 0
    cache_fail_ttl: float = 0.0
    # Ограничения длины
    login_max_len: int = 256
    password_max_len: int = 256
    # Соль
    salt: bytes = b""
    # Служебные переменные вне ТЗ (см. README, раздел «Отступления от ТЗ»)
    port: int = 8080
    log_level: str = "INFO"
    strip_server_headers: bool = False

    @property
    def cache_ok_enabled(self) -> bool:
        return self.cache_ok_size > 0 and self.cache_ok_ttl > 0

    @property
    def cache_fail_enabled(self) -> bool:
        return self.cache_fail_size > 0 and self.cache_fail_ttl > 0

    @property
    def basic_active(self) -> bool:
        return bool(self.basic_path)

    @property
    def headers_active(self) -> bool:
        return bool(self.header_path and self.header_login and self.header_password)

    @property
    def form_active(self) -> bool:
        return bool(self.form_path and self.form_login and self.form_password)

    def any_method_active(self) -> bool:
        return self.basic_active or self.headers_active or self.form_active


def load_config() -> "tuple[Config, list[str]]":
    """Читает переменные окружения и валидирует конфигурацию.

    Возвращает (конфигурация, список предупреждений для лога при старте).
    Бросает ConfigError при фатальных ошибках.
    """
    warnings: List[str] = []

    def getenv_or_default(name: str, default: Optional[str]) -> Optional[str]:
        """Незаданная переменная -> дефолт; заданная пустой -> None (отключено)."""
        if name in os.environ:
            val = os.environ[name]
            return val if val != "" else None
        return default

    cfg = Config()

    cfg.health_path = getenv_or_default("AUTH_HEALTH_PATH", "/health") or "/health"
    cfg.metrics_path = getenv_or_default("AUTH_METRICS_PATH", "/metrics")
    cfg.basic_path = getenv_or_default("AUTH_BASIC_PATH", "/basic")
    cfg.header_path = getenv_or_default("AUTH_HEADER_PATH", "/header")
    cfg.form_path = getenv_or_default("AUTH_FORM_PATH", "/form")

    cfg.header_login = getenv_or_default("AUTH_HEADER_LOGIN", "X-Auth-User")
    cfg.header_password = getenv_or_default("AUTH_HEADER_PASSWORD", "X-Auth-Password")
    cfg.form_login = getenv_or_default("AUTH_FORM_LOGIN_FIELD", "user")
    cfg.form_password = getenv_or_default("AUTH_FORM_PASSWORD_FIELD", "password")

    if not cfg.any_method_active():
        warnings.append(
            "не активен ни один способ приёма учётных данных: "
            "все запросы будут получать 400 Bad Request"
        )

    ldap_url = os.environ.get("AUTH_LDAP_URL", "").strip() or None
    if not ldap_url:
        raise ConfigError("AUTH_LDAP_URL: переменная обязательна")
    if not ldap_url.strip().lower().startswith("ldaps://"):
        warnings.append(
            f"AUTH_LDAP_URL: ожидается схема ldaps://, получено {ldap_url!r}; "
            "соединение с LDAP будет небезопасным"
        )
    cfg.ldap_url = ldap_url.strip()

    base_dn = os.environ.get("AUTH_LDAP_BASE_DN", "").strip() or None
    if not base_dn:
        raise ConfigError("AUTH_LDAP_BASE_DN: переменная обязательна")
    cfg.base_dn = base_dn.strip()

    cfg.ldap_domain = os.environ.get("AUTH_LDAP_DOMAIN", "").strip() or None

    groups_raw = None
    if "AUTH_LDAP_GROUPS" in os.environ:
        groups_raw = os.environ["AUTH_LDAP_GROUPS"]
    if groups_raw is not None:
        groups_raw = groups_raw.strip() or None
    if not groups_raw:
        raise ConfigError("AUTH_LDAP_GROUPS: переменная обязательна")
    cfg.groups = _parse_groups(groups_raw)
    if not cfg.groups:
        raise ConfigError("AUTH_LDAP_GROUPS: список групп пуст")
    for g in cfg.groups:
        if not g.upper().startswith("CN="):
            warnings.append(
                f"AUTH_LDAP_GROUPS: элемент {g!r} не начинается с CN= — проверьте формат полного DN"
            )

    cfg.ldap_timeout = _env_int("AUTH_TIMEOUT_LDAP", 10, allow_zero=False)
    cfg.ldap_ca_file = os.environ.get("AUTH_LDAP_CA_FILE", "").strip() or None
    cfg.ldap_cert_ignore = not _env_bool("AUTH_LDAP_CERT_VERIFICATION", True)
    if cfg.ldap_ca_file and not os.path.isfile(cfg.ldap_ca_file):
        raise ConfigError(f"AUTH_LDAP_CA_FILE: файл не найден: {cfg.ldap_ca_file}")

    cfg.sema_create_url = os.environ.get("AUTH_SEMA_CREATE_URL", "").strip() or None
    cfg.sema_api_key = os.environ.get("AUTH_SEMA_API_KEY", "").strip() or None
    cfg.sema_timeout = _env_float("AUTH_SEMA_TIMEOUT", 3.0, allow_zero=False)
    cfg.sema_meta_groups = _env_bool("AUTH_SEMA_META_GROUPS", False)
    cfg.sema_method = os.environ.get("AUTH_SEMA_METHOD", "POST").strip().upper()
    if cfg.sema_create_url and not cfg.sema_api_key:
        raise ConfigError("AUTH_SEMA_API_KEY: обязателен при заданном AUTH_SEMA_CREATE_URL")
    if not cfg.sema_create_url:
        warnings.append("AUTH_SEMA_CREATE_URL не задан: интеграция сессий отключена!")
    elif not cfg.sema_meta_groups:
        warnings.append("AUTH_SEMA_META_GROUPS=false: мета информация о группах передаваться не будет!")
    if cfg.sema_method not in ("POST","GET"):
        raise ConfigError("Unexpected AUTH_SEMA_METHOD! Use GET or POST")

    cfg.rl_max_fails = _env_int("AUTH_RL_MAX_FAILS", 0)
    cfg.rl_window = _env_float("AUTH_RL_WINDOW_SEC", 0.0)
    cfg.rl_block = _env_float("AUTH_RL_BLOCK_SEC", 0.0)
    if cfg.rl_max_fails > 0 and (cfg.rl_window <= 0 or cfg.rl_block <= 0):
        raise ConfigError(
            "AUTH_RL_MAX_FAILS>0 требует положительных AUTH_RL_WINDOW_SEC и AUTH_RL_BLOCK_SEC"
        )

    cfg.cache_ok_size = _env_int("CACHE_OK_SIZE", 0)
    cfg.cache_ok_ttl = _env_float("CACHE_OK_TTL", 0.0)
    cfg.cache_fail_size = _env_int("CACHE_FAIL_SIZE", 0)
    cfg.cache_fail_ttl = _env_float("CACHE_FAIL_TTL", 0.0)
    if not cfg.cache_ok_enabled and not cfg.cache_fail_enabled:
        warnings.append("кэш отключён полностью: все запросы будут выполняться через AD")

    cfg.login_max_len = _env_int("AUTH_LOGIN_MAX_LEN", 256, allow_zero=False)
    cfg.password_max_len = _env_int("AUTH_PASSWORD_MAX_LEN", 256, allow_zero=False)

    salt = os.environ.get("AUTH_HASH_SALT", "").strip() or None
    if salt is not None:
        if len(salt) < 16:
            raise ConfigError("AUTH_HASH_SALT: соль должна быть не менее 16 символов")
        cfg.salt = salt.encode("utf-8")
        warnings.append(
            "AUTH_HASH_SALT задана принудительно"
        )
    else:
        cfg.salt = secrets.token_hex(16).encode("utf-8")

    cfg.port = _env_int("AUTH_PORT", 8080, allow_zero=False)
    cfg.log_level = _env_log_level("LOG_LEVEL", "INFO")
    cfg.strip_server_headers = _env_bool("STRIP_SERVER_HEADERS", False)

    configured = {
        "AUTH_HEALTH_PATH": cfg.health_path,
        "AUTH_METRICS_PATH": cfg.metrics_path,
        "AUTH_BASIC_PATH": cfg.basic_path if cfg.basic_active else None,
        "AUTH_HEADER_PATH": cfg.header_path if cfg.headers_active else None,
        "AUTH_FORM_PATH": cfg.form_path if cfg.form_active else None,
    }
    seen: dict[str, str] = {}
    for name, path in configured.items():
        if not path:
            continue
        prev = seen.get(path)
        if prev:
            raise ConfigError(f"{name} и {prev} задают одинаковый путь {path!r}")
        seen[path] = name

    return cfg, warnings
