"""Разбор и валидация конфигурации из переменных окружения (ТЗ v1.14, п. 3)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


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
    groups: List[str] = raw.split(r"[:;|\n\r]+")
    return groups


@dataclass
class Config:
    """Конфигурация сервиса. Значения по умолчанию — из таблицы п. 3 ТЗ v1.14."""

    # Маршрутизация
    auth_path: str = "*"
    health_path: str = "/health"
    metrics_path: str = "/metrics"
    metrics_enabled: bool = True
    # Способы приёма учётных данных
    basic_enabled: bool = True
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
    salt_generated: bool = False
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
    def rl_enabled(self) -> bool:
        return self.rl_max_fails > 0

    @property
    def basic_active(self) -> bool:
        return self.basic_enabled

    @property
    def headers_active(self) -> bool:
        return bool(self.header_login and self.header_password)

    @property
    def form_active(self) -> bool:
        return bool(self.form_login and self.form_password)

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

    cfg.auth_path = getenv_or_default("AUTH_PATH", "*") or "*"
    cfg.health_path = getenv_or_default("AUTH_HEALTH_PATH", "/health") or "/health"
    cfg.metrics_path = getenv_or_default("AUTH_METRICS_PATH", "/metrics") or "/metrics"
    cfg.metrics_enabled = _env_bool("AUTH_METRICS_ENABLED", True)

    cfg.basic_enabled = _env_bool("AUTH_BASIC_ENABLED", True)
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
    else:
        cfg.salt = secrets.token_hex(32).encode("utf-8")
        cfg.salt_generated = True
        warnings.append(
            "AUTH_HASH_SALT не задана: соль сгенерирована при старте, "
            "все ключи кэша обнуляются при перезапуске"
        )

    cfg.port = _env_int("AUTH_PORT", 8080, allow_zero=False)
    cfg.log_level = _env_log_level("LOG_LEVEL", "INFO")
    cfg.strip_server_headers = _env_bool("STRIP_SERVER_HEADERS", False)

    if cfg.health_path == cfg.metrics_path:
        warnings.append(
            f"AUTH_HEALTH_PATH и AUTH_METRICS_PATH совпадают ({cfg.health_path}): "
            "приоритет у health-check, /metrics доступен не будет"
        )

    return cfg, warnings
