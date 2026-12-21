import pytest

from app.config import ConfigError, load_config


REQUIRED = {
    "AUTH_LDAP_URL": "ldaps://dc.corp.local:636",
    "AUTH_LDAP_BASE_DN": "DC=corp,DC=local",
    "AUTH_LDAP_GROUPS": "CN=AppUsers,OU=Groups,DC=corp,DC=local",
}


def build_env(**over):
    env = dict(REQUIRED)
    env.setdefault("AUTH_HASH_SALT", "x" * 32)
    env.update(over)
    return env


def test_defaults(monkeypatch):
    for k, v in build_env().items():
        monkeypatch.setenv(k, v)
    cfg, warnings = load_config()
    assert cfg.health_path == "/health"
    assert cfg.metrics_path == "/metrics"
    assert cfg.basic_path == "/basic"
    assert cfg.header_path == "/header"
    assert cfg.form_path == "/form"
    assert cfg.header_login == "X-Auth-User"
    assert cfg.header_password == "X-Auth-Password"
    assert cfg.form_login == "user"
    assert cfg.form_password == "password"
    assert cfg.rl_max_fails == 0
    assert not cfg.cache_ok_enabled and not cfg.cache_fail_enabled
    assert any("кэш отключён" in w for w in warnings)


def test_empty_metrics_path_disables_metrics(monkeypatch):
    for k, v in build_env(AUTH_METRICS_PATH="").items():
        monkeypatch.setenv(k, v)
    cfg, _ = load_config()
    assert cfg.metrics_path is None


def test_custom_metrics_path_enables_metrics(monkeypatch):
    for k, v in build_env(AUTH_METRICS_PATH="/custom-metrics").items():
        monkeypatch.setenv(k, v)
    cfg, _ = load_config()
    assert cfg.metrics_path == "/custom-metrics"


def test_disabled_auth_paths_disable_methods(monkeypatch):
    for k, v in build_env(
        AUTH_BASIC_PATH="", AUTH_HEADER_PATH="", AUTH_FORM_PATH=""
    ).items():
        monkeypatch.setenv(k, v)
    cfg, warnings = load_config()
    assert not cfg.basic_active and not cfg.headers_active and not cfg.form_active
    assert any("не активен ни один способ" in w for w in warnings)


def test_auth_paths_enable_methods(monkeypatch):
    for k, v in build_env(
        AUTH_BASIC_PATH="/basic", AUTH_HEADER_PATH="/hdr", AUTH_FORM_PATH="/form"
    ).items():
        monkeypatch.setenv(k, v)
    cfg, _ = load_config()
    assert cfg.basic_active and cfg.headers_active and cfg.form_active


def test_duplicate_paths_error(monkeypatch):
    for k, v in build_env(AUTH_BASIC_PATH="/same", AUTH_HEADER_PATH="/same").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()


def test_inactive_method_path_does_not_conflict(monkeypatch):
    for k, v in build_env(
        AUTH_BASIC_PATH="/auth", AUTH_HEADER_PATH="/auth", AUTH_HEADER_LOGIN="", AUTH_HEADER_PASSWORD=""
    ).items():
        monkeypatch.setenv(k, v)
    cfg, _ = load_config()
    assert cfg.basic_active
    assert not cfg.headers_active

def test_sema_defaults_disabled(monkeypatch):
    for k, v in build_env().items():
        monkeypatch.setenv(k, v)
    cfg, _ = load_config()
    assert cfg.sema_create_url is None
    assert cfg.sema_api_key == ""
    assert cfg.sema_timeout == 3.0
    assert cfg.sema_meta_groups is False
    assert cfg.sema_method == "POST"


def test_sema_url_without_api_key_warns(monkeypatch):
    for k, v in build_env(AUTH_SEMA_CREATE_URL="http://sema:8081/create").items():
        monkeypatch.setenv(k, v)
    cfg, warnings = load_config()
    assert cfg.sema_create_url == "http://sema:8081/create"
    assert cfg.sema_api_key == ""
    assert any("AUTH_SEMA_API_KEY" in w for w in warnings)


def test_sema_api_key_without_url_no_warning(monkeypatch):
    for k, v in build_env(AUTH_SEMA_API_KEY="secret").items():
        monkeypatch.setenv(k, v)
    cfg, warnings = load_config()
    assert cfg.sema_create_url is None
    assert cfg.sema_api_key == "secret"
    assert not any("AUTH_SEMA_API_KEY" in w for w in warnings)


def test_sema_method_get(monkeypatch):
    for k, v in build_env(AUTH_SEMA_METHOD="get").items():
        monkeypatch.setenv(k, v)
    cfg, _ = load_config()
    assert cfg.sema_method == "GET"


def test_sema_method_invalid(monkeypatch):
    for k, v in build_env(AUTH_SEMA_METHOD="PUT").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()


def test_sema_timeout_must_be_positive(monkeypatch):
    for k, v in build_env(AUTH_SEMA_TIMEOUT="0").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()



def test_log_level_default(monkeypatch):
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    for k, v in build_env().items():
        monkeypatch.setenv(k, v)
    cfg, _ = load_config()
    assert cfg.log_level == "INFO"

def test_log_level_normalized(monkeypatch):
    for k, v in build_env(LOG_LEVEL="debug").items():
        monkeypatch.setenv(k, v)
    cfg, _ = load_config()
    assert cfg.log_level == "DEBUG"

def test_log_level_invalid(monkeypatch):
    for k, v in build_env(LOG_LEVEL="verbose").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()

def test_ldap_timeout_default_is_int(monkeypatch):
    monkeypatch.delenv("AUTH_TIMEOUT_LDAP", raising=False)
    for k, v in build_env().items():
        monkeypatch.setenv(k, v)
    cfg, _ = load_config()
    assert cfg.ldap_timeout == 10
    assert isinstance(cfg.ldap_timeout, int)

def test_ldap_timeout_rejects_non_int(monkeypatch):
    for k, v in build_env(AUTH_TIMEOUT_LDAP="5.5").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()

def test_ldap_url_required(monkeypatch):
    env = build_env()
    env.pop("AUTH_LDAP_URL")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()

def test_ldap_url_scheme_warns(monkeypatch):
    for k, v in build_env(AUTH_LDAP_URL="ldap://dc:389").items():
        monkeypatch.setenv(k, v)
    cfg, warnings = load_config()
    assert cfg.ldap_url == "ldap://dc:389"
    assert any("ldaps://" in w for w in warnings)

def test_salt_too_short(monkeypatch):
    for k, v in build_env(AUTH_HASH_SALT="short").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()

def test_salt_autogenerated(monkeypatch):
    env = build_env()
    env.pop("AUTH_HASH_SALT")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    cfg, warnings = load_config()
    assert len(cfg.salt) >= 16
    assert not any("принудительно" in w for w in warnings)

def test_length_limits_invalid(monkeypatch):
    for k, v in build_env(AUTH_LOGIN_MAX_LEN="0").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()

def test_rl_negative(monkeypatch):
    for k, v in build_env(AUTH_RL_MAX_FAILS="-1").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()

def test_rl_enabled_requires_window_block(monkeypatch):
    for k, v in build_env(AUTH_RL_MAX_FAILS="5").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()

def test_cache_negative(monkeypatch):
    for k, v in build_env(CACHE_OK_SIZE="-3").items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ConfigError):
        load_config()
