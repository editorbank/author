# Author (сервис аутентификации/авторизации по ТЗ 1.14)

Сервис на Python (`aiohttp`, `ldap3`) принимает логин/пароль, выполняет LDAPS bind в AD и проверяет прямое членство пользователя в разрешённой группе (атрибут `memberOf`). Результат — HTTP-код.

## Эндпоинты

- `GET {AUTH_HEALTH_PATH}` (default `/health`) — liveness, `200`, без обращения к AD.
- `{AUTH_PATH}` (default `*`, любой путь кроме health/metrics) — аутентификация/авторизация.
- Не совпавшие пути — `404`.

Коды аутентификации: `200` успех+группа; `401` неверные креды/нет группы/блокировка rate limit; `400` нет/отключённые креды или превышение длины; `503` ошибка AD (кроме invalid credentials).

## Извлечение кредов (порядок)

`Basic -> HTTP-заголовки -> POST-форма` (только активные способы). По умолчанию включены все три (`AUTH_BASIC_ENABLED=true`, заголовки `X-Auth-User/X-Auth-Password`, поля формы `user/password`).

## Важная логика

- Нормализация до хэша/кэша/rate-limit: `DOMAIN\user`/`user@domain` -> sAMAccountName, затем lower-case. Ключ кэша: `SHA-256(salt\x00normalized_login\x00password)`.
- Bind в AD по нормализованному логину; если задан `AUTH_LDAP_DOMAIN` — как `user@AUTH_LDAP_DOMAIN`.
- Кэш по умолчанию отключён (`CACHE_OK_*`/`CACHE_FAIL_*` = 0). При попадании в кэш rate limit не проверяется (TZ 1.14).
- Rate limit по логину отключён по умолчанию (`AUTH_RL_MAX_FAILS=0`). При включении блокирует только после промаха кэша.
- TLS-соединение к AD на каждый запрос-промах (без переиспользования).

## Переменные окружения (основные)

Обязательные: `AUTH_LDAP_URL` (`ldaps://`), `AUTH_LDAP_BASE_DN`, `AUTH_LDAP_GROUPS` (DN групп через точка запятой, двоеточие или вертикальную черту).

Опциональные/дефолты: `AUTH_PATH=*`, `AUTH_HEALTH_PATH=/health`, `AUTH_METRICS_PATH=/metrics`, `AUTH_LDAP_DOMAIN`, `AUTH_TIMEOUT_LDAP=5`, `AUTH_LOGIN_MAX_LEN=256`, `AUTH_PASSWORD_MAX_LEN=256`, `AUTH_HASH_SALT` (>=16, иначе автогенерация), `CACHE_OK_SIZE/TTL=0`, `CACHE_FAIL_SIZE/TTL=0`, `AUTH_RL_MAX_FAILS/WINDOW_SEC/BLOCK_SEC=0`, `AUTH_LISTEN_ADDR=:8080`.

## Запуск

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
AUTH_LDAP_URL=ldaps://dc.corp.local:636 \
AUTH_LDAP_BASE_DN='DC=corp,DC=local' \
AUTH_LDAP_GROUPS='CN=AppUsers,OU=Groups,DC=corp,DC=local' \
AUTH_TIMEOUT_LDAP=5 \
AUTH_HASH_SALT='change-me-16chars-min' \
python -m app.main
```

## Docker

`Dockerfile` запускает от непривилегированного пользователя, `PYTHONDONTWRITEBYTECODE=1`, запись только в `/tmp`. Замените runtime-базу на Astra Linux 1.8.6+ из вашего реестра.
