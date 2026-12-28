# Author — сервис аутентификации и авторизации (ТЗ v1.16)

HTTP-сервис: принимает логин/пароль, проверяет их bind-ом в Active Directory по
LDAPS и членство пользователя в разрешённых группах серверным LDAP-фильтром.
Ответ — HTTP-код: 200 / 401 / 400 / 404 / 503.

## Структура

```
app/
  config.py      — разбор и валидация переменных окружения (п. 3 ТЗ)
  handlers/      — обработчики Basic/заголовков/формы и общий конвейер (п. 2, п. 4)
  normalize.py   — нормализация логина (sAMAccountName, нижний регистр), экранирование RFC 4515/4514
  cache.py       — TTL+LRU кэш, отдельные структуры ok/fail (п. 5)
  ratelimit.py   — rate limiting по нормализованному логину (п. 7)
  ldap_client.py — LDAPS-клиент: bind пользователя + серверная проверка групп (п. 4)
  metrics.py     — минимальные метрики Prometheus (п. 6)
  main.py        — сборка приложения и маршрутов (п. 2)
tests/           — юнит- и интеграционные тесты (AD замокан)
Dockerfile       — образ на базе Astra Linux (п. 10)
```

## Запуск локально

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt

export AUTH_LDAP_URL="ldaps://dc.corp.local:636"
export AUTH_LDAP_BASE_DN="DC=corp,DC=local"
export AUTH_LDAP_GROUPS="CN=AppUsers,OU=Groups,DC=corp,DC=local"
export LOG_LEVEL="INFO"
python -m app.main
```

Тесты: `pytest` (AD замокан, сеть не требуется).

## Запуск в контейнере

```bash
docker build -t author:1.14.0 .
docker run --rm --user 65532:65532 --read-only --tmpfs /tmp:size=16m \
  -e AUTH_LDAP_URL=ldaps://dc.corp.local:636 \
  -e AUTH_LDAP_BASE_DN="DC=corp,DC=local" \
  -e AUTH_LDAP_GROUPS="CN=AppUsers,OU=Groups,DC=corp,DC=local" \
  -e LOG_LEVEL=INFO \
  -p 8080:8080 author:1.14.0
```

Пример с полным набором переменных: `docker-compose.example.yml`.

## Проверка

```bash
curl -u vasya:pw http://localhost:8080/basic    # 200/401 (AUTH_BASIC_PATH=/basic)
curl http://localhost:8080/header -H 'X-Auth-User: vasya' -H 'X-Auth-Password: pw'
curl -d user=vasya -d password=pw http://localhost:8080/form
curl http://localhost:8080/health              # 200 всегда, без обращения к AD
curl http://localhost:8080/metrics             # метрики Prometheus
```

## Соответствие ТЗ (v1.16)

- Способы приёма: Basic/заголовки/форма; отключение по правилам п. 2; `400` при
  отсутствии учётных данных или передаче только через отключённые способы.
- Нормализация: sAMAccountName (последний `\`, затем первый `@`), нижний регистр;
  длина — по переданной форме, до обращения к AD.
- Хэш-ключ кэша: SHA-256 от `<соль>\x00<логин>\x00<пароль>`, логин — нормализованный.
- Кэш: ok/fail раздельно, каждый активен только при обоих параметрах > 0;
  вытеснение — TTL, затем самые старые; записи только в памяти инстанса.
- Rate limiting: по нормализованному логину, после промаха кэша (ред. 1.14);
  во время блокировки — 401 без обращения к AD; попытки в блоке не засчитываются.
- LDAP: bind по нормализованному логину (UPN при заданном AUTH_LDAP_DOMAIN);
  ошибка 49 -> 401 + кэш fail + счётчик неудач; иные ошибки LDAP -> 503 без кэша;
  серверная проверка членства единым фильтром, только прямое вхождение (memberOf).
- Маршруты по способам: `/basic`, `/header`, `/form` (настраиваются); неизвестный путь — `404`.
- Health-check `GET /health` — только живость; метрики на `/metrics`, пока
  `AUTH_METRICS_PATH` непусто (пустое значение отключает маршрут и учёт метрик).
- Экранирование логина (RFC 4515) и DN групп (RFC 4514).
- Без логирования паролей, заголовков с учётными данными и соли.

## Отступления от ТЗ (для согласования)

1. `AUTH_PORT` (по умолчанию 8080) — порт не определён в ТЗ; выбран непривилегированный.
2. `AUTH_LDAP_CA_FILE` (по умолчанию пусто) — путь к CA-сертификату (PEM) контроллера
   домена; без него используется системное хранилище сертификатов.
3. `AUTH_LDAP_CERT_VERIFICATION` (по умолчанию true) — при `true`/`1`/`yes`/`on`
   проверяется цепочка доверия TLS-сертификата LDAP; при `false` проверка отключается
   (`CERT_NONE`).
4. `AUTH_TIMEOUT_LDAP` — целое число секунд, по умолчанию 10 (в ТЗ «уточнить»).
5. Некорректный Basic-заголовок (не base64, нет `:`) на `/basic` даёт `400`;
   перехода к другим способам на этом маршруте нет.
6. Метрики реализованы встроенным модулем (текстовый формат Prometheus) без
   зависимости prometheus_client — минимизация SBOM.
7. `LOG_LEVEL` (по умолчанию `INFO`) — уровень логирования; допустимые значения:
   `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. Дополнительно при импорте LDAP-клиента
   `LDAP3_LOG_LEVEL` — включает расширенное логирование библиотеки `ldap3`;
    допустимые значения: `OFF`, `ERROR`, `BASIC`, `PROTOCOL`, `NETWORK`, `EXTENDED`.
8. Схема `AUTH_LDAP_URL`, отличная от `ldaps://`, не блокирует запуск: сервис
   стартует с предупреждением о небезопасном LDAP-соединении.
9. `STRIP_SERVER_HEADERS` (по умолчанию false) — при `true` из всех ответов
    удаляются заголовки `Server` и `Date` (скрытие сведений о сервере).
10. Для TLS-соединения с LDAP принудительно используется `ssl.PROTOCOL_TLS_CLIENT`.

## Лицензии (ТЗ п. 10)

| Компонент | Лицензия |
|---|---|
| aiohttp | Apache-2.0 |
| ldap3 | **LGPL-3.0** |
| pytest, pytest-asyncio (только dev-зависимости, в образ не входят) | MIT, Apache-2.0 |

Внимание: ldap3 распространяется по LGPL-3.0. По ТЗ LGPL допускается только если
политика компании разрешает динамическую линковку («уточнить»). Статус —
открытый вопрос: либо получить подтверждение политики, либо заменить ldap3 на
реализацию под MIT/Apache/BSD (например, обёртку над системными библиотеками).
Версии компонентов зафиксировать в SBOM при сборке релиза.

## Нагрузочное тестирование

- `tools/stub_loadtest.py` — harness с заглушкой AD: конвейер п. 4 ТЗ на
  реальных модулях сервиса (нормализация, SHA-256, TTLCache, rate limiter),
  заглушка проверяет пароль и членство в группе. Сценарии: hot90, hot50,
  no-cache, rl-block. Задержка заглушки: < 1 мс — busy-wait по perf_counter
  (asyncio.sleep округляет таймауты до ~1 мс), >= 1 мс — asyncio.sleep.
- `tools/loadtest.py` — HTTP-генератор (aiohttp, открытый цикл) для
  end-to-end прогона в реальной среде; сценарий no-creds проверяет 400.
- `doc/loadtest_plan.md` — методика, матрица сценариев, конфигурации
  сервиса, критерии приёмки и признаки провала.

Пример (заглушка):

```bash
python3 tools/stub_loadtest.py --scenario hot90 --rps 10000 \
    --total 100000 --ad-delay-us 30 --cache --out report_hot90.json
```

Пример (реальная среда):

```bash
python3 tools/loadtest.py --target http://auth-svc:8080 --scenario hot90 \
    --rps 10000 --duration 300 --out report_hot90.json
```

Отчёты прогонов складываются в `doc/loadtest_reports/` (JSON).
