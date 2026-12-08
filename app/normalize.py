"""Нормализация логина и экранирование для LDAP (ТЗ п. 2, п. 7)."""
from __future__ import annotations


def normalize_login(login: str) -> str:
    """Извлекает sAMAccountName и приводит его к нижнему регистру.

    Правила (ред. 1.12):
      1) если логин содержит backslash — берётся часть после последнего backslash;
      2) затем, если остаток содержит @ — берётся часть до первого @;
      3) результат приводится к нижнему регистру.

    Примеры: vasya, CORP\\vasya, vasya@corp.local, CORP\\vasya@corp.local -> vasya
    """
    if "\\" in login:
        login = login.rsplit("\\", 1)[1]
    if "@" in login:
        login = login.split("@", 1)[0]
    return login.lower()


def escape_ldap_filter(value: str) -> str:
    """Экранирование значения в LDAP-фильтре по RFC 4515.

    Обязательный набор RFC 4515 (backslash, NUL, *, скобки) дополнен
    амперсандом (&), чтобы фильтрационные метасимволы не пробивали структуру
    фильтра (защита от LDAP-инъекций). Hex-escape валидны для AD.
    """
    return (
        value.replace("\\", "\\5c")
        .replace("\x00", "\\00")
        .replace("*", "\\2a")
        .replace("(", "\\28")
        .replace(")", "\\29")
        .replace("&", "\\26")
    )


# Спецсимволы RFC 4514 внутри значения RDN
_SPECIALS = {"\\", "+", ",", '"', ";", "<", ">"}


def _escape_rdn_value(val: str) -> str:
    """Экранирование значения одного RDN по RFC 4514.

    Экранируются: спецсимволы (backslash, + , ; < > и двойная кавычка),
    знак # в начале значения и пробелы в начале/конце значения.
    Уже экранированные пары (backslash + следующий символ) переносятся
    как есть, без задвоения.
    """
    out = []
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if ch == "\\" and i + 1 < n:
            out.append(val[i : i + 2])  # уже экранированная пара — passthrough
            i += 2
            continue
        if ch in _SPECIALS:
            out.append("\\" + ch)
        elif ch == "#" and i == 0:
            out.append("\\#")
        elif ch == " " and (i == 0 or i == n - 1):
            out.append("\\ ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _escape_rdn(rdn: str) -> str:
    """Экранирование одного RDN: атрибут слева от первого "=", значение — справа."""
    if "=" not in rdn:
        return _escape_rdn_value(rdn)
    attr, _, val = rdn.partition("=")
    return attr.strip() + "=" + _escape_rdn_value(val)


def escape_dn(value: str) -> str:
    """Экранирование полного DN-значения по RFC 4514 (страховка от спецсимволов
    в DN групп из AUTH_LDAP_GROUPS).

    Структура DN сохраняется: запятые-разделители RDN не экранируются (иначе
    полный DN превращается в одиночный RDN и серверный фильтр членства никогда
    не совпадёт). Экранируются спецсимволы и пробелы по краям значений RDN.
    """
    # Разделение на RDN по неэкранированным запятым
    rdns = []
    cur = []
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n:
            cur.append(value[i : i + 2])
            i += 2
            continue
        if ch == ",":
            rdns.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    rdns.append("".join(cur))
    return ",".join(_escape_rdn(r) for r in rdns)

