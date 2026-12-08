"""Проверка: полный DN из конфигурации доходит до LDAP-фильтра без искажений,
а инъекционный логин не пробивает структуру фильтра (ТЗ п. 7)."""
from app.ldap_client import AdClient
from app.normalize import escape_dn, escape_ldap_filter

GROUPS = ["CN=AppUsers,OU=Groups,DC=corp,DC=local",
          "CN=My+Users,OU=Groups,DC=corp,DC=local"]


def make_client():
    return AdClient("ldaps://dc.corp.local:636", "DC=corp,DC=local", GROUPS, 10.0)


def test_full_dn_survives_escaping():
    dn = "CN=AppUsers,OU=Groups,DC=corp,DC=local"
    assert escape_dn(dn) == dn  # запятые-разделители не искажаются
    assert escape_dn(GROUPS[1]) == "CN=My\\+Users,OU=Groups,DC=corp,DC=local"


def test_dn_reaches_filter_untouched():
    client = make_client()
    assert "(memberOf=CN=AppUsers,OU=Groups,DC=corp,DC=local)" in client._filter_template
    assert "(memberOf=CN=My\\+Users,OU=Groups,DC=corp,DC=local)" in client._filter_template
    # разделители RDN в фильтре не экранированы — фильтр остаётся валидным
    assert "\\," not in client._filter_template


def test_injection_does_not_break_filter_structure():
    client = make_client()
    escaped = escape_ldap_filter("u)(|(objectClass=*))(&")
    # после экранирования в значении не осталось незакрытых метасимволов фильтра
    assert "(" not in escaped and ")" not in escaped
    assert "*" not in escaped and "&" not in escaped
    # подстановка в шаблон не нарушает баланс скобок
    filled = client._filter_template.replace("{LOGIN}", escaped)
    assert filled.count("(") == filled.count(")")
