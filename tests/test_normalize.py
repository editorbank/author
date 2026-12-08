from app.normalize import escape_dn, escape_ldap_filter, normalize_login


def test_plain():
    assert normalize_login("vasya") == "vasya"

def test_domain_backslash():
    assert normalize_login("CORP\\vasya") == "vasya"

def test_upn():
    assert normalize_login("vasya@corp.local") == "vasya"

def test_mixed():
    assert normalize_login("CORP\\vasya@corp.local") == "vasya"

def test_lowercase():
    assert normalize_login("User") == "user"
    assert normalize_login("CORP\\User") == "user"

def test_multiple_backslashes():
    assert normalize_login("a\\b\\vasya") == "vasya"

def test_filter_escaping():
    assert escape_ldap_filter("a*b") == "a\\2ab"
    assert escape_ldap_filter(")(cn=*))(&") == "\\29\\28cn=\\2a\\29\\29\\28\\26"
    assert escape_ldap_filter("a\\b") == "a\\5cb"

def test_dn_escaping():
    # запятая — разделитель RDN: не экранируется, структура DN сохраняется
    assert escape_dn("CN=App,Users") == "CN=App,Users"
    # спецсимволы внутри значения RDN экранируются
    assert escape_dn("CN=My+Users") == "CN=My\\+Users"
    assert escape_dn("CN=#group") == "CN=\\#group"
    # пробелы по краям значения экранируются, средние — нет (RFC 4514)
    assert escape_dn("CN= x ") == "CN=\\ x\\ "
    assert escape_dn("CN=My Users") == "CN=My Users"
    # уже экранированные пары переносятся без задвоения
    assert escape_dn("CN=App\\,Users") == "CN=App\\,Users"
