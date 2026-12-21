import base64

from aiohttp.test_utils import TestClient, TestServer

from app.config import Config
from app.ldap_client import InvalidCredentials, LdapUnavailable
from app.main import create_app

SALT = "0123456789abcdef0123456789abcdef"


class FakeAd:
    def __init__(self, behavior="ok", groups=None):
        self.calls = 0
        self.behavior = behavior
        self.groups = groups or []

    async def authenticate(self, bind_user, password, login_norm):
        self.calls += 1
        if self.behavior == "invalid":
            raise InvalidCredentials("invalid credentials")
        if self.behavior == "unavailable":
            raise LdapUnavailable("ad down")
        return (self.behavior == "ok", self.groups)


def make_cfg(**over):
    cfg = Config(salt=SALT.encode(), basic_path="/auth")
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


async def make_client(cfg, ad, sema=None):
    app = create_app(cfg, ad, sema_client=sema)
    server = TestServer(app)
    client = TestClient(server)
    await client.start_server()
    return client


def basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


async def test_unknown_path_404():
    cfg = make_cfg()
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.get("/anything", headers=basic("vasya", "pw"))
    assert resp.status == 404
    assert ad.calls == 0
    await client.close()


async def test_no_credentials_400():
    cfg = make_cfg()
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.get("/auth")
    assert resp.status == 400
    assert ad.calls == 0
    await client.close()


async def test_basic_success_and_cache_hit():
    cfg = make_cfg(cache_ok_size=10, cache_ok_ttl=60, cache_fail_size=10, cache_fail_ttl=60)
    ad = FakeAd()
    client = await make_client(cfg, ad)
    r1 = await client.get("/auth", headers=basic("CORP\\vasya", "pw"))
    assert r1.status == 200
    assert ad.calls == 1
    r2 = await client.get("/auth", headers=basic("vasya@corp.local", "pw"))
    assert r2.status == 200
    assert ad.calls == 1
    await client.close()


async def test_invalid_credentials_cached():
    cfg = make_cfg(form_path="/auth", basic_path=None,
                   cache_ok_size=10, cache_ok_ttl=60, cache_fail_size=10, cache_fail_ttl=60)
    ad = FakeAd(behavior="invalid")
    client = await make_client(cfg, ad)
    r1 = await client.post("/auth", data={"user": "vasya", "password": "bad"})
    r2 = await client.post("/auth", data={"user": "vasya", "password": "bad"})
    assert r1.status == 401 and r2.status == 401
    assert ad.calls == 1
    await client.close()


async def test_user_not_in_groups_401():
    cfg = make_cfg()
    ad = FakeAd(behavior="not_found")
    client = await make_client(cfg, ad)
    resp = await client.get("/auth", headers=basic("vasya", "pw"))
    assert resp.status == 401
    await client.close()


async def test_ad_unavailable_503_not_cached():
    cfg = make_cfg(cache_ok_size=10, cache_ok_ttl=60, cache_fail_size=10, cache_fail_ttl=60)
    ad = FakeAd(behavior="unavailable")
    client = await make_client(cfg, ad)
    r1 = await client.get("/auth", headers=basic("vasya", "pw"))
    r2 = await client.get("/auth", headers=basic("vasya", "pw"))
    assert r1.status == 503 and r2.status == 503
    assert ad.calls == 2
    await client.close()


async def test_length_limits_400_no_ad():
    cfg = make_cfg(login_max_len=5, password_max_len=5)
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.get("/auth", headers=basic("CORP\\longuser", "pw"))
    assert resp.status == 400
    assert ad.calls == 0
    await client.close()


async def test_rate_limit_blocks_after_threshold():
    cfg = make_cfg(rl_max_fails=2, rl_window=60.0, rl_block=30.0)
    ad = FakeAd(behavior="invalid")
    client = await make_client(cfg, ad)
    h = basic("vasya", "wrong")
    r1 = await client.get("/auth", headers=h)
    r2 = await client.get("/auth", headers=h)
    r3 = await client.get("/auth", headers=h)
    r4 = await client.get("/auth", headers=h)
    assert r1.status == 401 and r2.status == 401 and r3.status == 401 and r4.status == 401
    assert ad.calls == 2
    await client.close()


async def test_rate_limit_case_insensitive():
    cfg = make_cfg(rl_max_fails=2, rl_window=60.0, rl_block=30.0)
    ad = FakeAd(behavior="invalid")
    client = await make_client(cfg, ad)
    await client.get("/auth", headers=basic("vasya", "w"))
    await client.get("/auth", headers=basic("VASYA", "w"))
    r3 = await client.get("/auth", headers=basic("CORP\\Vasya", "w"))
    assert r3.status == 401
    assert ad.calls == 2
    await client.close()


async def test_cache_hit_returns_before_rl_check():
    cfg = make_cfg(cache_ok_size=10, cache_ok_ttl=60, rl_max_fails=1, rl_window=60.0, rl_block=60.0)
    ad = FakeAd(behavior="ok")
    client = await make_client(cfg, ad)
    h = basic("vasya", "pw")
    assert (await client.get("/auth", headers=h)).status == 200
    ad.behavior = "invalid"
    r2 = await client.get("/auth", headers=h)
    assert r2.status == 200
    assert ad.calls == 1
    await client.close()


async def test_health_and_404():
    cfg = make_cfg()
    ad = FakeAd()
    client = await make_client(cfg, ad)
    assert (await client.get("/health")).status == 200
    assert (await client.get("/nope")).status == 404
    assert ad.calls == 0
    await client.close()


async def test_metrics_endpoint():
    cfg = make_cfg()
    ad = FakeAd()
    client = await make_client(cfg, ad)
    await client.get("/health")
    resp = await client.get("/metrics")
    assert resp.status == 200
    text = await resp.text()
    assert "author_requests_total" in text
    await client.close()


async def test_metrics_disabled_by_empty_path():
    cfg = make_cfg(metrics_path=None)
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.get("/metrics")
    assert resp.status == 404
    await client.close()


async def test_strip_server_headers_enabled():
    cfg = make_cfg(strip_server_headers=True)
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.get("/health")
    assert resp.status == 200
    assert "Server" not in resp.headers
    assert "Date" not in resp.headers
    await client.close()


async def test_strip_server_headers_disabled():
    cfg = make_cfg(strip_server_headers=False)
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.get("/health")
    assert resp.status == 200
    assert "Server" in resp.headers
    await client.close()


async def test_basic_path_handler():
    cfg = make_cfg(basic_path="/basic")
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.get("/basic", headers=basic("vasya", "pw"))
    assert resp.status == 200
    assert ad.calls == 1
    await client.close()


async def test_header_path_handler():
    cfg = make_cfg(basic_path=None, header_path="/hdr")
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.get("/hdr", headers={"X-Auth-User": "vasya", "X-Auth-Password": "pw"})
    assert resp.status == 200
    assert ad.calls == 1
    await client.close()


async def test_form_path_handler():
    cfg = make_cfg(basic_path=None, form_path="/form")
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.post("/form", data={"user": "vasya", "password": "pw"})
    assert resp.status == 200
    assert ad.calls == 1
    await client.close()

class FakeSema:
    def __init__(self, result=None, fail=False):
        self.calls = []
        self.result = result or (
            b'{"status":"ok","session":"sid-1","expires_in":3600}',
            "application/json",
        )
        self.fail = fail

    async def create(self, subject, groups=None):
        self.calls.append({"subject": subject, "groups": groups})
        if self.fail:
            from app.sema_client import SeMaException
            raise SeMaException("boom")
        return self.result


async def test_sema_success_returns_session():
    cfg = make_cfg()
    ad = FakeAd()
    sema = FakeSema()
    client = await make_client(cfg, ad, sema=sema)
    resp = await client.get("/auth", headers=basic("CORP\\Vasya", "pw"))
    assert resp.status == 200
    data = await resp.json()
    assert data["status"] == "ok"
    assert data["session"] == "sid-1"
    assert data["expires_in"] == 3600
    assert sema.calls == [{"subject": "vasya", "groups": None}]
    await client.close()


async def test_sema_failure_returns_503_and_not_cached():
    cfg = make_cfg(cache_ok_size=10, cache_ok_ttl=60)
    ad = FakeAd()
    sema = FakeSema(fail=True)
    client = await make_client(cfg, ad, sema=sema)
    r1 = await client.get("/auth", headers=basic("vasya", "pw"))
    r2 = await client.get("/auth", headers=basic("vasya", "pw"))
    assert r1.status == 503
    assert r2.status == 503
    assert ad.calls == 2
    assert len(sema.calls) == 2
    await client.close()


async def test_sema_not_called_when_disabled():
    cfg = make_cfg()
    ad = FakeAd()
    client = await make_client(cfg, ad, sema=None)
    resp = await client.get("/auth", headers=basic("vasya", "pw"))
    assert resp.status == 200
    assert await resp.text() == ""
    await client.close()


async def test_sema_not_called_on_cache_hit():
    cfg = make_cfg(cache_ok_size=10, cache_ok_ttl=60)
    ad = FakeAd()
    sema = FakeSema()
    client = await make_client(cfg, ad, sema=sema)
    r1 = await client.get("/auth", headers=basic("vasya", "pw"))
    r2 = await client.get("/auth", headers=basic("vasya", "pw"))
    assert r1.status == 200
    assert r2.status == 200
    assert ad.calls == 1
    assert len(sema.calls) == 1
    await client.close()


async def test_sema_not_called_on_rl_block():
    cfg = make_cfg(rl_max_fails=1, rl_window=60.0, rl_block=30.0)
    ad = FakeAd(behavior="invalid")
    sema = FakeSema()
    client = await make_client(cfg, ad, sema=sema)
    await client.get("/auth", headers=basic("vasya", "bad"))
    r2 = await client.get("/auth", headers=basic("vasya", "bad"))
    assert r2.status == 401
    assert ad.calls == 1
    assert sema.calls == []
    await client.close()


async def test_sema_not_called_on_invalid_credentials():
    cfg = make_cfg()
    ad = FakeAd(behavior="invalid")
    sema = FakeSema()
    client = await make_client(cfg, ad, sema=sema)
    resp = await client.get("/auth", headers=basic("vasya", "bad"))
    assert resp.status == 401
    assert sema.calls == []
    await client.close()


async def test_sema_meta_groups_passed_when_enabled():
    cfg = make_cfg(sema_meta_groups=True)
    ad = FakeAd(groups=["CN=G1,OU=Groups,DC=corp,DC=local"])
    sema = FakeSema()
    client = await make_client(cfg, ad, sema=sema)
    resp = await client.get("/auth", headers=basic("vasya", "pw"))
    assert resp.status == 200
    assert sema.calls == [{"subject": "vasya", "groups": ["CN=G1,OU=Groups,DC=corp,DC=local"]}]
    await client.close()



async def test_method_path_no_credentials_400():
    cfg = make_cfg(basic_path="/basic")
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.get("/basic")
    assert resp.status == 400
    assert ad.calls == 0
    await client.close()


async def test_method_path_does_not_fallback_to_other_methods():
    cfg = make_cfg(basic_path="/basic")
    ad = FakeAd()
    client = await make_client(cfg, ad)
    resp = await client.post("/basic", data={"user": "vasya", "password": "pw"})
    assert resp.status == 400
    assert ad.calls == 0
    await client.close()
