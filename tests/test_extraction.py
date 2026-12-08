import base64

from aiohttp.test_utils import TestClient, TestServer
from aiohttp import web

from app.config import Config
from app.extraction import extract_credentials

SALT = "0123456789abcdef0123456789abcdef"


def basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


async def _run(cfg, headers=None, data=None):
    async def handler(request):
        return web.json_response(await extract_credentials(request, cfg))
    app = web.Application()
    app.router.add_route("*", "/t", handler)
    client = TestClient(TestServer(app))
    await client.start_server()
    if data is not None:
        resp = await client.post("/t", data=data, headers=headers or {})
    else:
        resp = await client.get("/t", headers=headers or {})
    payload = await resp.json()
    await client.close()
    return payload


async def test_basic_priority():
    cfg = Config(salt=SALT.encode())
    got = await _run(cfg, headers={**basic("vasya", "pw"), "X-Auth-User": "other", "X-Auth-Password": "other"})
    assert got == ["vasya", "pw"]

async def test_headers_when_basic_absent():
    cfg = Config(salt=SALT.encode())
    got = await _run(cfg, headers={"X-Auth-User": "vasya", "X-Auth-Password": "pw"})
    assert got == ["vasya", "pw"]

async def test_form_when_others_absent():
    cfg = Config(salt=SALT.encode())
    got = await _run(cfg, data={"user": "vasya", "password": "pw"})
    assert got == ["vasya", "pw"]

async def test_malformed_basic_falls_through():
    cfg = Config(salt=SALT.encode())
    got = await _run(cfg, headers={"Authorization": "Basic !!!not-b64!!!"})
    assert got is None

async def test_disabled_methods_ignored():
    cfg = Config(salt=SALT.encode(), basic_enabled=False,
                 header_login=None, header_password=None)
    got = await _run(cfg, headers=basic("vasya", "pw"))
    assert got is None
