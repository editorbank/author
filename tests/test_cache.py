from app.cache import TTLCache


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_get_put_and_ttl_expiry():
    clock = FakeClock()
    c = TTLCache(10, 5.0, clock=clock)
    c.put("a", 1)
    assert c.get("a") == 1
    clock.t += 6.0
    assert c.get("a") is None  # истёк по TTL

def test_eviction_oldest_first():
    clock = FakeClock()
    c = TTLCache(2, 100.0, clock=clock)
    c.put("a", 1)
    clock.t += 1
    c.put("b", 2)
    clock.t += 1
    c.put("c", 3)  # a — самая старая, вытесняется
    assert c.get("a") is None
    assert c.get("b") == 2
    assert c.get("c") == 3

def test_expired_first_then_size():
    clock = FakeClock()
    c = TTLCache(2, 10.0, clock=clock)
    c.put("a", 1)
    clock.t += 11  # a истёк
    c.put("b", 2)
    c.put("c", 3)
    assert c.get("a") is None
    assert c.get("b") == 2  # b жив — места хватило за счёт чистки истёкших
