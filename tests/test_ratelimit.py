from app.ratelimit import LoginRateLimiter


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def make(monkey):
    clock = FakeClock()
    rl = LoginRateLimiter(max_fails=3, window=60.0, block=30.0, clock=clock)
    return rl, clock


def test_no_block_below_threshold():
    rl, clock = make(None)
    rl.record_failure("u")
    rl.record_failure("u")
    assert not rl.is_blocked("u")

def test_block_after_threshold():
    rl, clock = make(None)
    for _ in range(3):
        rl.record_failure("u")
    assert rl.is_blocked("u")

def test_window_slides():
    rl, clock = make(None)
    rl.record_failure("u")
    clock.t += 61  # первая неудача вышла из окна
    rl.record_failure("u")
    rl.record_failure("u")
    assert not rl.is_blocked("u")

def test_block_expires_and_resets():
    rl, clock = make(None)
    for _ in range(3):
        rl.record_failure("u")
    assert rl.is_blocked("u")
    clock.t += 31  # блокировка истекла
    assert not rl.is_blocked("u")
    # счётчик сброшен: 2 новых неудачи не блокируют
    rl.record_failure("u")
    rl.record_failure("u")
    assert not rl.is_blocked("u")

def test_not_counted_during_block():
    rl, clock = make(None)
    for _ in range(3):
        rl.record_failure("u")
    clock.t += 10  # ещё в блоке
    for _ in range(10):
        rl.record_failure("u")
    clock.t += 31  # блок кончился
    assert not rl.is_blocked("u")  # попытки в блоке не засчитаны

def test_disabled():
    clock = FakeClock()
    rl = LoginRateLimiter(0, 0, 0, clock=clock)
    for _ in range(100):
        rl.record_failure("u")
    assert not rl.is_blocked("u")
