"""Cache tests use a fake clock and fake network, so they're instant and exact."""

from checker.core import RangeCache, check_password


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(round(seconds, 3))
        self.now += seconds


def make(**kwargs):
    calls = []
    clock = FakeClock()

    def fetch(prefix):
        calls.append(prefix)
        return "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42"

    cache = RangeCache(fetch=fetch, clock=clock, sleep=clock.sleep, **kwargs)
    return cache, calls, clock


def test_repeat_check_uses_one_request():
    cache, calls, _ = make()
    assert check_password("password", fetch=cache) == 42
    assert check_password("password", fetch=cache) == 42
    assert calls == ["5BAA6"]
    assert (cache.hits, cache.misses) == (1, 1)


def test_entries_expire():
    cache, calls, clock = make(ttl=60)
    cache("5BAA6")
    clock.now += 59
    cache("5BAA6")
    clock.now += 2
    cache("5BAA6")
    assert calls == ["5BAA6", "5BAA6"]


def test_least_recently_used_is_dropped():
    cache, calls, _ = make(max_entries=2)
    cache("AAAAA"); cache("BBBBB"); cache("AAAAA")   # A is now most recent
    cache("CCCCC")                                    # evicts B
    cache("AAAAA")                                    # still cached
    cache("BBBBB")                                    # fetched again
    assert calls == ["AAAAA", "BBBBB", "CCCCC", "BBBBB"]


def test_polite_pacing_between_real_requests():
    cache, calls, clock = make(min_interval=0.5)
    cache("AAAAA")
    cache("BBBBB")
    cache("AAAAA")   # cache hit: no wait, no request
    assert clock.slept == [0.5]
    assert calls == ["AAAAA", "BBBBB"]


def test_prefix_case_is_normalised():
    cache, calls, _ = make()
    cache("5baa6"); cache("5BAA6")
    assert calls == ["5BAA6"]


def test_clear():
    cache, calls, _ = make()
    cache("AAAAA"); cache.clear(); cache("AAAAA")
    assert calls == ["AAAAA", "AAAAA"]


def test_cache_never_touches_disk():
    import checker.core as core
    source = open(core.__file__, encoding="utf-8").read()
    cache_code = source.split("class RangeCache")[1].split("def count_in_range")[0]
    for forbidden in ("open(", "pickle", "shelve", "sqlite", "json.dump"):
        assert forbidden not in cache_code
