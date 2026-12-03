"""Growth bounds: every public entry point stays linear on attack strings built from its own structure.

Two kinds of check:

* Counted work (deterministic). The JSON name scan and the interval lookups are measured by
  counting characters read and comparisons made, so the result does not depend on the machine.
  These tests fail on the known quadratic versions (see the notes on each test).
* Timing (generous). Where the cost sits inside the regex engine and cannot be counted, a case
  runs a small and a 10x larger input and compares the times. Linear is about 10x and quadratic
  about 100x, so the bound is 40x, with the best of seven back-to-back rounds and a floor on the small
  time to tame noise. An absolute cap catches a slow-but-flat regression.
"""

import math
import re
import time
from typing import Callable, Dict

import pytest
from _fakes import HITS, alnum_run, rng

from crew_redact import Redactor, _intervals, find_spans, names, redact_text

SMALL = 3_000
LARGE = 30_000

BS = chr(92)  # a backslash
AWS = HITS["aws_access_key"]
AWS_SP = AWS + " "
PEM_OPEN = "-" * 5 + "BEGIN PRIVATE" + " KEY" + "-" * 5
_redactor = Redactor("[REDACTED]")


def _repeat(unit: str, size: int) -> str:
    return unit * max(1, size // len(unit))


# name -> (builder from size to input)
TEXT_ATTACKS: Dict[str, Callable[[int], str]] = {
    "json_open_escaped_quotes": lambda n: '{"' + '\\"' * (n // 2),
    "json_open_quotes": lambda n: "{" + '"' * n,
    "json_open_quote_space": lambda n: '{"a" ' * (n // 5),
    "json_key_no_colon": lambda n: '{"' + '\\"' * (n // 2) + '"',
    "json_key_colon_no_value": lambda n: '{"a":' + ',"a":' * (n // 5),
    "json_whitespace": lambda n: '{"a"' + " " * n + "x",
    "json_colon_whitespace": lambda n: '{"a":' + " " * n + ",",
    "json_backslash_newline": lambda n: '{"' + (BS + "\n" + '"') * (n // 3),
    "json_open_array": lambda n: '["a"' + ',"b' * (n // 3),
    "json_unterminated_value": lambda n: '{"password": "' + "\\" * n,
    "form_pairs": lambda n: "a=b&" * (n // 4) + "\x00",
    "form_equals": lambda n: "=" * n,
    "form_ampersands": lambda n: "a=" + "&" * n,
    "url_scheme": lambda n: "a" + "+." * (n // 2) + "x",
    "url_at": lambda n: "http://" + "@" * n,
    "url_colon_slash": lambda n: "http://" + "a:/" * (n // 3),
    "url_query_pairs": lambda n: "http://e.com/?" + "k=v&" * (n // 4),
}


def _best(fn: Callable[[], object]) -> float:
    best = float("inf")
    for _ in range(7):
        start = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - start)
    return best


def _timed(fn: Callable[[], object]) -> float:
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


def _check_linear(
    run: Callable[[int], object], small: int = SMALL, large: int = LARGE
) -> None:
    # Each round times the small and the large input back to back, so a busy machine slows both
    # alike. The best round counts. Linear is about large/small and quadratic is its square, so
    # allow four times linear.
    limit = 4 * (large / small)
    best_ratio = float("inf")
    best_large = float("inf")
    for _ in range(7):
        t_small = max(_timed(lambda: run(small)), 2e-4)
        t_large = _timed(lambda: run(large))
        best_ratio = min(best_ratio, t_large / t_small)
        best_large = min(best_large, t_large)
    assert best_ratio < limit, (best_ratio, limit)
    assert best_large < 5.0, best_large


_JSON_NAMES = sorted(n for n in TEXT_ATTACKS if n.startswith("json_"))
_OTHER_NAMES = sorted(n for n in TEXT_ATTACKS if not n.startswith("json_"))


class _Meter:
    """Counts the characters the JSON scan reads, through stand-ins for its two regexes."""

    def __init__(self) -> None:
        self.work = 0
        self.pair_calls = 0

    def wrap(self, body: re.Pattern, pair: re.Pattern) -> "tuple[object, object]":
        meter = self
        tail = re.compile(body.pattern + r'"\s*:?\s*')

        class Body:
            @staticmethod
            def match(text: str, pos: int = 0):
                m = body.match(text, pos)
                meter.work += m.end() - pos
                return m

        class Pair:
            @staticmethod
            def match(text: str, pos: int = 0):
                meter.pair_calls += 1
                m = pair.match(text, pos)
                end = m.end() if m else tail.match(text, pos).end()
                meter.work += end - pos
                return m

        return Body, Pair


def _json_scan_work(monkeypatch: pytest.MonkeyPatch, text: str) -> "tuple[int, int]":
    meter = _Meter()
    body, pair = meter.wrap(names._JSON_STRING_BODY, names._JSON_PAIR)
    monkeypatch.setattr(names, "_JSON_STRING_BODY", body)
    monkeypatch.setattr(names, "_JSON_PAIR", pair)
    _redactor.redact_body(text)
    return meter.work, meter.pair_calls


@pytest.mark.parametrize("name", _JSON_NAMES)
def test_json_scan_reads_each_character_a_bounded_number_of_times(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Fails if the scan restarts at each quote inside an unreadable string (quadratic): the
    # characters read then grow with the square of the input.
    text = TEXT_ATTACKS[name](LARGE)
    work, pair_calls = _json_scan_work(monkeypatch, text)
    assert work <= 3 * len(text) + 100, (work, len(text))
    assert pair_calls <= len(text), (pair_calls, len(text))


@pytest.mark.parametrize("name", _JSON_NAMES)
def test_json_inputs_stay_fast(name: str) -> None:
    # Absolute cap only. The growth itself is counted above.
    build = TEXT_ATTACKS[name]
    assert _best(lambda: _redactor.redact(build(LARGE))) < 5.0
    assert _best(lambda: _redactor.redact_body(build(LARGE))) < 5.0
    assert _best(lambda: _redactor.redact_url(build(LARGE))) < 5.0


@pytest.mark.parametrize("name", _OTHER_NAMES)
def test_redactor_text_is_linear(name: str) -> None:
    build = TEXT_ATTACKS[name]
    _check_linear(lambda n: _redactor.redact(build(n)))
    _check_linear(lambda n: _redactor.redact_body(build(n)))
    _check_linear(lambda n: _redactor.redact_url(build(n)))


# Shapes through find_spans. Builders make an input of about n characters.
def _fake(kind: str) -> str:
    return HITS[kind]


_rand = rng(9)


def _tok(n: int) -> str:
    return alnum_run(_rand, n)


def _dotted() -> str:
    return _tok(20) + "." + _tok(20) + "." + _tok(20) + " "


def _slashy() -> str:
    return _tok(20) + "/" + _tok(20) + "-" + _tok(8) + " "


def _many(piece: Callable[[], str], n: int) -> str:
    out = ""
    while len(out) < n:
        out += piece()
    return out


SHAPE_ATTACKS: Dict[str, Callable[[int], str]] = {
    "dotted_runs": lambda n: _many(_dotted, n),
    "slashy_runs": lambda n: _many(_slashy, n),
    "named_then_dotted": lambda n: (
        AWS_SP * (n // 2 // len(AWS_SP)) + _many(_dotted, n // 2)
    ),
    "named_then_slashy": lambda n: (
        AWS_SP * (n // 2 // len(AWS_SP)) + _many(_slashy, n // 2)
    ),
    "slashy_and_dotted": lambda n: _many(lambda: _slashy() + _dotted(), n),
    "jwt_prefix_in_dots": lambda n: _repeat("eyJa.b.", n),
    "aws_in_dots": lambda n: _repeat(AWS + ".", n),
    "bearer_repeat": lambda n: _repeat("Bearer abcdefgh ", n),
    "bearer_quote": lambda n: _repeat('Bearer "abcdefgh ', n),
    "bearer_no_token": lambda n: _repeat("Bearer ", n),
    "authorization_spaces": lambda n: "Authorization:" + " " * n + "x",
    "label_hex": lambda n: _repeat("key=" + "0123456789abcdef" * 2 + "zz ", n),
    "label_only": lambda n: _repeat("api_key: ", n),
    "label_long_prefix": lambda n: "a" * n + "token=",
    "hex_long": lambda n: "token=" + "ab" * (n // 2),
    "pem_openers": lambda n: _repeat(PEM_OPEN + chr(10), n),
    "pem_body": lambda n: PEM_OPEN + chr(10) + "a" * n,
    "slack_webhook_prefix": lambda n: _repeat("https://hooks.slack.com/services/", n),
    "slack_token_pieces": lambda n: "xoxb-" + "1-" * (n // 2),
    "discord_dots": lambda n: _repeat("a.", n),
    "long_alnum": lambda n: _tok(n),
    "long_base64_padding": lambda n: _tok(n) + "==",
    "separators": lambda n: _repeat("a/b-c_d ", n),
    "equals_and_colons": lambda n: _repeat("k=v:", n),
    "at_and_scheme": lambda n: _repeat("a@b://", n),
}


# Cases whose quadratic cost only shows once there are many matches to compare.
_SHAPE_SIZES = dict.fromkeys(
    ("named_then_dotted", "named_then_slashy", "slashy_and_dotted"), (20000, 400000)
)


@pytest.mark.parametrize("entropy", [False, True])
@pytest.mark.parametrize("name", sorted(SHAPE_ATTACKS))
def test_find_spans_is_linear(name: str, entropy: bool) -> None:
    build = SHAPE_ATTACKS[name]
    small, large = _SHAPE_SIZES.get(name, (10_000, 100_000))
    _check_linear(lambda n: find_spans(build(n), entropy=entropy), small, large)
    _check_linear(lambda n: redact_text(build(n), entropy=entropy), small, large)


# Nested and deep inputs through the name matcher.
def _nested_dicts(n: int) -> object:
    return {
        f"k{i}": {"password": "p", "x": [1, {"token": "t"}]} for i in range(n // 20)
    }


def _deep_list(n: int) -> object:
    value: object = "v"
    for _ in range(min(n, 900)):
        value = [value]
    return value


@pytest.mark.parametrize(
    "build", [_nested_dicts, lambda n: ["a"] * n, lambda n: {"a_" * n: 1}]
)
def test_name_walk_is_linear(build: Callable[[int], object]) -> None:
    _check_linear(lambda n: _redactor.redact(build(n)))


def test_deep_nesting_is_bounded() -> None:
    assert _best(lambda: _redactor.redact(_deep_list(100_000))) < 2.0


# Interval lookups. Counted in comparisons, so the result does not depend on the machine.
class _Num(int):
    """An int that counts every ordering comparison made on it."""

    comparisons = 0

    def __lt__(self, other: int) -> bool:
        _Num.comparisons += 1
        return int.__lt__(self, other)

    def __gt__(self, other: int) -> bool:
        _Num.comparisons += 1
        return int.__gt__(self, other)

    def __le__(self, other: int) -> bool:
        _Num.comparisons += 1
        return int.__le__(self, other)

    def __ge__(self, other: int) -> bool:
        _Num.comparisons += 1
        return int.__ge__(self, other)


def _counted_intervals(n: int) -> list:
    # Short intervals spread out, so every query has to be placed among all n of them.
    return [(_Num(10 * i), _Num(10 * i + 4), "x") for i in range(n)]


def _comparisons_per_query(n: int, run) -> float:
    intervals = _counted_intervals(n)
    queries = [(_Num(10 * i + 5), _Num(10 * i + 7)) for i in range(n)]
    probe = run(intervals)
    _Num.comparisons = 0
    for start, end in queries:
        probe(start, end)
    return _Num.comparisons / n


@pytest.mark.parametrize("n", [1_000, 16_000])
@pytest.mark.parametrize(
    "run",
    [
        lambda intervals: _intervals.Cover(intervals).touches,
        lambda intervals: _intervals.FirstOverlap(intervals).first_start,
    ],
    ids=["cover", "first_overlap"],
)
def test_interval_lookup_makes_logarithmic_comparisons(n: int, run) -> None:
    # Fails on a scan per query (about n comparisons each), which is quadratic overall.
    per_query = _comparisons_per_query(n, run)
    assert per_query <= 2 * math.log2(n) + 4, per_query
