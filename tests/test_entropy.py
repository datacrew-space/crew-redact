"""The random-text check: off by default, and what it flags when it is on.

Every corpus is built at runtime from a seeded generator, so no secret-shaped value is committed.
Bounds are asserted rather than exact counts: a shape may miss at most 2% of its corpus.
"""

import itertools
import time
import uuid

import pytest
from _fakes import ALNUM, alnum_run, b64, b64url, hex_run, join, letters_run, rng

from crew_redact import entropy as ent
from crew_redact import find_spans, redact_text

pytestmark = pytest.mark.unit

_R = rng(2285)
_N = 300
_MAX_MISS = 0.02


def _spans(text: str):
    return find_spans(text, entropy=True)


def _covered(text: str, value: str) -> bool:
    """Every character of ``value`` sits inside some span (adjacent spans count)."""
    start = text.index(value)
    hit = [False] * len(value)
    for s in _spans(text):
        for i in range(max(s.start, start), min(s.end, start + len(value))):
            hit[i - start] = True
    return all(hit)


def _miss_rate(make, wrap) -> float:
    misses = 0
    for _ in range(_N):
        value = make()
        misses += not _covered(wrap(value), value)
    return misses / _N


# --- off by default --------------------------------------------------------


def test_the_check_is_off_unless_asked() -> None:
    value = alnum_run(rng(1), 48)
    text = f"the value is {value} ok"
    assert find_spans(text) == []
    assert redact_text(text) == text
    assert _spans(text)


def test_named_patterns_do_not_depend_on_the_check() -> None:
    text = "x " + join("gh", "p_", alnum_run(rng(2), 36)) + " y"
    assert [(s.start, s.end, s.kind) for s in find_spans(text)] == [
        (s.start, s.end, s.kind) for s in _spans(text)
    ]


# --- labelled hex ------------------------------------------------------------

_LABELLED = {
    "env": "API_KEY={v}",
    "export": "export GITHUB_TOKEN={v}",
    "json": '{{"token": "{v}"}}',
    "yaml": "client_secret: {v}",
    "single-quoted": "password='{v}'",
    "header": "X-Api-Key: {v}",
    "auth-header": "Authorization: {v}",
    "camel": "accessToken = {v}",
    "cli-flag": "--auth-token={v}",
}


@pytest.mark.parametrize("length", [32, 40, 64])
@pytest.mark.parametrize("shape", sorted(_LABELLED))
def test_a_labelled_hex_secret_is_found(shape: str, length: int) -> None:
    template = _LABELLED[shape]
    assert (
        _miss_rate(lambda: hex_run(_R, length), lambda v: template.format(v=v))
        <= _MAX_MISS
    )


def test_a_bearer_hex_token_is_still_a_named_match() -> None:
    spans = _spans("Authorization: Bearer " + hex_run(_R, 40))
    assert spans
    assert all(s.detector == "named:bearer_token" for s in spans)


@pytest.mark.parametrize(
    "template",
    [
        "{v}",
        "commit {v} merged",
        "sha: {v}",
        "sha256={v}",
        "checksum: {v}",
        "digest = {v}",
        "cache_key={v}",
        "etag: {v}",
        "see https://example.com/o/r/commit/{v}",
        "- `{v}` fix(parser)",
        "{v}  tests/test_a.py",
    ],
)
def test_bare_hashes_and_hash_labels_stay_readable(template: str) -> None:
    values = [hex_run(_R, n) for n in (32, 40, 64) for _ in range(100)]
    tripped = [v for v in values if _spans(template.format(v=v))]
    assert tripped == [], f"{len(tripped)} bare hashes redacted"


def test_a_low_entropy_hex_run_next_to_a_label_is_left_alone() -> None:
    assert _spans("token=" + "0" * 40) == []
    assert _spans("secret: " + "ab" * 20) == []


def test_a_label_glued_onto_the_end_of_a_word_is_not_a_credential_label() -> None:
    assert _spans("author: " + hex_run(_R, 40)) == []
    assert _spans("keyword = " + hex_run(_R, 40)) == []


# --- base64, url-safe base64, mixed alphanumerics -------------------------------


@pytest.mark.parametrize("pad", [False, True])
@pytest.mark.parametrize("length", [32, 40, 64])
@pytest.mark.parametrize("alphabet", ["base64", "urlsafe"])
def test_random_base64_is_found(alphabet: str, length: int, pad: bool) -> None:
    make = b64 if alphabet == "base64" else b64url
    assert (
        _miss_rate(lambda: make(_R, length, pad), lambda v: f"The value is {v} ok.")
        <= _MAX_MISS
    )


@pytest.mark.parametrize("length", [32, 40, 64])
def test_random_mixed_alphanumerics_are_found(length: int) -> None:
    assert (
        _miss_rate(lambda: alnum_run(_R, length), lambda v: f"The value is {v} ok.")
        <= _MAX_MISS
    )


def _underscore_inside() -> str:
    chars = list(alnum_run(_R, 40))
    chars[20] = "_"
    return "".join(chars)


@pytest.mark.parametrize(
    "make",
    [
        _underscore_inside,
        lambda: alnum_run(_R, 18) + "_" + alnum_run(_R, 18),
        lambda: letters_run(_R, 40),
    ],
    ids=["underscore-inside", "underscore-halves", "letters-only"],
)
def test_adversarial_shapes_are_found(make) -> None:
    assert _miss_rate(make, lambda v: "key " + v) <= _MAX_MISS


# --- JWT-like dotted tokens ---------------------------------------------------


def _dotted() -> str:
    return f"{b64url(_R, _R.choice([20, 36]))}.{b64url(_R, _R.choice([60, 120]))}.{b64url(_R, 43)}"


def _two_parts() -> str:
    return f"{alnum_run(_R, 24)}.{alnum_run(_R, 24)}"


@pytest.mark.parametrize("make", [_dotted, _two_parts], ids=["three", "two"])
def test_dotted_tokens_are_found_whole(make) -> None:
    assert _miss_rate(make, lambda v: f"Token {v} issued.") <= _MAX_MISS


def test_a_span_the_plain_fallback_found_keeps_its_exact_bounds() -> None:
    """The extra checks only add detections: a plain run keeps its bounds."""
    for make in (lambda: alnum_run(_R, 40), _underscore_inside, lambda: b64(_R, 40)):
        for _ in range(100):
            text = f"a {make()} b"
            old = [
                m
                for m in ent.ENTROPY_TOKEN_RE.finditer(text)
                if not ent._HEX_ONLY_RE.match(m.group(0))
                and "/" not in m.group(0)
                and "-" not in m.group(0)
                and ent.shannon_entropy(m.group(0)) >= ent.ENTROPY_THRESHOLD
                and not ent.looks_like_identifier(m.group(0))
            ]
            for m in old:
                assert any(
                    (s.start, s.end) == (m.start(), m.end()) for s in _spans(text)
                )


def test_a_named_secret_behind_a_slug_or_path_keeps_its_exact_span() -> None:
    token = join("gh", "p_", alnum_run(_R, 36))
    for prefix in ("t-", "a/b/", "x-y/", "docs/"):
        text = f"see {prefix}{token} now"
        start = text.index(token)
        named = [s for s in _spans(text) if s.detector.startswith("named:")]
        assert [(s.start, s.end) for s in named] == [(start, start + len(token))]
        assert all(s.start >= start for s in _spans(text))


# --- false positives: zero trips ---------------------------------------------------

_WORDS = [
    "Access", "Grain", "Change", "Requires", "Rebuild", "Connection", "Pool", "Exhausted",
    "Request", "Handler", "Session", "Factory", "Validation", "Schema", "Registry",
    "Migration", "Runner", "Retry", "Backoff", "Policy", "Document", "Chunk", "Writer",
    "Index", "Builder", "Resolver", "Provider", "Adapter", "Executor", "Scheduler",
]  # fmt: skip


def _identifiers():
    r = rng(7)
    names = []
    while len(names) < 600:
        words = [r.choice(_WORDS) for _ in range(r.randint(4, 6))]
        camel = "".join(words)
        if len(camel) < 32:
            continue
        names.append(camel)
        names.append(camel[0].lower() + camel[1:])
        names.append("_".join(w.lower() for w in words))
        names.append("_".join(w.upper() for w in words))
        names.append("-".join(w.lower() for w in words))
    return names


def test_no_identifier_name_trips() -> None:
    names = _identifiers()
    assert len(names) > 500
    assert [n for n in names if _spans(n)] == []


def test_the_gate_is_what_clears_them() -> None:
    def ungated(token: str) -> bool:
        return not (
            ent._HEX_ONLY_RE.match(token)
            or "/" in token
            or "-" in token
            or ent.shannon_entropy(token) < ent.ENTROPY_THRESHOLD
        )

    names = _identifiers()
    assert sum(ungated(n) for n in names) >= 50


def test_slugs_uuids_and_paths_do_not_trip() -> None:
    samples = [
        "docs/guides/getting-started-with-the-library/overview",
        "wikilink-slug-that-is-quite-long-indeed-and-hyphenated",
        "https://example.com/some/long/path/with-many-words-in-it/and-more/index.html",
        "src/crew_redact/some_module_with_a_long_name/another_long_file_name.py",
    ]
    samples += [str(uuid.UUID(int=_R.getrandbits(128), version=4)) for _ in range(200)]
    samples += ["note_X/" + str(uuid.UUID(int=_R.getrandbits(128), version=4))]
    assert [s for s in samples if _spans(s)] == []


def test_ordinary_prose_does_not_trip() -> None:
    prose = (
        "A bearer token is sent in a header. Passwords should be long and unique; the quick "
        "brown fox jumps over the lazy dog while the configuration file is reloaded."
    )
    assert _spans(prose) == []


@pytest.mark.parametrize(
    "name",
    [
        "ConnectionPoolExhaustedRetryPolicyError",
        "validate_request_with_schema_registry",
        "validateRequestWithSchemaRegistryNow",
        "MAX_RETRY_BACKOFF_SECONDS_PER_ATTEMPT",
        "maxRetryBackoffSecondsPerAttemptValue",
    ],
)
def test_identifiers_in_every_case_style_are_recognised(name: str) -> None:
    assert ent.looks_like_identifier(name)
    assert ent.ENTROPY_TOKEN_RE.fullmatch(name) is not None


def test_random_tokens_are_not_identifiers() -> None:
    assert not any(ent.looks_like_identifier(alnum_run(_R, 40)) for _ in range(200))


# --- the label prefilter returns what the plain regex would ---------------------------


def _unfiltered_labelled_hex_spans(text: str):
    """The detector with no early exit: every text goes through the label regex."""
    spans = []
    for m in ent._LABELLED_HEX_RE.finditer(text):
        value = m.group("value")
        if len(value) < ent.MIN_LABELLED_HEX_LEN or ent._NOT_A_CREDENTIAL_RE.search(
            ent._label_of(text, m.start("word"), m.end("word"))
        ):
            continue
        if ent.shannon_entropy(value) >= ent.LABELLED_HEX_MIN_ENTROPY:
            spans.append((m.start("value"), m.end("value")))
    return spans


_LABELS = [
    "api_key", "API-KEY", "token", "Secret", "password", "pwd", "Authorization",
    "bearer", "credentials", "CACHE_KEY", "build.commit_token", "etag_token",
    "x-api-key", "key",
]  # fmt: skip
_JOINERS = ["=", ": ", " = ", '": "', "=>", "' : '", '":"', "=\n", ":\t"]
_TAILS = ["", " ", "\n", ".", ",", '"', "g", "_", "-", "=", "/", "+", "zz", ";"]
_FILLERS = ["", "plain words here ", "x" * 70]


def _generated_cases():
    r = rng(2328)
    cases = []
    for label, joiner, tail, filler in itertools.product(
        _LABELS, _JOINERS, _TAILS, _FILLERS
    ):
        for size in (31, 32, 33, 40, 64):
            cases.append(f"{filler}{label}{joiner}{hex_run(r, size)}{tail}")
    cases += [
        "",
        "a",
        "key=",
        "token=" + "f" * 31,
        "token=" + "f" * 32,
        "token=" + "0a" * 16,
        "token=" + "1" * 200 + "g",
        "key" * 500,
        "0123456789abcdef" * 20,
    ]
    return cases


def test_the_prefilter_returns_the_same_spans_as_the_plain_regex() -> None:
    cases = _generated_cases()
    assert any(_unfiltered_labelled_hex_spans(c) for c in cases)
    assert any(not _unfiltered_labelled_hex_spans(c) for c in cases)
    for text in cases:
        assert ent._labelled_hex_spans(text) == _unfiltered_labelled_hex_spans(text)


def test_a_value_of_exactly_the_minimum_length_is_found() -> None:
    value = hex_run(rng(1), ent.MIN_LABELLED_HEX_LEN)
    text = "api_" + "key=" + value
    assert ent._labelled_hex_spans(text) == [(len(text) - len(value), len(text))]
    assert ent._labelled_hex_spans(text[:-1]) == []


# --- time stays linear ----------------------------------------------------------------

_SIZE = 20_000
_BUDGET_SECONDS = 5.0


@pytest.mark.parametrize(
    "build",
    [
        lambda: b64url(rng(7), _SIZE),
        lambda: "".join(rng(7).choice(ALNUM + "_") for _ in range(_SIZE)) + ".\n",
        lambda: "token = key: secret " * (_SIZE // 20),
        lambda: "key" * (_SIZE // 3),
        lambda: "password" + " " * _SIZE + "=",
        lambda: "a" * 8 + (("." + "a" * 8) * (_SIZE // 9)),
    ],
    ids=[
        "urlsafe-run",
        "word-run",
        "label-dense",
        "key-repeated",
        "label-spaces",
        "dots",
    ],
)
def test_time_stays_bounded_on_long_inputs(build) -> None:
    text = build()
    started = time.perf_counter()
    _spans(text)
    assert time.perf_counter() - started < _BUDGET_SECONDS


def test_labelled_hex_is_found_after_a_long_prefix_run() -> None:
    value = hex_run(rng(3), 40)
    text = "x" * 5000 + " " + "API" + "_KEY=" + value
    assert [(s.end - s.start) for s in _spans(text)] == [len(value)]


def test_the_module_has_no_third_party_imports() -> None:
    import ast
    import sys
    from pathlib import Path

    stdlib = getattr(sys, "stdlib_module_names", None)
    if stdlib is None:
        pytest.skip("needs Python 3.10+ (sys.stdlib_module_names)")
    pkg = Path(ent.__file__).parent
    for path in pkg.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                roots = {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0, "relative import in " + path.name
                roots = {(node.module or "").split(".")[0]}
            else:
                continue
            assert roots <= set(stdlib) | {"crew_redact"}, (path.name, roots)
