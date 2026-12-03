"""Shape-based redaction: known key formats found in free text."""

import time

import pytest
from _fakes import HITS, alnum_run, join, rng

from crew_redact import NAMED_PATTERNS, Span, find_spans, redact_text

pytestmark = pytest.mark.unit


def test_there_is_one_fixture_per_named_pattern() -> None:
    assert sorted(HITS) == sorted(kind for kind, _ in NAMED_PATTERNS)


@pytest.mark.parametrize("kind", sorted(HITS))
def test_each_named_kind_is_found_with_exact_bounds(kind: str) -> None:
    secret = HITS[kind]
    text = f"before {secret} after"
    spans = find_spans(text)
    assert spans == [
        Span(
            start=len("before "),
            end=len("before ") + len(secret),
            kind=kind,
            detector="named:" + kind,
        )
    ]


@pytest.mark.parametrize("kind", sorted(HITS))
def test_redact_text_hides_each_kind_and_keeps_the_rest(kind: str) -> None:
    out = redact_text(f"before {HITS[kind]} after")
    assert out == "before [REDACTED] after"


def test_the_caller_chooses_the_replacement_text() -> None:
    text = "key {} end".format(HITS["github_token"])
    assert redact_text(text, "<hidden>") == "key <hidden> end"
    assert redact_text(text, lambda s: f"<{s.kind}>") == "key <github_token> end"


def test_clean_text_is_returned_unchanged() -> None:
    text = "nothing to see here"
    assert find_spans(text) == []
    assert redact_text(text) is text


@pytest.mark.parametrize(
    "text",
    [
        "",
        "Plain prose about a bearer token and how authorization works in general.",
        "Short ids like abc123, doc-42 and run_7 are not secrets.",
        "The pallbearer walked; reauthorization: pending.",
        "an ask-before-you-act rule; task-management-with-long-hyphenated-words",
        "See [[some-note-about-how-keys-are-stored]] for details.",
    ],
)
def test_non_secrets_are_left_alone(text: str) -> None:
    assert find_spans(text) == []


def test_sk_glued_onto_the_end_of_a_word_is_not_a_key() -> None:
    assert find_spans("please ask-" + "a" * 30) == []
    assert find_spans("x_sk-" + "a" * 30) == []


def test_the_anthropic_prefix_is_not_also_an_openai_match() -> None:
    (span,) = find_spans(HITS["anthropic_api_key"])
    assert span.kind == "anthropic_api_key"


def test_an_unterminated_private_key_block_is_still_hidden() -> None:
    text = "x -----BEGIN " + "PRIVATE KEY-----\nFAKEFAKE\nmore lines\n"
    (span,) = find_spans(text)
    assert (span.kind, span.start, span.end) == ("private_key", 2, len(text))


def test_a_complete_private_key_block_stops_at_its_end_line() -> None:
    block = HITS["private_key"]
    out = redact_text(f"a {block} b")
    assert out == "a [REDACTED] b"


def test_bearer_value_stops_at_a_quote() -> None:
    token = join("abcdefghij", "klmnopqrstuv", "wxyz0123456789ABCD")
    text = f'curl -H "Authorization: Bearer {token}" https://api.example.com/items'
    out = redact_text(text)
    assert token not in out
    assert out.endswith('" https://api.example.com/items')


def test_an_authorization_header_with_a_bare_token_is_hidden() -> None:
    token = join("abcd", "efgh", "12345678")
    assert redact_text("Authorization: " + token) == "[REDACTED]"
    assert redact_text("authorization: " + token) == "[REDACTED]"


def test_two_bearer_tokens_glued_together_are_both_hidden() -> None:
    t1, t2 = join("firsttok", "en12345"), join("secondto", "ken6789")
    out = redact_text(f"Bearer {t1}&bearer {t2}")
    assert t1 not in out
    assert t2 not in out


def test_the_loose_bearer_rule_covers_a_value_the_strict_one_stops_short_of() -> None:
    value = join('"quoted', "value1234")
    spans = find_spans("Bearer " + value)
    assert spans
    assert spans[0].end == len("Bearer ") + len(value)


def test_a_secret_glued_onto_another_token_shape_is_hidden_whole() -> None:
    text = "x {}more_chars-here and tail".format(HITS["github_token"])
    out = redact_text(text)
    assert out == "x [REDACTED] and tail"


def test_a_sentence_final_period_is_left_alone() -> None:
    out = redact_text("token {}.".format(HITS["github_token"]))
    assert out == "token [REDACTED]."


def test_overlapping_matches_merge_into_one_span() -> None:
    text = "Authorization: Bearer {}".format(HITS["jwt"])
    (span,) = find_spans(text)
    assert (span.start, span.end) == (len("Authorization: "), len(text))
    assert span.kind == "bearer_token"


def test_many_secrets_in_one_text() -> None:
    parts = [HITS["aws_access_key"], HITS["stripe_key"], HITS["github_token"]]
    text = " | ".join(f"k{i}={p}" for i, p in enumerate(parts))
    assert redact_text(text) == "k0=[REDACTED] | k1=[REDACTED] | k2=[REDACTED]"


def test_detection_returns_offsets_only() -> None:
    (span,) = find_spans("x " + HITS["github_token"])
    assert set(vars(span)) == {"start", "end", "kind", "detector"}


def test_random_text_is_not_checked_unless_asked() -> None:
    r = rng(1)
    value = alnum_run(r, 48)
    text = f"the value is {value} ok"
    assert find_spans(text) == []
    assert redact_text(text) == text
    assert find_spans(text, entropy=True)
    assert value not in redact_text(text, entropy=True)


# --- Time bounds: many short matches in one long dotted run -------------------------------------


def _timed(text: str, entropy: bool) -> float:
    start = time.perf_counter()
    find_spans(text, entropy=entropy)
    return time.perf_counter() - start


_DOTTED_RUNS = {
    "jwt_prefix": "eyJa.b.",
    "aws_key": "AKIA" + "ABCDEFGHIJKLMNOP" + ".",
}


@pytest.mark.parametrize("entropy", [False, True])
@pytest.mark.parametrize("name", sorted(_DOTTED_RUNS))
def test_many_matches_in_one_dotted_run_scale_linearly(
    name: str, entropy: bool
) -> None:
    unit = _DOTTED_RUNS[name]
    small = unit * (4_000 // len(unit))
    large = unit * (40_000 // len(unit))  # 10x
    # Each round times both sizes back to back, so a busy machine slows both alike. The best
    # round counts. Linear is about 10x; quadratic is about 100x. 40x leaves room for noise.
    best_ratio = float("inf")
    best_large = float("inf")
    for _ in range(7):
        t_small = max(_timed(small, entropy), 1e-4)
        t_large = _timed(large, entropy)
        best_ratio = min(best_ratio, t_large / t_small)
        best_large = min(best_large, t_large)
    assert best_ratio < 40, best_ratio
    assert best_large < 5.0


class _Item:
    pass


@pytest.mark.parametrize("bad", [None, 3, b"x", ["x"]])
def test_redact_text_rejects_a_replacement_that_is_not_str_or_callable(bad) -> None:
    with pytest.raises(TypeError, match="str or a callable"):
        redact_text("nothing to hide here", bad)  # even when nothing matches


def test_redact_text_rejects_a_callable_returning_a_non_str() -> None:
    text = "key " + HITS["aws_access_key"]
    with pytest.raises(TypeError, match="must return a str"):
        redact_text(text, lambda span: None)  # type: ignore[arg-type,return-value]
    with pytest.raises(TypeError, match="must return a str"):
        redact_text(text, lambda span: 7)  # type: ignore[arg-type,return-value]


def test_redact_text_is_not_idempotent_with_the_default_replacement() -> None:
    # Documented: the second pass reads the replacement as the token and drops the label.
    once = redact_text("Authorization: Bearer a1B2c3D4e5")
    assert once == "Authorization: [REDACTED]"
    assert redact_text(once) == "[REDACTED]"


def test_a_match_ending_where_a_token_run_starts_takes_the_whole_run() -> None:
    # The span ends at the `=`, and the run after it starts right there: the random-text span
    # that grows out of it reaches the end of that run (same as the original detector).
    token = HITS["github_token"]
    for tail in ("=abc", "=abc.def"):
        text = token + tail
        assert [(s.start, s.end) for s in find_spans(text, entropy=True)] == [
            (0, len(text))
        ]
