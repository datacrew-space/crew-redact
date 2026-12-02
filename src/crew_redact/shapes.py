"""Hide values by their shape: patterns for well-known key formats.

Finds spans of text that match a known credential format (cloud access keys, API keys, tokens,
JWTs, webhook URLs, private-key blocks, ``Bearer`` / ``Authorization`` values). Detection only: it
returns offsets and never stores or returns a value of its own. :func:`redact_text` replaces the
spans with text the caller chooses.

The random-text check in :mod:`crew_redact.entropy` is off by default; ``entropy=True`` adds it.

Standard library only.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import Callable

from crew_redact.entropy import (
    ENTROPY_KIND,
    ENTROPY_TOKEN_RE,
    _dotted_candidates,
    _is_entropy_secret,
    _labelled_hex_spans,
)

# --- Named patterns ---------------------------------------------------------

AWS_KEY_RE = re.compile(
    r"(?<![A-Z0-9])(?:A3T[A-Z0-9]|ABIA|ACCA|AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"
)
# `(?<![A-Za-z0-9_])`: `sk-` glued onto the end of a word ("...ask-before...")
# is part of that word, not a key.
ANTHROPIC_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])sk-ant-[A-Za-z0-9_-]{20,}")
OPENAI_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])sk-(?!ant-)[A-Za-z0-9_-]{20,}")
GITHUB_TOKEN_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})"
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
SLACK_TOKEN_RE = re.compile(r"\bxox[abposr]-(?:[0-9]+-)+[A-Za-z0-9]+", re.IGNORECASE)
SLACK_WEBHOOK_RE = re.compile(
    r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+"
)
STRIPE_KEY_RE = re.compile(r"\b[rs]k_live_[0-9A-Za-z]{24,}")
DISCORD_BOT_TOKEN_RE = re.compile(
    r"\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"
)
# A whole PEM block when its END line is present; otherwise everything from the
# BEGIN line on (a truncated paste is still a private key).
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN[A-Z ]*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:.*?-----END[A-Z ]*PRIVATE KEY(?: BLOCK)?-----|.*\Z)",
    re.DOTALL,
)

# The hardened Bearer/Authorization regex.
# The token stops at whitespace, quotes, commas, semicolons and angle brackets,
# and at a following `Bearer<ws>` / `Authorization:<ws>` keyword, which starts a
# NEW pair absorbed into the same match (so glued pairs redact both tokens). A
# keyword that starts lowercase and is glued onto a preceding letter
# (`pallbearer x`, `reauthorization: x`) is the tail of an ordinary word and is
# skipped. Accepted residual risk: a lowercase `bearer` glued behind a letter.
_KEYWORD = r"(?:(?<![A-Za-z])(?i:bearer|authorization:)|[BA](?i:earer|uthorization:))"
_KEYWORD_ANY = r"(?i:bearer|authorization:)"
#: A NUL is never part of a token: no token class below takes it.
_BLANK = "\x00"
_KEYWORD_STOP = _KEYWORD_ANY + r"\s"
_TOKEN = r"(?:(?!" + _KEYWORD_STOP + r")[^\s\"',;<>" + _BLANK + r"]){8,}"
BEARER_RE = re.compile(
    _KEYWORD + r"\s+" + _TOKEN + r"(?:" + _KEYWORD_ANY + r"\s+" + _TOKEN + r")*"
)
# Looser than BEARER_RE on purpose: keyword + any 8
# non-space characters, so a value the strict token class stops short of (a
# quote or bracket at its start) is still replaced. It is a detector like the
# rest, so detection and any later check are one matcher.
# It applies only where the strict pattern found nothing (see ``find_spans``); to
# go back to strict-only detection, drop that block.
BEARER_LOOSE_RE = re.compile(_KEYWORD + r"\s+[^\s" + _BLANK + r"]\S{7,}")

#: The shortest text any detector can match (a Slack token `xoxb-1-a`, a JWT
#: `eyJa.b.c`: 8 characters; every other pattern needs more). Shorter text holds
#: no secret, so callers may skip detection for it. Lower this if a
#: detector is added that can match less.
MIN_SECRET_LENGTH = 8

#: Order breaks ties between equally long overlapping matches: earlier wins.
NAMED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", PRIVATE_KEY_RE),
    ("aws_access_key", AWS_KEY_RE),
    ("anthropic_api_key", ANTHROPIC_KEY_RE),
    ("openai_api_key", OPENAI_KEY_RE),
    ("github_token", GITHUB_TOKEN_RE),
    ("slack_token", SLACK_TOKEN_RE),
    ("slack_webhook", SLACK_WEBHOOK_RE),
    ("stripe_key", STRIPE_KEY_RE),
    ("discord_bot_token", DISCORD_BOT_TOKEN_RE),
    ("jwt", JWT_RE),
    ("bearer_token", BEARER_RE),
)


# A secret glued onto another token shape can be cut short by the pattern that
# matched first: any token-character run still touching the span's end is part
# of it. A `.` continues the run only when an alphanumeric follows, so a
# sentence-final period is left alone.
_CONTINUATION_RE = re.compile(r"(?:[A-Za-z0-9_-]|\.(?=[A-Za-z0-9_-]))+")


class _Runs:
    """Where each run of token characters and dots ends, found in one pass.

    A match is extended through the rest of its run. Scanning on from every match
    is quadratic when many matches sit in one long run, so the runs are found once
    and each query is a bisection.
    """

    def __init__(self, text: str) -> None:
        self._starts: list[int] = []
        self._ends: list[int] = []
        for m in _CONTINUATION_RE.finditer(text):
            self._starts.append(m.start())
            self._ends.append(m.end())

    def extend(self, end: int) -> int:
        i = bisect_right(self._starts, end) - 1
        if i >= 0 and end < self._ends[i]:
            return self._ends[i]
        return end


class _Cover:
    """The union of some ``(start, end, ...)`` intervals, answering "does this
    range touch any of them" by bisection (a scan per query is quadratic)."""

    def __init__(self, intervals: list[tuple[int, int, str]]) -> None:
        self._starts: list[int] = []
        self._ends: list[int] = []
        for start, end, _ in sorted(intervals):
            if self._ends and start < self._ends[-1]:
                self._ends[-1] = max(self._ends[-1], end)
            else:
                self._starts.append(start)
                self._ends.append(end)

    def touches(self, start: int, end: int) -> bool:
        i = bisect_left(self._starts, end) - 1
        return i >= 0 and self._ends[i] > start


@dataclass(frozen=True)
class Span:
    """One detected secret span in the scanned text. Holds offsets, never the value."""

    start: int
    end: int
    kind: str
    detector: str


def find_spans(text: str, *, entropy: bool = False) -> list[Span]:
    """Every candidate span, overlapping ones merged into one.

    A merged span covers all its members, so no fragment of an overlapped
    secret is left behind. It takes the kind of its best member: any named
    pattern beats the random-text check (it says more about what the secret
    is), then the longer member, then pattern order.

    ``entropy`` adds the random-text check (:mod:`crew_redact.entropy`). It is off by default.
    """
    order = {kind: i for i, (kind, _) in enumerate(NAMED_PATTERNS)}
    runs = _Runs(text)
    candidates: list[tuple[int, int, str]] = []
    for kind, pattern in NAMED_PATTERNS:
        for m in pattern.finditer(text):
            candidates.append((m.start(), runs.extend(m.end()), kind))
    strict_cover = _Cover(candidates)
    for m in BEARER_LOOSE_RE.finditer(text):
        if not strict_cover.touches(m.start(), m.end()):
            candidates.append((m.start(), runs.extend(m.end()), "bearer_token"))
    named = list(candidates)
    if entropy:
        named_cover = _Cover(named)

        # Entropy detections for a run with `/` or `-`, labelled hex and dotted
        # runs never touch a named match or a span the fallback already found:
        # merging would widen that span to the glued prefix and change its text.
        fallback: list[tuple[int, int, str]] = []
        judged = [
            (m, _is_entropy_secret(m.group(0))) for m in ENTROPY_TOKEN_RE.finditer(text)
        ]
        for m, is_secret in judged:
            if is_secret and "/" not in m.group(0) and "-" not in m.group(0):
                fallback.append((m.start(), runs.extend(m.end()), ENTROPY_KIND))
        found_before = named + fallback
        for m, is_secret in judged:
            token = m.group(0)
            if (
                is_secret
                and ("/" in token or "-" in token)
                and not any(c[0] < m.end() and c[1] > m.start() for c in found_before)
            ):
                fallback.append((m.start(), runs.extend(m.end()), ENTROPY_KIND))
        candidates.extend(fallback)
        for start, end in _labelled_hex_spans(text):
            if not named_cover.touches(start, end):
                candidates.append((start, runs.extend(end), ENTROPY_KIND))
        candidates.extend(_dotted_candidates(text, named, fallback))
    if not candidates:
        return []
    candidates.sort(key=lambda c: (c[0], -(c[1] - c[0]), order.get(c[2], len(order))))
    merged: list[list] = []  # [start, end, kind, best_score]

    def score(kind: str, length: int) -> tuple[int, int, int]:
        return (kind != ENTROPY_KIND, length, -order.get(kind, len(order)))

    for start, end, kind in candidates:
        this = score(kind, end - start)
        if merged and start < merged[-1][1]:
            cur = merged[-1]
            cur[1] = max(cur[1], end)
            if this > cur[3]:
                cur[2], cur[3] = kind, this
        else:
            merged.append([start, end, kind, this])
    return [
        Span(
            start=start,
            end=end,
            kind=kind,
            detector="entropy" if kind == ENTROPY_KIND else f"named:{kind}",
        )
        for start, end, kind, _ in merged
    ]


def redact_text(
    text: str,
    replacement: str | Callable[[Span], str] = "[REDACTED]",
    *,
    entropy: bool = False,
) -> str:
    """``text`` with every span from :func:`find_spans` replaced.

    ``replacement`` is the text that stands in for a hidden value, or a function that takes the
    :class:`Span` and returns it (for example to name the ``kind``). The caller chooses; nothing
    is stored.

    Raises :class:`TypeError` if ``replacement`` is neither a string nor callable, or if the
    callable returns something other than a string.

    Running it again on its own output is not guaranteed to leave the text alone: with the default
    replacement, ``Authorization: Bearer <token>`` becomes ``Authorization: [REDACTED]``, and a
    second pass reads ``[REDACTED]`` as the token and drops the label. Redact once.
    """
    if not isinstance(replacement, str) and not callable(replacement):
        raise TypeError(
            f"replacement must be a str or a callable, not {type(replacement).__name__}"
        )
    spans = find_spans(text, entropy=entropy)
    if not spans:
        return text
    parts: list[str] = []
    pos = 0
    for span in spans:
        parts.append(text[pos : span.start])
        value = replacement if isinstance(replacement, str) else replacement(span)
        if not isinstance(value, str):
            raise TypeError(
                f"replacement callable must return a str, not {type(value).__name__}"
            )
        parts.append(value)
        pos = span.end
    parts.append(text[pos:])
    return "".join(parts)


__all__ = [
    "MIN_SECRET_LENGTH",
    "NAMED_PATTERNS",
    "Span",
    "find_spans",
    "redact_text",
]
