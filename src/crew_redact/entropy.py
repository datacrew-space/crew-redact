"""Random-text (high-entropy) check.

Off by default: pass ``entropy=True`` to :func:`crew_redact.shapes.find_spans` to turn it on. It
looks for runs of token-shaped characters that look random (base64, url-safe base64, mixed
alphanumerics, JWT-like dotted tokens, and hex next to a credential label), and it has gates that
keep code identifiers, paths, slugs, git SHAs and content hashes from being flagged. Each gate is a
fix for a false-positive class seen in real text. It is a guess, so expect both misses and false
positives, which is why it is never on unless the caller asks.

Standard library only.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from crew_redact._intervals import Cover, FirstOverlap

# --- High-entropy fallback --------------------------------------------------

#: A long run of token-shaped characters. 32 is the shortest run that keeps the
#: fallback meaningful without flagging common short identifiers. `=` only as
#: trailing base64 padding, so `key=<secret>` scans the secret, not `key=`
#: glued onto it (`=` is not allowed anywhere else, so `name=` never decides the span).
ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{32,}={0,2}")
#: bits/char. Real base64/base62 secrets run ~4.0-4.5; prose runs lower.
ENTROPY_THRESHOLD = 4.0
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
ENTROPY_KIND = "high_entropy"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    length = len(s)
    return -sum((n / length) * math.log2(n / length) for n in Counter(s).values())


# Identifier gate for the entropy fallback. Code is full of long CamelCase,
# PascalCase, camelCase, snake_case and SCREAMING_CASE names that clear the
# entropy threshold (``ConnectionPoolExhaustedError``); chat logs and
# docs quote them constantly. A token is an identifier when it splits into at
# least two word-shaped segments. A named format detector never goes through
# this gate: it only narrows the generic fallback.
_SEPARATORS_RE = re.compile(r"[_.\-/]+")
#: One word: an acronym run (not eating the capital of a following Word), or a
#: Capitalised / lowercase word; an optional short trailing number (v2, Base64).
_WORD_RE = re.compile(r"(?:[A-Z]+(?![a-z])|[A-Z]?[a-z]+)[0-9]{0,3}")
_MAX_WORD_LEN = 24
_MAX_ACRONYM_LEN = 6
_MAX_TINY_LEN = 3
_MAX_CONSONANT_RUN = 4
_MIN_MEAN_SEGMENT_LEN = 3.0
#: Minimum vowel share by word length: short words (script, strength) run low,
#: long random letter runs do not. The ceiling is 0.8 everywhere.
_VOWEL_FLOORS = ((8, 0.12), (12, 0.2), (_MAX_WORD_LEN, 0.25))
_VOWEL_CEILING = 0.8
_VOWELS = frozenset("aeiouy")
_MAX_DIGIT_PIECE = 3


def _is_tiny(segment: str) -> bool:
    """A segment of up to three letters (id, Sql, qkv, V2): too short to judge,
    so it passes on its own; :func:`looks_like_identifier` bounds how many."""
    return len(segment.rstrip("0123456789")) <= _MAX_TINY_LEN


def _looks_like_word(segment: str) -> bool:
    """Whether a segment of four or more letters (plus an optional short number)
    is word-shaped: sensible length, vowels in a natural proportion and no long
    consonant run. An all-caps run up to six letters is an acronym (HTTP, SQL)."""
    letters = segment.rstrip("0123456789")
    if len(letters) > _MAX_WORD_LEN:
        return False
    if letters.isupper() and len(letters) <= _MAX_ACRONYM_LEN:
        return True  # an acronym (HTTP, SQL); a longer SCREAMING_CASE word is checked below
    lowered = letters.lower()
    floor = next(f for limit, f in _VOWEL_FLOORS if len(lowered) <= limit)
    if not floor <= sum(c in _VOWELS for c in lowered) / len(lowered) <= _VOWEL_CEILING:
        return False
    run = 0
    for c in lowered:
        run = 0 if c in _VOWELS else run + 1
        if run > _MAX_CONSONANT_RUN:
            return False
    return True


def looks_like_identifier(token: str) -> bool:
    """Whether ``token`` is a code identifier, not a secret.

    Split on ``_ - . /`` and case boundaries (lower to Upper, and an acronym run
    before Upper+lower: ``HTTPServer`` is HTTP, Server). An identifier has at
    least two segments, each alphabetic with at most a short trailing number (or
    a short bare number). Segments of up to three letters pass on their own, but
    must be the minority and the mean segment must run three letters or more;
    longer segments must be word-shaped. Random secrets fail this: digits run
    through the letters, case flips every character or two, and the pieces are
    not pronounceable.
    """
    segments: list[str] = []
    for piece in _SEPARATORS_RE.split(token):
        if piece.isdigit() and len(piece) <= _MAX_DIGIT_PIECE:
            segments.append(piece)
            continue
        pos = 0
        while pos < len(piece):
            m = _WORD_RE.match(piece, pos)
            if m is None:
                return False  # a digit run or stray character between words
            segments.append(m.group(0))
            pos = m.end()
    if len(segments) < 2:
        return False
    tiny = [seg for seg in segments if seg.isdigit() or _is_tiny(seg)]
    if len(tiny) * 2 > len(segments):
        return False
    if (
        sum(len(seg.rstrip("0123456789")) for seg in segments) / len(segments)
        < _MIN_MEAN_SEGMENT_LEN
    ):
        return False
    return all(_looks_like_word(seg) for seg in segments if seg not in tiny)


# --- Hex with a credential label ----------------------------------------------
#
# Random hex tops out at log2(16) = 4.0 bits/char, so no entropy line separates
# it from a git SHA or a content hash, and bare hex is ordinary in logs.
# Design choice: a hex run is a secret only when a credential label is next to
# it, in an assignment or header shape (`API_KEY=<hex>`, `"token": "<hex>"`,
# `X-Api-Key: <hex>`). A bare 40/64-character hex run stays readable.
_CREDENTIAL_LABEL = r"(?:api[_-]?key|key|token|secret|passw(?:or)?d|pwd|auth(?:orization)?|credentials?|bearer)"
#: label, optional closing quote, `=` / `:` / `=>`, optional opening quote, then
#: a hex run that ends at a token boundary (so it is the whole value). The
#: pattern starts at the credential word itself, never at a `[A-Za-z0-9_.-]*`
#: prefix: that prefix rescanned a long token run from every offset inside it
#: (quadratic). :func:`_label_of` reads the prefix back instead.
_LABELLED_HEX_RE = re.compile(
    r"(?P<word>" + _CREDENTIAL_LABEL + r")[\"']?\s*(?:=>|[:=])\s*[\"']?"
    r"(?P<value>[0-9a-fA-F]{32,})(?![A-Za-z0-9_+/=-])",
    re.IGNORECASE,
)
_LABEL_CHAR_RE = re.compile(r"[A-Za-z0-9_.-]")
#: How far back a label's prefix is read (`CACHE_KEY`, `build.commit_token`).
_MAX_LABEL_PREFIX = 64


def _label_of(text: str, word_start: int, word_end: int) -> str:
    """The credential word plus the label characters glued in front of it."""
    start = word_start
    floor = max(0, word_start - _MAX_LABEL_PREFIX)
    while start > floor and _LABEL_CHAR_RE.match(text[start - 1]):
        start -= 1
    return text[start:word_end]


#: A label that names a hash or a cache slot is not a credential label.
_NOT_A_CREDENTIAL_RE = re.compile(
    r"cache|commit|checksum|digest|etag|fingerprint", re.IGNORECASE
)
#: 32 hex characters is MD5, the shortest digest worth a label rule.
MIN_LABELLED_HEX_LEN = 32
#: Hex runs of one repeated digit or pair (`0000...`, `abab...`) are filler, not secrets.
LABELLED_HEX_MIN_ENTROPY = 3.0
#: A match needs a value of at least MIN_LABELLED_HEX_LEN contiguous hex characters,
#: so text without such a run cannot match and skips the label regex.
#: A necessary condition only: the label regex still decides every span.
_HEX_RUN_PREFILTER_RE = re.compile(rf"[0-9a-fA-F]{{{MIN_LABELLED_HEX_LEN}}}")


def _labelled_hex_spans(text: str) -> list[tuple[int, int]]:
    if len(text) < MIN_LABELLED_HEX_LEN or _HEX_RUN_PREFILTER_RE.search(text) is None:
        return []
    spans: list[tuple[int, int]] = []
    for m in _LABELLED_HEX_RE.finditer(text):
        value = m.group("value")
        if len(value) < MIN_LABELLED_HEX_LEN or _NOT_A_CREDENTIAL_RE.search(
            _label_of(text, m.start("word"), m.end("word"))
        ):
            continue
        if shannon_entropy(value) >= LABELLED_HEX_MIN_ENTROPY:
            spans.append((m.start("value"), m.end("value")))
    return spans


# --- Base64 with `/`, `-` and JWT-like dotted tokens --------------------------
#
# A `/` or `-` inside a run usually means a path or a slug, so those runs were
# skipped outright, which also skipped every base64 / url-safe base64 secret
# that happened to contain one. They are now judged: a run is a path or slug
# when its pieces between the separators are word-like, hex, a number or a
# short stub for all but a quarter of its length; otherwise it must carry all three character classes (upper,
# lower, digit) as random base64 does, and clear the entropy line.
_PATH_SEPARATORS_RE = re.compile(r"[/-]")
_MAX_STUB_LEN = 3
_HEX_PIECE_RE = re.compile(r"^[0-9a-fA-F]+$")


def _is_plain_word(piece: str) -> bool:
    """One word (optionally capitalised, with a short trailing number)."""
    return _WORD_RE.fullmatch(piece) is not None and _looks_like_word(piece)


def _is_path_piece(piece: str) -> bool:
    return (
        len(piece) <= _MAX_STUB_LEN
        or piece
        == piece.lower()  # random base64 carries capitals; a lowercase name does not
        or piece.isdigit()
        or _HEX_PIECE_RE.match(piece) is not None
        or looks_like_identifier(piece)
        or _is_plain_word(piece)
    )


#: A path or slug may hold a few odd pieces (a stray `X`, `note_X`);
#: random base64 split on a stray `/` has odd pieces for nearly all its length.
_MAX_ODD_PIECE_SHARE = 0.25


def _looks_like_path_or_slug(token: str) -> bool:
    odd = sum(len(p) for p in _PATH_SEPARATORS_RE.split(token) if not _is_path_piece(p))
    return odd <= len(token) * _MAX_ODD_PIECE_SHARE


def _has_all_char_classes(token: str) -> bool:
    return (
        any(c.islower() for c in token)
        and any(c.isupper() for c in token)
        and any(c.isdigit() for c in token)
    )


def _is_entropy_secret(token: str) -> bool:
    """The fallback's exclusions, each a false-positive class seen in real data:
    pure hex (git SHAs, dashless UUIDs; labelled hex goes through
    :func:`_labelled_hex_spans`), paths and slugs (a ``/`` or ``-`` run whose
    pieces are all word-like), and code identifiers (:func:`looks_like_identifier`)."""
    if _HEX_ONLY_RE.match(token):
        return False
    if ("/" in token or "-" in token) and (
        _looks_like_path_or_slug(token) or not _has_all_char_classes(token)
    ):
        return False
    if shannon_entropy(token) < ENTROPY_THRESHOLD:
        return False
    return not looks_like_identifier(token)


#: Dot-joined base64url pieces of a JWT-like token (header.payload.signature),
#: or any two long pieces. A piece is 8+ characters, so versions, file names and
#: short hostnames never reach the judge.
#: Starts only at the front of a token run (the lookbehind): without it a long run
#: with no dot was rescanned from every offset inside it (quadratic).
DOTTED_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{8,})+"
)
MIN_DOTTED_LEN = 32


def _is_dotted_secret(token: str) -> bool:
    """A dotted run is a secret when it is not a dotted identifier, carries all
    three character classes and clears the entropy line as a whole."""
    return (
        len(token) >= MIN_DOTTED_LEN
        and not looks_like_identifier(token)
        and _has_all_char_classes(token)
        and shannon_entropy(token) >= ENTROPY_THRESHOLD
    )


def _dotted_candidates(
    text: str,
    named: list[tuple[int, int, str]],
    fallback: list[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    """JWT-like dotted runs. Purely additive: a run touching a named match is
    left to it, and a run touching a span the fallback already found keeps that
    span as it was (callers may key stored data by the span's text), so only the part
    in front of it is added, as its own span."""
    found: list[tuple[int, int, str]] = []
    named_cover = Cover(named)
    fallback_overlap = FirstOverlap(fallback)
    for m in DOTTED_TOKEN_RE.finditer(text):
        if not _is_dotted_secret(m.group(0)):
            continue
        start, end = m.start(), m.end()
        if named_cover.touches(start, end):
            continue
        first = fallback_overlap.first_start(start, end)
        if first is None:
            found.append((start, end, ENTROPY_KIND))
            continue
        if first > start:
            found.append((start, first, ENTROPY_KIND))
    return found
