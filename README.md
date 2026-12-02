# crew-redact

Hide secrets in text and data before they reach a log, an error report or a screen.

It finds secrets three ways, each in its own module:

- `crew_redact.names` hides a value by the **name** it is stored under (`password`, `api_key`,
  `Authorization`, and so on) in nested data, JSON text, form text and URLs.
- `crew_redact.shapes` hides text by its **shape**: well-known key formats such as cloud access
  keys, API keys, tokens, JWTs, webhook URLs, private-key blocks and `Bearer` values.
- `crew_redact.entropy` is the random-text check. It is **off by default**.

You choose the replacement text every time. The library has no dependencies, stores nothing and does
no logging of its own. It supports Python 3.8.1 and newer.

It does not scan a repository's history and it does not manage secrets. It hides what it recognises;
see [Limits](#limits) for what it misses.

## Install

There is no package index release yet. Install from source:

```
pip install "git+https://github.com/datacrew-space/crew-redact"
```

or with uv:

```
uv add "crew-redact @ git+https://github.com/datacrew-space/crew-redact"
```

The import name is `crew_redact`.

## Quickstart

Every Python block in this file is run by the test suite, so each one works as written. The fake
credentials are joined from pieces at runtime, so secret scanners do not flag this file.

```python
from crew_redact import Redactor, redact_text

# Text: hide anything with the shape of a known key.
key = "AKIA" + "IOSFODNN7EXAMPLE"
line = "deploying with " + key + " now"
assert redact_text(line) == "deploying with [REDACTED] now"

# Data: hide values stored under a credential-like name.
redactor = Redactor("[REDACTED]")
record = {"user": "ada", "token": "t0"}
assert redactor.redact(record) == {"user": "ada", "token": "[REDACTED]"}
assert record["token"] == "t0"  # the input is never changed
```

## Name matching

`Redactor` looks at the name a value is stored under: a dict key, a header, a query parameter, a
dataclass field. Matching ignores case, `_`, `-`, spaces and camelCase, so `api_key`, `X-API-Key` and
`openaiApiKey` all match. Ordinary names such as `total_tokens`, `max_tokens`, `key`, `primary_key`
and `author` are kept.

```python
from crew_redact import Redactor, matches_default_names

assert matches_default_names("X-API-Key")
assert matches_default_names("clientSecret")
assert not matches_default_names("total_tokens")
assert not matches_default_names("key")

redactor = Redactor("[REDACTED]")
row = {"user": "ada", "email": "ada@example.com"}
assert redactor.redact(row) == row  # "email" is not on the built-in list

redactor.add_names(["email"])  # add your own names; the built-in list cannot shrink
assert redactor.redact(row) == {"user": "ada", "email": "[REDACTED]"}
```

## Shape matching

`find_spans` returns offsets, kinds and detectors (`Span(start, end, kind, detector)`), never the secret. `redact_text` replaces each span.

```python
from crew_redact import find_spans, redact_text

key = "AKIA" + "IOSFODNN7EXAMPLE"
text = "key " + key + " then Authorization: Bearer " + "abcdef0123456789"

spans = find_spans(text)
assert [s.kind for s in spans] == ["aws_access_key", "bearer_token"]
assert text[spans[0].start : spans[0].end] == key
assert redact_text(text) == "key [REDACTED] then Authorization: [REDACTED]"
```

Overlapping matches are merged into one span, so no part of a secret is left behind.

Redact once. With the default replacement, `Authorization: Bearer <token>` becomes
`Authorization: [REDACTED]`, and a second pass over that output drops the label.

## The entropy flag

Some secrets have no known shape. With `entropy=True`, long runs of random-looking characters are
hidden too. It is a guess, so expect both misses and false positives. It never runs unless you ask.

```python
import random
import string

from crew_redact import redact_text

rng = random.Random(7)
token = "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(40))
text = "session " + token + " opened"

assert redact_text(text) == text  # off by default
assert redact_text(text, entropy=True) == "session [REDACTED] opened"
```

A named pattern always wins over the random-text check, and a random-text hit never overlaps a named
one.

## Nested data and URLs

`redact` walks dicts, lists, tuples, sets, dataclasses and pydantic models and returns a rebuilt copy.
`redact_body` also parses JSON text, form text and bytes. `redact_url` hides the userinfo and any
sensitive query or fragment value.

```python
from crew_redact import Redactor

redactor = Redactor("[REDACTED]")

nested = {"items": [{"token": "t0"}, {"name": "x"}], "access_token": "k0"}
assert redactor.redact(nested) == {
    "items": [{"token": "[REDACTED]"}, {"name": "x"}],
    "access_token": "[REDACTED]",
}

body = redactor.redact_body('{"api_key": "k0", "n": 1}')
assert body == '{"api_key": "[REDACTED]", "n": 1}'
form = redactor.redact_body("client_secret=s0&grant=x")
assert form == "client_secret=[REDACTED]&grant=x"

url = redactor.redact_url("https://bob:pw@example.com/cb?token=t0&page=2")
assert url == "https://[REDACTED]@example.com/cb?token=[REDACTED]&page=2"
```

Depth is capped at `MAX_DEPTH` (16) and a value that refers to itself becomes `[CIRCULAR]`. If
walking a value fails with an ordinary error, that value is replaced and the call does not raise.

## Choosing replacement text

`Redactor` takes the text once. `redact_text` takes a string or a function that receives the `Span`.

```python
from crew_redact import Redactor, redact_text

key = "AKIA" + "IOSFODNN7EXAMPLE"
text = "using " + key

assert redact_text(text, "***") == "using ***"
assert redact_text(text, lambda span: "<" + span.kind + ">") == "using <aws_access_key>"
assert Redactor("<hidden>").redact({"token": "p0"}) == {"token": "<hidden>"}
```

A replacement that copies the secret's length tells a reader how long it was. Prefer a fixed string.

## Use with logging

The library does not log, but it fits in a `logging.Filter`. This one hides shapes in every message
that passes through a handler.

```python
import logging

from crew_redact import redact_text


class RedactFilter(logging.Filter):
    def filter(self, record):
        record.msg = redact_text(record.getMessage())
        record.args = ()
        return True


class Collect(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


handler = Collect()
handler.addFilter(RedactFilter())
logger = logging.getLogger("crew_redact_readme_example")
logger.addHandler(handler)
logger.propagate = False

logger.warning("auth failed for %s", "Bearer " + "abcdef0123456789")
assert handler.lines == ["auth failed for [REDACTED]"]
```

For structured log fields, call `Redactor.redact` on the dict before you log it.

## Limits

What it will miss:

- A secret with no known name and no known shape. `redact_text("password is hunter2")` returns the
  text unchanged: name matching never reads the value, and shape matching needs a known format.
- A name that is not on the built-in list, until you add it with `add_names`.
- Short secrets. Pattern matches need at least `MIN_SECRET_LENGTH` (8) characters.
- Secrets inside bytes passed to `redact`. Use `redact_body` for bytes.
- Anything the entropy check guesses wrong: it can hide an ordinary token and miss a real one.

An exception raised by your own objects that is not an ordinary error type propagates to you.
Hiding a secret does not undo a leak: rotate a secret that reached a log.

## Releases

A release is a git tag and a GitHub release made by release-please from Conventional Commits. Nothing
is published to a package index. See [docs/releasing.md](docs/releasing.md) and the
[CHANGELOG](CHANGELOG.md).

## Development

You need [uv](https://docs.astral.sh/uv/).

```
uv sync
uv run pytest
uvx pre-commit install --hook-type pre-commit --hook-type commit-msg
```

The hooks check formatting, secrets, private terms and the commit message. Rules for changes are in
[CONTRIBUTING.md](CONTRIBUTING.md), reporting a vulnerability is in [SECURITY.md](SECURITY.md), and
[AGENTS.md](AGENTS.md) orients coding agents.

## License

MIT, see [LICENSE](LICENSE).
