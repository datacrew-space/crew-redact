# crew-redact

Hide secrets in text and data. Three small tools in one library, each in its own module:

- `crew_redact.names` hides a value by the **name** it is stored under (`password`, `api_key`,
  `Authorization`, ...). It walks nested dicts, lists, dataclasses and models, JSON text, form text
  and URLs.
- `crew_redact.shapes` hides text by its **shape**: well-known key formats such as cloud access
  keys, API keys, tokens, JWTs, webhook URLs, private-key blocks and `Bearer` values.
- `crew_redact.entropy` is the random-text check. It is **off by default** and is switched on with
  `entropy=True`.

The caller chooses the replacement text every time. The library stores nothing and has no
dependencies.

- Python 3.8.1 or newer. Dependencies: none.
- Import name: `crew_redact`. Distribution name: `crew-redact`.

## Install

Install from source until a release index is announced:

```
pip install "git+https://github.com/datacrew-space/crew-redact"
```

or with uv:

```
uv add "crew-redact @ git+https://github.com/datacrew-space/crew-redact"
```

## Usage

Hide by name:

```python
from crew_redact import Redactor

redactor = Redactor("[REDACTED]")
record = {"user": "ada", "email": "ada@example.com"}
redactor.add_names(["email"])
redactor.redact(record)
# {'user': 'ada', 'email': '[REDACTED]'}
redactor.redact_url("https://example.com/cb?token=abc&page=2")
redactor.redact_body('{"api_key": "abc"}')  # JSON or form text
# add_names() hides more names, on top of the built-in list
```

Hide by shape:

```python
from crew_redact import find_spans, redact_text

find_spans(text)  # [Span(start, end, kind, detector), ...], offsets only
redact_text(text)  # "[REDACTED]" for every span
redact_text(text, lambda span: f"<{span.kind}>")  # or any text you choose
```

Random-text check, off unless you ask for it:

```python
redact_text(text, entropy=True)
find_spans(text, entropy=True)
```

Do not run `redact_text` over its own output: with the default replacement, `Authorization: Bearer <token>`
becomes `Authorization: [REDACTED]`, and a second pass drops the label. Redact once.

Named patterns always win over the random-text check, and a random-text hit never overlaps a
named one.

## Development

```
uv sync
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

Test credentials are fake and built at runtime (see `tests/_fakes.py`). See
[CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
