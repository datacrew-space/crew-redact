# AGENTS.md

crew-redact is a small, dependency-free Python library that hides secrets in text and data.

## Layout

- `src/crew_redact/names.py`: hide by name (`Redactor`).
- `src/crew_redact/shapes.py`: hide by shape (`find_spans`, `redact_text`).
- `src/crew_redact/entropy.py`: the random-text check, off by default.
- `tests/_fakes.py`: fake credentials built at runtime. Use it; never paste a credential-looking
  literal into a test.

## Rules

- Standard library only. The library stores nothing and the caller picks the replacement text.
- Python floor is 3.8.1, the same floor as crew-logger, which must be able to depend on this
  package. Do not raise it without checking that consumer. CI runs 3.13 only; check 3.8 locally
  with `uv run --python 3.8 pytest`.
- Behaviour of existing patterns and name matching must not change without a CHANGELOG entry.
- `ruff-base.toml` is a verbatim copy of the shared ci-workflows file. Do not edit it; the lint job
  checks for drift. Repo rules go in `ruff.toml`.
- Raise specific exceptions. No function-local imports. The library does not log.
- The version lives in `pyproject.toml` and `src/crew_redact/__init__.py` (a literal, so a source copy
  works without install metadata). Change both together; `tests/test_package.py` fails if they differ.
- There is no publish or release workflow. Do not add one without asking.

## Checks

```
uv run pytest
uv run ruff check . && uv run ruff format --check .
uvx pre-commit run --all-files
```
