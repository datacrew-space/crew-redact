# Contributing

Thanks for helping. This library decides what gets hidden, so changes are reviewed carefully and small
pull requests are easiest to review.

## Set up

You need [uv](https://docs.astral.sh/uv/). The code supports Python 3.8.1 and newer.

```bash
uv sync
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

Install the git hooks once per clone: `uvx pre-commit install --hook-type pre-commit --hook-type commit-msg`.

## Rules

- Add a test for every change. A bug fix starts with a failing test that reproduces it.
- No runtime dependencies, and the library stores nothing.
- Keep the code valid on Python 3.8.1 (no `match`, no `X | Y` types outside annotations under
  `from __future__ import annotations`).
- `ruff-base.toml` is a copy of a shared file; do not edit it. Add repository rules to `ruff.toml`.
- Use a Conventional Commits title for your pull request (`fix: ...`, `feat: ...`).
- Never put real credentials or personal data in tests. Build obviously fake values at runtime with
  `tests/_fakes.py`.

## Security issues

Report them privately; see [SECURITY.md](SECURITY.md).
