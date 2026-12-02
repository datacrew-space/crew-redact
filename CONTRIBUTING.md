# Contributing

Thanks for helping. This library decides what gets hidden, so changes are reviewed carefully and small
pull requests are easiest to review.

## Set up

See Development in [README.md](README.md).

## Rules

- Add a test for every change. A bug fix starts with a failing test that reproduces it.
- No runtime dependencies, and the library stores nothing.
- The code targets Python 3.13 and newer.
- `ruff-base.toml` is a copy of a shared file; do not edit it. Add repository rules to `ruff.toml`.
- Use a Conventional Commits title for your pull request (`fix: ...`, `feat: ...`).
- Never put real credentials or personal data in tests. Build obviously fake values at runtime with
  `tests/_fakes.py`.

## Security issues

Report them privately; see [SECURITY.md](SECURITY.md).
