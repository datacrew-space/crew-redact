# AGENTS.md

crew-redact is a small Python library that hides secrets in text and data. Users and examples are in
[README.md](README.md); this file is for coding agents working in the repository.

## Map

- `src/crew_redact/names.py`: hide by name (`Redactor`, `matches_default_names`).
- `src/crew_redact/shapes.py`: hide by shape (`NAMED_PATTERNS`, `find_spans`, `redact_text`).
- `src/crew_redact/entropy.py`: the random-text check, off unless `entropy=True`.
- `src/crew_redact/__init__.py`: the public names and `__version__` (a literal, so a source copy works
  without install metadata).
- `tests/`: one test file per module, plus `test_readme.py` (runs the README's Python blocks) and
  `test_release_config.py` (the four version files agree).
- `tests/_fakes.py`: fake credentials built at runtime.
- `docs/releasing.md`: how releases work and what only the owner can set.

## Invariants

- Standard library only. The library stores nothing, does not log, and the caller picks the
  replacement text.
- The public functions fail closed: an ordinary error while walking a value replaces that value.
- Python floor is 3.8.1 (the floor of the shared logging package that depends on this one). Use no
  newer syntax and do not raise the floor without checking that consumer.
- A change to what an existing pattern or name matches needs a test and a CHANGELOG-worthy commit
  type (`feat:` or `fix:`), because it changes what users see hidden.
- `ruff-base.toml` is a byte-identical copy of the shared file. Do not edit it. Repository rules go in
  `ruff.toml`. The base bans `logging`, `print` and bare or blind `except`.
- Do not edit the version by hand. release-please bumps `pyproject.toml`, `uv.lock` and the literal
  `__version__` together (its python type finds `src/crew_redact/__init__.py` itself), and
  `tests/test_package.py` and `tests/test_release_config.py` fail if they differ.
- Raise specific exceptions. No function-local imports.
- Pin every `uses:` and `tooling-ref` of `ci-workflows` to one commit, and bump them together
  (`scripts/ci_conformance.py` in app-baseline checks this).

## Commands

```
uv run pytest                          # Python 3.13
uv run --python 3.8 --locked pytest    # the supported floor
uv run ruff check . && uv run ruff format --check .
uv lock --check
uvx pre-commit run --all-files
```

## Add a pattern

1. Add the regex and an entry in `NAMED_PATTERNS` in `shapes.py`. Order breaks ties between equally
   long matches.
2. Add a fake hit for the new kind to `HITS` in `tests/_fakes.py`. A test fails until every kind has
   one. This is the positive test: it checks exact bounds.
3. Add the negative test in `tests/test_shapes.py`: text that looks close and must not match (add it
   to `test_non_secrets_are_left_alone` or write a named test, as the `sk-` ones do).
4. Check Python 3.8 and run the README test, because a new pattern can change an example.
5. Commit with `feat:`. Do not change other patterns in the same commit.

## Secrets in tests and docs

- Fakes only. Never paste a credential-looking literal into a test, a doc or a commit message. Build
  it at runtime with `tests/_fakes.py` (join pieces, use a seeded `random.Random`). README examples
  join pieces the same way.
- No real hosts, people, emails or client names anywhere, and nothing from `.env` files.
- If a real secret ever appears in output, say so, and do not copy it into a file.

## Releases

Release-please opens a release PR from Conventional Commits on `main`; merging it tags and creates a
GitHub release. There is no publish job. See [docs/releasing.md](docs/releasing.md). Commit and PR
titles use `feat`, `fix`, `docs`, `chore`, `ci`, `test`, `refactor`, `perf`, `build`, `style` or
`revert`; a hook checks commits and `pr-title.yml` checks the PR title.

## Do not

- Skip hooks (`--no-verify`) or edit `ruff-base.toml`.
- Add a runtime dependency, a publish workflow, or a self-hosted runner for pull request jobs: pull
  requests from forks must never reach one.
- Set repository secrets, variables or settings. The owner does that; see `docs/releasing.md`.
- Change library behaviour in a docs or CI change. Report a bug instead.
- Add `pull_request_target` to any workflow.
