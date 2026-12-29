# Changelog

## [0.2.0](https://github.com/datacrew-space/crew-redact/compare/v0.1.0...v0.2.0) (2026-12-29)


### Features

* initial crew-redact package ([#1](https://github.com/datacrew-space/crew-redact/issues/1)) ([53f6ae6](https://github.com/datacrew-space/crew-redact/commit/53f6ae6e9c53e136e814510877f7a0d802ea1e91))


### Documentation

* keep the internal-path pattern out of the agent prompts ([#17](https://github.com/datacrew-space/crew-redact/issues/17)) ([65807e1](https://github.com/datacrew-space/crew-redact/commit/65807e1548fa8e2d0a0ea8e5b6fcd91d8a34b199))
* **license:** name DataCrew LLC as the copyright holder ([#12](https://github.com/datacrew-space/crew-redact/issues/12)) ([f94fc68](https://github.com/datacrew-space/crew-redact/commit/f94fc68e8502848cd0e8fab02a179512066333a5))
* point AGENTS.md at the parent repo ([#8](https://github.com/datacrew-space/crew-redact/issues/8)) ([950d979](https://github.com/datacrew-space/crew-redact/commit/950d9798f4f841adbe420b52fe9643b873023e14))

## 0.1.0

First version.

- `crew_redact.names`: `Redactor` hides values by the name they are stored under, across nested
  data, JSON text, form text and URLs.
- `crew_redact.shapes`: `find_spans` and `redact_text` hide text that has the shape of a known key
  format. The caller chooses the replacement text.
- `crew_redact.entropy`: the random-text check, off by default (`entropy=True`).
- Time is linear in the input length: finding where a match ends no longer rescans a long dotted run for every match.
- Time stays linear on JSON-like text that does not parse (a key string with many escaped quotes was quadratic), and with many named matches next to many dotted or slash-containing tokens when the random-text check is on. Output is unchanged.
- `redact_text` raises `TypeError` for a replacement that is not a string or callable, or a callable that returns a non-string. It is not idempotent with the default replacement; see its docstring.
- Python 3.13 or newer, no dependencies, typed (`py.typed`).
