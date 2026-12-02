# Changelog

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
- Python 3.8.1 or newer, no dependencies, typed (`py.typed`).
