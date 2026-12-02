# Changelog

## 0.1.0

First version.

- `crew_redact.names`: `Redactor` hides values by the name they are stored under, across nested
  data, JSON text, form text and URLs.
- `crew_redact.shapes`: `find_spans` and `redact_text` hide text that has the shape of a known key
  format. The caller chooses the replacement text.
- `crew_redact.entropy`: the random-text check, off by default (`entropy=True`).
- Python 3.8.1 or newer, no dependencies, typed (`py.typed`).
