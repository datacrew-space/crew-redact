"""Hide secrets in text and data. Standard library only; stores nothing.

Three tools, each in its own module:

- :mod:`crew_redact.names` hides a value by the name it is stored under (``Redactor``).
- :mod:`crew_redact.shapes` hides text that has the shape of a known key format (``find_spans``,
  ``redact_text``).
- :mod:`crew_redact.entropy` is the random-text check. It is off by default (``entropy=True``).

The caller chooses the replacement text in every case.
"""

from crew_redact.names import (
    CIRCULAR,
    MAX_DEPTH,
    WALK_ERRORS,
    Redactor,
    matches_default_names,
)
from crew_redact.shapes import (
    MIN_SECRET_LENGTH,
    NAMED_PATTERNS,
    Span,
    find_spans,
    redact_text,
)

__version__ = "0.1.0"  # x-release-please-version

__all__ = [
    "CIRCULAR",
    "MAX_DEPTH",
    "MIN_SECRET_LENGTH",
    "NAMED_PATTERNS",
    "WALK_ERRORS",
    "Redactor",
    "Span",
    "__version__",
    "find_spans",
    "matches_default_names",
    "redact_text",
]
