"""Interval lookups by bisection, shared by the shape and random-text checks."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from typing import List, Sequence, Tuple


class Cover:
    """The union of some ``(start, end, ...)`` intervals, answering "does this
    range touch any of them" by bisection (a scan per query is quadratic)."""

    def __init__(self, intervals: Sequence[Tuple[int, int, str]]) -> None:
        self._starts: List[int] = []
        self._ends: List[int] = []
        for start, end, _ in sorted(intervals):
            if self._ends and start < self._ends[-1]:
                self._ends[-1] = max(self._ends[-1], end)
            else:
                self._starts.append(start)
                self._ends.append(end)

    def touches(self, start: int, end: int) -> bool:
        i = bisect_left(self._starts, end) - 1
        return i >= 0 and self._ends[i] > start


class FirstOverlap:
    """For a range, the smallest start among the intervals that overlap it.

    Overlap means ``c.start < end and c.end > start``. The intervals are kept as given (they are
    not merged), sorted by start with a running maximum of the ends.
    """

    def __init__(self, intervals: Sequence[Tuple[int, int, str]]) -> None:
        ordered = sorted(intervals)
        self._starts: List[int] = [c[0] for c in ordered]
        self._max_end: List[int] = []
        top = None
        for c in ordered:
            top = c[1] if top is None else max(top, c[1])
            self._max_end.append(top)

    def first_start(self, start: int, end: int) -> int | None:
        """The smallest start of an overlapping interval, or ``None`` if none overlaps."""
        limit = bisect_left(
            self._starts, end
        )  # intervals before this start before ``end``
        j = bisect_right(
            self._max_end, start
        )  # first index whose running max end > start
        return self._starts[j] if j < limit else None
