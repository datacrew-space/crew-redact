"""The interval helpers, against the plain scans they replace."""

import random
from typing import List, Optional, Tuple

from crew_redact._intervals import Cover, FirstOverlap


def _scan_touches(items: List[Tuple[int, int, str]], start: int, end: int) -> bool:
    return any(c[0] < end and c[1] > start for c in items)


def _scan_first(
    items: List[Tuple[int, int, str]], start: int, end: int
) -> Optional[int]:
    hits = [c[0] for c in items if c[0] < end and c[1] > start]
    return min(hits) if hits else None


def test_cover_and_first_overlap_match_a_plain_scan() -> None:
    r = random.Random(11)
    for _ in range(300):
        items = []
        for _ in range(r.randint(0, 8)):
            a = r.randint(0, 30)
            items.append((a, a + r.randint(1, 8), "k"))
        cover, first = Cover(items), FirstOverlap(items)
        for _ in range(40):
            a = r.randint(0, 40)
            b = a + r.randint(1, 8)
            assert cover.touches(a, b) == _scan_touches(items, a, b)
            assert first.first_start(a, b) == _scan_first(items, a, b)
