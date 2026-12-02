"""Every ```python block in README.md runs, so the examples cannot drift from the code."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FENCE = re.compile(r"^```python\n(.*?)^```$", re.MULTILINE | re.DOTALL)
BLOCKS = FENCE.findall((ROOT / "README.md").read_text(encoding="utf8"))


def test_readme_has_examples():
    assert len(BLOCKS) >= 7


@pytest.mark.parametrize("source", BLOCKS, ids=range(len(BLOCKS)))
def test_readme_block_runs(source):
    exec(compile(source, "README.md", "exec"), {"__name__": "readme_example"})
