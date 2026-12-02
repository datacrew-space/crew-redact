import re
from importlib import metadata
from pathlib import Path

import crew_redact

ROOT = Path(__file__).resolve().parent.parent


def test_version_matches_pyproject():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    assert match is not None
    assert crew_redact.__version__ == match.group(1)


def test_py_typed_marker_exists():
    assert (Path(crew_redact.__file__).parent / "py.typed").is_file()


def test_all_names_resolve():
    for name in crew_redact.__all__:
        assert hasattr(crew_redact, name)


def test_version_matches_installed_metadata():
    assert crew_redact.__version__ == metadata.version("crew-redact")
