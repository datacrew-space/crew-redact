"""The version lives in four places; a release PR must move all of them together."""

import json
import re
from pathlib import Path

import crew_redact

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE)


def _manifest_version():
    manifest = json.loads(
        (ROOT / ".release-please-manifest.json").read_text(encoding="utf8")
    )
    return manifest["."]


def _pyproject_version():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf8")
    return VERSION.search(text).group(1)


def _lock_version():
    text = (ROOT / "uv.lock").read_text(encoding="utf8")
    entry = re.search(r'^name = "crew-redact"\n(version = "[^"]+")', text, re.MULTILINE)
    assert entry is not None, "uv.lock has no crew-redact entry"
    return VERSION.search(entry.group(1)).group(1)


def test_manifest_pyproject_lock_and_module_agree():
    versions = {
        "manifest": _manifest_version(),
        "pyproject.toml": _pyproject_version(),
        "uv.lock": _lock_version(),
        "__version__": crew_redact.__version__,
    }
    assert len(set(versions.values())) == 1, versions


def test_release_config_updates_every_version_file():
    config = json.loads(
        (ROOT / "release-please-config.json").read_text(encoding="utf8")
    )
    package = config["packages"]["."]
    assert package["package-name"] == "crew-redact"
    assert config["bump-minor-pre-major"] is True
    extra = package["extra-files"]
    assert any(isinstance(e, dict) and e["path"] == "uv.lock" for e in extra)


def test_version_line_is_one_the_python_updater_rewrites():
    # release-please's python type rewrites this exact form in src/<package>/__init__.py.
    init = (ROOT / "src" / "crew_redact" / "__init__.py").read_text(encoding="utf8")
    assert re.search(r'^__version__ = "[0-9]+\.[0-9]+\.[0-9]+"$', init, re.MULTILINE)


def _release_workflow():
    return (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf8")


def test_release_workflow_has_only_the_release_job():
    jobs = _release_workflow().split("\njobs:\n", 1)[1]
    assert re.findall(r"^  ([\w-]+):$", jobs, re.MULTILINE) == ["release"]
    assert "pypi" not in jobs.lower()
    assert "twine" not in jobs.lower()


def test_release_job_is_skipped_while_the_runner_variable_is_unset():
    assert "if: ${{ vars.CI_RUNS_ON != '' }}" in _release_workflow()
