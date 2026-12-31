"""``__version__`` is the released version, read from the package metadata.

It was hard-coded and had drifted behind pyproject.toml (1.0.0 against 1.0.1)
because ``scripts/bump-version.sh`` does not touch it; it is now derived.
"""

import tomllib
from pathlib import Path

import sonatype_lifecycle_release_listener


def test_version_matches_pyproject() -> None:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    expected = tomllib.loads(pyproject.read_text())["project"]["version"]
    assert sonatype_lifecycle_release_listener.__version__ == expected
