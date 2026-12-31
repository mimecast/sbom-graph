"""
Release Listener - Flask microservice for processing SonaType release scan webhooks.
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _metadata_version

from sonatype_lifecycle_release_listener.app import app, create_app

__all__ = ["app", "create_app"]
# Read from the installed distribution, so it is always the version
# scripts/bump-version.sh wrote to pyproject.toml (it was hard-coded and had
# drifted). "0+unknown" only when running from a source tree that is not
# installed.
try:
    __version__ = _metadata_version("sonatype-lifecycle-release-listener")
except PackageNotFoundError:  # pragma: no cover - uninstalled source tree
    __version__ = "0+unknown"
