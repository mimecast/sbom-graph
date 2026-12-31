"""AppSec Data Views - Flask application for FalkorDB graph data visualizations."""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _metadata_version

# Read from the installed distribution, so it is always the version
# scripts/bump-version.sh wrote to pyproject.toml (it was hard-coded and had
# drifted). "0+unknown" only when running from a source tree that is not
# installed.
try:
    __version__ = _metadata_version("sbom-graph-api")
except PackageNotFoundError:  # pragma: no cover - uninstalled source tree
    __version__ = "0+unknown"
