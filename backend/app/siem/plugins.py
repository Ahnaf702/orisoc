"""Connectors and formats that you write yourself.

Every .py file in PLUGINS_DIR is loaded when a service starts. It runs with the rights of the
service, so only the administrator of the server can put files there: the folder is mounted
read-only, and nothing in the console writes to it. A file that fails is reported and skipped.
See docs/NORMALIZER_GUIDE.md and plugins/README.md.
"""

import importlib.util
import logging
import re
import sys
from pathlib import Path

from app.siem.parsers.base import PLUGINS, REGISTRY

logger = logging.getLogger(__name__)
_loaded: dict[str, str] = {}


def load_plugins(folder: Path) -> dict[str, str]:
    """File name: empty when it was loaded, otherwise what went wrong."""
    if not folder.is_dir():
        return _loaded
    for path in sorted(folder.glob("*.py")):
        name = path.stem
        if name in _loaded or not re.fullmatch(r"[a-z][a-z0-9_]{0,60}", name):
            continue
        try:
            spec = importlib.util.spec_from_file_location(f"orisoc_plugin_{name}", path)
            if spec is None or spec.loader is None:
                raise ImportError("not a Python module")
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            known = set(REGISTRY)
            spec.loader.exec_module(module)
            PLUGINS.extend(name for name in REGISTRY if name not in known)
            _loaded[name] = ""
            logger.info("plugin_loaded", extra={"plugin": name})
        except Exception as exc:
            _loaded[name] = f"{type(exc).__name__}: {exc}"[:300]
            logger.exception("plugin_failed", extra={"plugin": name})
    return _loaded
