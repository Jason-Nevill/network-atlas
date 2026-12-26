import sys
from importlib.util import find_spec
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

if not all(map(find_spec, ("sqlalchemy", "fastapi", "pysnmp", "httpx"))):
    collect_ignore_glob = ["test_*.py"]


def pytest_report_header():
    return "network-atlas: tests left out, first: pip install -r requirements.lock pytest httpx" if "collect_ignore_glob" in globals() else None
