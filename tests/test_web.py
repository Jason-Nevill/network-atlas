"""The committed page and the committed demo data belong to these sources."""
import hashlib
import json
from pathlib import Path

from atlas import demo, export

ROOT = Path(__file__).resolve().parent.parent


def test_the_page_was_built_from_these_sources():
    front, total = ROOT / "frontend", hashlib.sha256()
    for name in ["index.html", "package-lock.json", *(f"src/{f.name}" for f in sorted((front / "src").iterdir()) if ".test." not in f.name)]:
        total.update(name.encode() + (front / name).read_bytes())
    assert (export.WEB / "source.sha256").read_text().strip() == total.hexdigest(), "run: npm run build (in frontend)"


def test_the_demo_data_is_up_to_date():
    assert json.loads((ROOT / "docs/demo.json").read_text(encoding="utf-8")) == json.loads(json.dumps(demo.data())), "run: python -m atlas demo-data > docs/demo.json"
