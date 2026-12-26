"""The web server: what it gives away, to whom, and what it lets anybody change."""
import csv
import io
import json

import pytest
from fastapi.testclient import TestClient
from helpers import LAN, by_ip, new_store, seen

from atlas import demo, export
from atlas.alerts import Alerts
from atlas.api import create_app
from atlas.config import Settings

HERE = {"origin": "http://localhost:8095"}


class FakeEngine:
    version, progress, tasks, asked = 0, None, [], 0

    def state(self):
        return {"scanning": None, "networks": ["192.0.2.0/24"], "sources": {}}

    def ask_for_scan(self):
        self.asked += 1
        return self.asked == 1


@pytest.fixture
def store(tmp_path):
    s = new_store(tmp_path)
    s.merge([seen(1, "3C:EC:EF:00:00:01", names={"dns": '=HYPERLINK("http://bad")'}), seen(2, None, names={"dns": "</script><script>alert(1)"})], whole=True)
    return s


def client(store, engine=True, **settings):
    alerts = Alerts([("discord", "https://discord.example/secret-hook", "")], send=lambda *a: None)
    return TestClient(create_app(store, Settings(**settings), FakeEngine() if engine else None, alerts), base_url="http://localhost:8095")


def test_the_picture_does_not_contain_the_address_of_a_channel(store):
    reply = client(store).get("/api/atlas")
    assert reply.json()["alerts"]["channels"] == ["discord"] and "secret-hook" not in reply.text


def test_foreign_host_names_are_refused(store):
    c = client(store, host_names=["atlas.home"])
    assert c.get("/api/atlas", headers={"host": "evil.example"}).status_code == 403
    assert c.get("/api/atlas", headers={"host": "8.8.8.8"}).status_code == 403
    for good in ("atlas.home:8095", "192.168.1.5:8095", "[::1]:8095"):
        assert c.get("/api/atlas", headers={"host": good}).status_code == 200


def test_changes_only_from_the_page_itself(store):
    c, number = client(store), by_ip(store)[LAN + "1"]["id"]
    for headers in ({}, {"origin": "http://evil.example"}, {"origin": "null"}):
        assert c.patch(f"/api/devices/{number}", json={"label": "x"}, headers=headers).status_code == 403
    assert c.patch(f"/api/devices/{number}", content='{"label":"x"}', headers={**HERE, "content-type": "text/plain"}).status_code == 413
    assert c.patch(f"/api/devices/{number}", json={"label": "Router", "critical": True}, headers=HERE).status_code == 200
    device = by_ip(store)[LAN + "1"]
    assert device["name"] == "Router" and device["critical"]
    assert c.patch(f"/api/devices/{number}", json={"mac": "x"}, headers=HERE).status_code == 422
    assert c.patch("/api/devices/99", json={"label": "x"}, headers=HERE).status_code == 404
    assert c.patch(f"/api/devices/{number}", json={"kind": "x"}, headers=HERE).status_code == 400


@pytest.mark.parametrize("engine,editable", [(False, True), (True, False)])
def test_demo_and_read_only(store, engine, editable):
    c = client(store, engine, editable=editable)
    assert c.get("/api/atlas").json()["editable"] is False
    assert c.post("/api/scan", json={}, headers=HERE).status_code == 403
    assert c.delete("/api/devices/1", headers=HERE).status_code == 403


def test_one_scan_at_a_time(store):
    c = client(store)
    assert [c.post("/api/scan", json={}, headers=HERE).status_code for _ in range(2)] == [202, 409]


def test_files(store):
    c = client(store)
    for path in ("/../config.py", "/assets/../../config.py", "/%2e%2e/config.py", "/app.py", "/docs", "/openapi.jsonn"):
        assert c.get(path).status_code == 404
    reply = c.get("/health")
    assert "frame-ancestors 'self'" in reply.headers["content-security-policy"] and "script-src" not in reply.headers["content-security-policy"]


def test_csv_holds_no_formulas(store):
    rows = list(csv.DictReader(io.StringIO(client(store).get("/api/export.csv").text)))
    assert rows[0]["name"].startswith("'=HYPERLINK") and rows[0]["ip"] == LAN + "1"
    assert len(client(store).get("/api/export.json").json()) == 2


def test_orrery_and_snapshot(tmp_path):
    s = new_store(tmp_path)
    demo.fill(s)
    data = export.orrery(s.picture())
    known = {n["id"] for n in data["nodes"]}
    assert len(known) == len(demo.DEVICES) and all(e["a"] in known and e["b"] in known for e in data["edges"])


def test_a_name_cannot_break_out_of_the_snapshot(store):
    if not (export.WEB / "assets" / "app.js").is_file():
        pytest.skip("the page is not built")
    page = export.snapshot(store.picture(), store.traffic())
    data = page.split('id="snapshot">')[1].split("</script>")[0]
    assert "<" not in data and len(json.loads(data)["atlas"]["devices"]) == 2
    assert 'src="' not in page.split("<body>")[0]
