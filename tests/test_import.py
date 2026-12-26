"""Version 1 kept its devices in a simpler database. Nothing of it may be lost."""
import json
import sqlite3

from helpers import by_ip, new_store

from atlas.store import is_v1

V1 = """CREATE TABLE devices (id INTEGER PRIMARY KEY, ip TEXT, mac TEXT, network TEXT, found_name TEXT, name TEXT, found_kind TEXT, kind TEXT, vendor TEXT, title TEXT, parent INTEGER, guest_key TEXT, ports TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'new', fails INTEGER NOT NULL DEFAULT 0, ms REAL, ping INTEGER NOT NULL DEFAULT 0, hidden INTEGER NOT NULL DEFAULT 0, first_seen REAL NOT NULL, last_seen REAL, changed REAL, since REAL);
CREATE TABLE samples (device INTEGER NOT NULL, at REAL NOT NULL, up INTEGER NOT NULL, ms REAL);
CREATE TABLE events (id INTEGER PRIMARY KEY, at REAL NOT NULL, device INTEGER, level TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE facts (name TEXT PRIMARY KEY, value TEXT NOT NULL);"""


def test_import(tmp_path):
    old = sqlite3.connect(tmp_path / "v1.db")
    old.executescript(V1)
    row = "INSERT INTO devices(id, ip, mac, network, found_name, name, kind, parent, guest_key, ports, status, hidden, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
    old.execute(row, (3, "192.0.2.10", "3c:ec:ef:00:00:01", "192.0.2.0/24", "alpha", None, None, None, None, json.dumps({"8006": "proxmox"}), "up", 0, 100.0, 200.0))
    old.execute(row, (7, "192.0.2.11", None, "192.0.2.0/24", "db", "My database", "database", 3, "pve/101", "{}", "down", 1, 100.0, 200.0))
    old.executemany("INSERT INTO samples VALUES(?,?,?,?)", [(3, 150.0, 1, 0.5), (7, 150.0, 0, None), (99, 150.0, 1, 1.0)])
    old.execute("INSERT INTO events VALUES(1, 150.0, 7, 'bad', 'does not answer')")
    old.execute("INSERT INTO facts VALUES('gateway', '192.0.2.1')")
    old.commit()
    old.close()
    store = new_store(tmp_path)
    assert is_v1(tmp_path / "v1.db") and not is_v1(tmp_path / "atlas.db")
    assert store.import_v1(tmp_path / "v1.db") == 2
    devices = by_ip(store)
    assert devices["192.0.2.10"]["kind"] == "hypervisor" and devices["192.0.2.10"]["first_seen"] == 100
    assert devices["192.0.2.11"]["name"] == "My database" and devices["192.0.2.11"]["parent"] == 3 and devices["192.0.2.11"]["hidden"] and devices["192.0.2.11"]["kind"] == "database"
    assert [e["text"] for e in store.picture()["events"]] == ["does not answer"]
    assert store.import_v1(tmp_path / "v1.db") == 0  # a second time changes nothing
