"""What is remembered: who is who, what changed, and what is told."""
import pytest
from helpers import LAN, by_ip, new_store, seen
from sqlalchemy import select

from atlas.db import Device

A, B, RANDOM = "3C:EC:EF:00:00:01", "00:11:32:00:00:02", "DA:A1:19:00:00:03"


@pytest.fixture
def store(tmp_path):
    s = new_store(tmp_path)
    s.merge([seen(1, A), seen(2, B)], whole=True)
    s.fact("scanned", "1")
    s.told.clear()
    return s


def test_a_device_keeps_its_identity_at_a_new_address(store):
    before = by_ip(store)[LAN + "2"]
    store.edit(before["id"], {"label": "Tank"})
    store.time.now += 600
    new, _ = store.merge([seen(1, A), seen(9, B)], whole=True)
    after = by_ip(store)
    assert not new and after[LAN + "9"]["id"] == before["id"] and after[LAN + "9"]["name"] == "Tank" and LAN + "2" not in after
    assert {a["ip"] for a in after[LAN + "9"]["addresses"]} >= {LAN + "9"}


def test_an_unknown_device_is_told_once(store):
    new, _ = store.merge([seen(5, RANDOM, names={"dhcp": "Annas-iPhone"})])
    assert len(new) == 1 and [t[0] for t in store.told] == ["new"]
    device = by_ip(store)[LAN + "5"]
    assert device["is_randomized_mac"] and device["category"] == "Smartphone/Tablet" and not device["known"]
    store.merge([seen(5, RANDOM)])
    assert len(store.told) == 1


def test_a_watched_device_that_goes_away_and_comes_back(store):
    number = by_ip(store)[LAN + "1"]["id"]
    store.edit(number, {"critical": True})
    for _ in range(4):
        store.time.now += 60
        watched = store.to_watch()
        store.record(watched, [(None, []) if d["ip"] == LAN + "1" else (1.0, []) for d in watched])
    assert by_ip(store)[LAN + "1"]["status"] == "down" and [t[0] for t in store.told] == ["critical"]
    store.time.now += 60
    watched = store.to_watch()
    store.record(watched, [(1.0, [])] * len(watched))
    assert by_ip(store)[LAN + "1"]["status"] == "up" and [t[0] for t in store.told] == ["critical", "critical"]


def test_two_hardware_addresses_for_one_address(store):
    second = "3C:EC:EF:00:00:09"
    assert store.claimed(LAN + "1", second) and store.claimed(LAN + "1", second)
    assert len(store.told) == 1 and "ARP spoofing" in store.told[0][2]
    new, _ = store.merge([seen(1, second, also=[A]), seen(2, B)], whole=True)  # this time the second card was faster
    assert not new and by_ip(store)[LAN + "1"]["mac"] == A and len(store.told) == 1
    store.time.now += 3600
    assert not store.claimed(LAN + "1", second)  # the first one is long gone: now it is simply somebody new


def test_nobody_answers_means_this_computer_is_blind(store):
    for _ in range(4):
        store.time.now += 60
        watched = store.to_watch()
        store.record(watched, [(None, [])] * len(watched))
    assert {d["status"] for d in store.picture()["devices"]} == {"up"} and not store.told


def test_edits_are_checked(store):
    number, other = (by_ip(store)[LAN + n]["id"] for n in "12")
    with pytest.raises(KeyError):
        store.edit(999, {"label": "x"})
    for bad in ({"kind": "spaceship"}, {"parent": number}, {"parent": 999}):
        with pytest.raises(ValueError):
            store.edit(number, bad)
    store.edit(other, {"parent": number})
    with pytest.raises(ValueError):
        store.edit(number, {"parent": other})  # a circle
    assert by_ip(store)[LAN + "2"]["parent"] == number


def test_your_own_kind_wins(store):
    number = by_ip(store)[LAN + "1"]["id"]
    store.edit(number, {"kind": "printer"})
    device = by_ip(store)[LAN + "1"]
    assert device["category"] == "Printer" and device["confidence"] == 100


def test_nmap_only_for_new_and_changed_devices(store):
    due = store.due_for_nmap(7 * 86400)
    assert {d[1] for d in due} == {LAN + "1", LAN + "2"}
    for number, ip, _ in due:
        store.fingerprinted(number, ip, {"ports": {22: ("ssh", "OpenSSH")}, "os": "Linux 6.8", "facts": {}, "names": {}})
    assert store.due_for_nmap(7 * 86400) == []
    store.time.now += 60
    store.hear(None, LAN + "1", ports={22: "ssh", 8006: "proxmox"})
    assert [d[1] for d in store.due_for_nmap(7 * 86400)] == [LAN + "1"]
    store.time.now += 8 * 86400
    store.merge([seen(1, A), seen(2, B)], whole=True)
    assert len(store.due_for_nmap(7 * 86400)) == 2


def test_traffic_from_counters(store):
    number = by_ip(store)[LAN + "1"]["id"]
    for step in range(3):
        store.counters(number, "snmp", [("eth0", step * 6_000_000, step * 600_000, 1e9, True)])
        store.time.now += 60
    card = by_ip(store)[LAN + "1"]["interfaces"][0]
    assert round(card["rx"]) == 100_000 and round(card["tx"]) == 10_000
    store.counters(number, "snmp", [("eth0", 5, 5, 1e9, True)])  # the device was restarted, the counter begins again
    assert (by_ip(store)[LAN + "1"]["interfaces"][0]["rx"] or 0) >= 0


def test_places(store):
    parent = by_ip(store)[LAN + "1"]["id"]
    store.place([(B, None, parent, "port 7", "snmp")])
    device = by_ip(store)[LAN + "2"]
    assert device["parent"] == parent and device["parent_port"] == "port 7"


@pytest.mark.parametrize("title,name", [("alpha - Proxmox Virtual Environment", "alpha"), ("pfSense - Login", "pfSense"), ("Loading...", ""), ("Login", ""), ("404 Not Found", ""), ("Grafana", "Grafana"), ("Homebridge", "Homebridge")])
def test_page_titles_as_names(title, name):
    from atlas.store import title_name
    assert title_name(title) == name


@pytest.mark.parametrize("said,kept", [("192.168.7.9", "192.168.7.9"), ("8.8.8.8", None), ("-iL/etc/passwd", None), ("127.0.0.1", None), ("fe80::1", None), (None, None)])
def test_a_guest_cannot_make_us_scan_anything(store, said, kept):
    store.guests("pve", [{"key": "pve/1", "name": "x", "kind": "vm", "node_ip": None, "ip": said, "ips": [said], "macs": [], "started": 0, "running": True}])
    assert next(d for d in store.picture()["devices"] if d["guest"])["ip"] == kept


def test_a_stranger_that_calls_itself_a_switch_is_not_asked_by_snmp(store):
    store.edit(by_ip(store)[LAN + "1"]["id"], {"kind": "switch"})
    store.merge([seen(5, RANDOM, names={"dhcp": "core-switch"}, role="switch")])
    assert by_ip(store)[LAN + "5"]["category"] == "Switch"
    assert [ip for _, ip in store.network_gear()] == [LAN + "1"]
    assert [ip for _, ip in store.network_gear([LAN + "5"])] == [LAN + "5"]


def guest(key, ip, **more):
    return {"key": key, "name": key[-1], "kind": "vm", "node_ip": None, "ip": ip, "ips": [ip], "macs": [], "started": 0, "running": True, **more}


def test_a_guest_keeps_its_address_when_the_new_one_belongs_to_another(store):
    store.guests("pve", [guest("pve/1", LAN + "20"), guest("pve/2", LAN + "30")])
    store.guests("pve", [guest("pve/1", LAN + "30"), guest("pve/2", LAN + "30")])
    assert by_ip(store)[LAN + "20"]["name"] == "1"
    assert not [e for e in store.picture()["events"] if "moved" in e["text"]]


def test_half_a_counter_does_not_stop_the_other_guests(store):
    store.guests("pve", [guest("pve/1", LAN + "20", rx=5, tx=None), guest("pve/2", LAN + "30", rx=5, tx=5)])
    assert len(store.traffic()) == 1


def test_a_holder_that_was_never_seen_claims_nothing(store):
    store.merge([seen(5, "BC:24:11:00:00:05")])
    with store.session.begin() as db:
        db.scalar(select(Device).where(Device.ip == LAN + "5")).last_seen = None
    assert store.claimed(LAN + "5", "BC:24:11:00:00:06") is False
