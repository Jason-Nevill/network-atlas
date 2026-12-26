"""Switches, controllers and routers, with answers in the shape that their documentation shows."""
import pytest

from atlas import topology
from atlas.plugins import proxmox, sense, snmp, unifi, web

A, B, PC = "3C:EC:EF:00:00:01", "00:11:32:00:00:02", "D8:BB:C1:00:00:03"


def oid(mac):
    return ".".join(str(int(p, 16)) for p in mac.split(":"))


def answers(monkeypatch, pages):
    asked = []

    def get(self, path, body=None):
        asked.append((path, self.headers))
        page = pages.get(path.split("?")[0])
        if page is None:
            raise OSError("404")
        return page
    monkeypatch.setattr(web.Api, "get", get)
    return asked


def test_snmp_tables_of_a_switch():
    raw = {"sys_descr": b"24-Port Gigabit Smart Switch", "sys_name": b"core.home", "services": 2, "forwarding": 2,
           "if_name": {"1": b"g1", "2": b"g2"}, "if_descr": {"1": b"Port 1", "2": b"Port 2"}, "if_status": {"1": 1, "2": 2}, "if_speed": {"1": 1000}, "if_in": {"1": 1000}, "if_out": {"1": 10},
           "bridge_port": {"51": 1, "52": 2}, "fdb": {oid(A): 51}, "qfdb": {"10." + oid(PC): 52, "10." + oid(B): 0},
           "lldp": {"4.0.51.1": 4, "5.0.51.1": bytes.fromhex(A.replace(":", "")), "9.0.51.1": b"edge", "8.0.51.1": b"igc1"}, "lldp_local": {"2.51": 3, "3.51": b"\x1a\x75\x27\xff\x57\x01", "4.51": b"g1"}, "cdp": {"6.2.1": b"ap.home", "7.2.1": b"Gi0", "4.2.1": bytes((192, 0, 2, 3))},
           "arp": {"1.192.0.2.9": bytes.fromhex(PC.replace(":", ""))}}
    said = snmp.shape(raw)
    assert said["name"] == "core" and said["role"] == "switch"
    assert said["seen"] == {PC: "g2", A: "g1"}
    assert said["ports"] == [("g1", 8000, 80, 1e9, True)]
    assert said["arp"] == {"192.0.2.9": PC}
    assert {(n["name"], n["mac"], n["port"], n.get("ip")) for n in said["neighbours"]} == {("edge", A, "g1", None), ("ap", None, "g2", "192.0.2.3")}


def test_secrets_do_not_show_in_a_log():
    assert "hush" not in repr(snmp.Access(community="hush")) + repr(snmp.Access(user="u", auth_key="hush", priv_key="hush"))


def report(seen, neighbours=()):
    return {"seen": seen, "neighbours": [{"mac": None, "name": n, "port": p} for n, p in neighbours]}


@pytest.mark.parametrize("lldp", [True, False])
def test_who_hangs_where(lldp):
    """router 1 -- switch 2 -- switch 3 -- devices. Both switches see everybody, but only one of them on a port of its own."""
    mac = lambda n: f"3C:EC:EF:00:00:{n:02X}"  # noqa: E731
    devices = [{"id": n, "mac": mac(n), "ip": f"192.0.2.{n}", "name": f"d{n}"} for n in range(1, 8)]
    reports = {2: report({mac(1): "up", mac(3): "p8", mac(4): "p1", mac(5): "p8", mac(6): "p8", mac(7): "p8"}, [("d3", "p8")] if lldp else ()),
               3: report({mac(1): "u1", mac(2): "u1", mac(4): "u1", mac(5): "e1", mac(6): "e2", mac(7): "e3"}, [("d2", "u1")] if lldp else ())}
    placed = {m: (parent, port) for m, _, parent, port, _ in topology.links(reports, devices, "192.0.2.1")}
    assert placed[mac(4)] == (2, "p1") and placed[mac(5)] == (3, "e1") and placed[mac(7)] == (3, "e3")
    assert placed[mac(2)] == (1, "up") and placed[mac(3)] == (2, "p8") and mac(1) not in placed


def test_unifi(monkeypatch):
    base = "/proxy/network/api/s/default/stat/"
    asked = answers(monkeypatch, {base + "device": {"data": [{"mac": A.lower(), "type": "usw", "name": "Core", "ip": "192.0.2.2", "model": "US24"}, {"mac": B.lower(), "type": "uap", "name": "Hall", "ip": "192.0.2.3", "uplink": {"uplink_mac": A.lower(), "uplink_remote_port": 4}}]},
                                  base + "sta": {"data": [{"mac": PC.lower(), "is_wired": True, "sw_mac": A.lower(), "sw_port": 7, "hostname": "desk"}, {"mac": "da:a1:19:00:00:09", "is_wired": False, "ap_mac": B.lower(), "essid": "home"}]}})
    said = unifi.read("https://unifi.example", "secret")
    assert [d["role"] for d in said["devices"]] == ["switch", "ap"]
    assert (B.lower(), None, A.lower(), "port 4") in said["links"] and (PC.lower(), None, A.lower(), "port 7") in said["links"] and ("da:a1:19:00:00:09", None, B.lower(), "Wi-Fi home") in said["links"]
    assert asked[0][1]["X-API-KEY"] == "secret"


def test_opnsense(monkeypatch):
    answers(monkeypatch, {"/api/diagnostics/interface/getArp": [{"ip": "192.0.2.5", "mac": A, "hostname": ""}, {"ip": "192.0.2.6", "mac": B, "expired": True}],
                          "/api/kea/leases4/search": {"rows": [{"address": "192.0.2.5", "hwaddr": A, "hostname": "tank.home."}]}})
    assert sense.opnsense("https://fw.example", "k", "s") == [{"mac": A, "ip": "192.0.2.5", "names": {"leases": "tank"}}]


def test_pfsense(monkeypatch):
    answers(monkeypatch, {"/api/v2/diagnostics/arp_table": {"data": [{"ip_address": "192.0.2.5", "mac_address": A, "hostname": "?"}]}, "/api/v2/status/dhcp_server/leases": {"data": [{"ip": "192.0.2.5", "mac": A, "hostname": "tank"}]}})
    assert sense.pfsense("https://fw.example", "k") == [{"mac": A, "ip": "192.0.2.5", "names": {"leases": "tank"}}]


def test_proxmox(monkeypatch):
    answers(monkeypatch, {"/api2/json/cluster/status": {"data": [{"type": "node", "name": "alpha", "ip": "192.0.2.10"}]},
                          "/api2/json/cluster/resources": {"data": [{"node": "alpha", "vmid": 101, "type": "lxc", "name": "db", "status": "running", "uptime": 60, "netin": 10, "netout": 20}, {"node": "alpha", "vmid": 9000, "type": "qemu", "template": 1}, {"node": "alpha", "vmid": 9001, "type": "qemu", "template": 1, "status": "running", "netin": 5}]},
                          "/api2/json/nodes/alpha/lxc/101/config": {"data": {"net0": f"name=eth0,hwaddr={PC},ip=dhcp"}},
                          "/api2/json/nodes/alpha/lxc/101/interfaces": {"data": [{"name": "lo", "inet": "127.0.0.1/8"}, {"name": "eth0", "inet": "192.0.2.50/24"}]}})
    source, guests = proxmox.guests("https://pve.example:8006", "t")
    assert source == "pve.example" and len(guests) == 1
    assert guests[0]["ip"] == "192.0.2.50" and guests[0]["macs"] == [PC] and guests[0]["node_ip"] == "192.0.2.10" and guests[0]["kind"] == "container"
    assert proxmox.counters("https://pve.example:8006", "t") == [("pve.example/101", 10, 20)]


def test_keys_are_only_sent_encrypted():
    with pytest.raises(ValueError):
        unifi.read("http://unifi.example", "secret")
