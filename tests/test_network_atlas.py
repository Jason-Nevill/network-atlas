"""Network Atlas: finding, recognising, remembering and watching devices, and what the web page may do."""
import importlib.util
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = next(p for p in (ROOT / "public/network-atlas/network_atlas.py", ROOT / "network_atlas.py") if p.is_file())  # here, or in the public repository
spec = importlib.util.spec_from_file_location("network_atlas", SOURCE)
la = importlib.util.module_from_spec(spec)
sys.modules["network_atlas"] = la
spec.loader.exec_module(la)

LINUX = "64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.42 ms"
WINDOWS = "Antwort von 192.0.2.1: Bytes=32 Zeit<1ms TTL=128"
UNREACHABLE = "Reply from 192.0.2.9: Destination host unreachable.\nPackets: Sent = 1, Received = 1, Lost = 0"


def dev(ip="192.0.2.5", mac=None, ports=None, **more):
    return {"ip": ip, "mac": mac, "ports": ports or {}, "name": "box", "kind": "server", "vendor": "", "title": "", "ms": 1.0, "network": "192.0.2.0/24", **more}


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.now = 1_000_000.0
        self.atlas = la.Atlas(Path(folder.name) / "a.db", clock=lambda: self.now)

    def one(self, name="box"):
        return next(d for d in self.atlas.picture()["devices"] if d["name"] == name)

    def round(self, ms, silent=()):
        with closing(self.atlas.open()) as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM devices WHERE ip IS NOT NULL")]
        self.now += 60
        return self.atlas.record(rows, [(ms, list(silent)) for _ in rows])


class Finding(unittest.TestCase):
    def test_only_private_networks_of_a_sane_size(self):
        self.assertEqual([str(n) for n in la.targets(["192.168.7.9/24"])], ["192.168.7.0/24"])
        for bad in ("8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/24", "169.254.0.0/24", "fd00::/120", "-oN x", "0.0.0.0/0"):
            with self.subTest(bad), self.assertRaises(SystemExit):
                la.targets([bad])

    def test_ping_in_any_language(self):
        for text, ms in ((LINUX, 0.42), (WINDOWS, 1.0), (UNREACHABLE, None), ("", None)):
            with self.subTest(text), mock.patch.object(la, "run", return_value=text):
                self.assertEqual(la.ping("192.0.2.1"), ms)

    def test_kinds(self):
        for name, title, vendor, ports, gate, kind in (
            ("fw", "pfSense - Login", "", {443}, True, "firewall"), ("x", "", "", {443}, True, "router"), ("node", "", "", {8006, 22}, False, "hypervisor"), ("b", "", "", {8007}, False, "backup"),
            ("porch-cam", "", "", {80}, False, "camera"), ("camille", "", "", {22}, False, "server"), ("", "", "Synology", {80}, False, "nas"), ("web", "", "Proxmox guest", {22}, False, "vm"),
            ("vik-sms-gateway", "", "", {22}, False, "chat"), ("ai-front-site", "", "", {80}, False, "web"), ("step-ca", "", "", {443}, False, "certificate"),
            ("", "", "", {3389}, False, "workstation"), ("grafana01", "", "", {3000}, False, "monitor"), ("", "", "", set(), False, "generic")):
            with self.subTest(name=name, title=title, kind=kind):
                self.assertEqual(la.kind_of(name, title, vendor, ports, gate), kind)

    def test_names(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "names"
            file.write_text("# mine\n192.0.2.1 desk  # note\n\nbroken\n")
            names = la.read_names(file)
        self.assertEqual(names, {"192.0.2.1": "desk"})
        seen = {"192.0.2.1": "", "192.0.2.2": "node1 - Proxmox Virtual Environment", "192.0.2.3": "Login - Proxmoxish"}
        with mock.patch.object(la, "alive", side_effect=lambda ip: ip in seen), mock.patch.object(la, "gateway", return_value=None), mock.patch.object(la, "hardware_addresses", return_value={}), \
                mock.patch.object(la, "look_at", side_effect=lambda ip: {"ip": ip, "ms": 1, "name": "", "ports": {}, "title": seen[ip]}):
            found = la.scan(la.targets(["192.0.2.0/29"]), names=names)
        self.assertEqual([f["name"] for f in found], ["desk", "node1", "Login"])

    def test_every_kind_has_a_drawing(self):
        art = (Path(la.HERE) / "web/art.js").read_text()
        for kind in la.KINDS:
            self.assertRegex(art, rf"\n  {kind}: ")
        self.assertLessEqual({kind for kind, _ in la.WORDS} | set(la.RINGS), set(la.KINDS))


class Remembering(Base):
    def test_a_device_keeps_its_identity_when_its_address_changes(self):
        self.atlas.store([dev(mac="aa0000000001")])
        number = self.one()["id"]
        self.atlas.edit(number, {"name": "my box"})
        self.atlas.store([dev("192.0.2.77", mac="aa0000000001")])
        self.assertEqual([(d["id"], d["ip"], d["name"]) for d in self.atlas.picture()["devices"]], [(number, "192.0.2.77", "my box")])
        self.assertIn("moved from 192.0.2.5 to 192.0.2.77", self.atlas.picture()["events"][0]["text"])

    def test_another_device_on_an_old_address_is_new(self):
        self.atlas.store([dev(mac="aa0000000001")])
        self.atlas.store([dev(mac="aa0000000002", name="other")])
        self.assertEqual({(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]}, {("box", None), ("other", "192.0.2.5")})

    def test_one_computer_with_two_addresses_does_not_jump(self):
        both = [dev(mac="aa0000000001"), dev("192.0.2.6", mac="aa0000000001", name="second")]
        for _ in range(3):
            self.atlas.store(both)
        self.assertEqual({(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]}, {("box", "192.0.2.5"), ("second", "192.0.2.6")})
        self.assertEqual(self.atlas.picture()["events"], [])

    def test_a_closed_port_stays_known_and_a_new_one_is_reported(self):
        self.atlas.store([dev(ports={22: "ssh"})])
        self.atlas.store([dev(ports={80: "http"})])
        self.assertEqual(set(self.one()["ports"]), {22, 80})
        self.assertIn("new open port 80", self.atlas.picture()["events"][0]["text"])

    def test_guests_stand_under_their_host(self):
        self.atlas.store([dev(name="node"), dev("192.0.2.9", name="found")])
        guest = {"key": "n/1", "name": "web", "kind": "container", "node_ip": "192.0.2.5", "ip": None, "running": True}
        self.atlas.guests("n", [guest])
        self.atlas.edit(self.one("web")["id"], {"name": "shop"})
        self.atlas.guests("n", [{**guest, "ip": "192.0.2.9"}])
        self.atlas.edit(self.one("shop")["id"], {"name": ""})
        self.assertEqual(len(self.atlas.picture()["devices"]), 2)
        self.assertEqual((self.one("web")["parent"], self.one("web")["kind"]), (self.one("node")["id"], "container"))
        self.atlas.guests("n", [{**guest, "ip": "192.0.2.9"}, {**guest, "key": "n/2", "name": "vaultwarden", "ip": None}])
        self.assertEqual(self.one("vaultwarden")["kind"], "vault")
        self.atlas.store([dev("192.0.2.9", name="", kind="server")])
        self.assertEqual(self.one("web")["kind"], "container")

    def test_stopped_and_deleted_guests(self):
        guest = {"key": "n/1", "name": "web", "kind": "vm", "node_ip": None, "ip": "192.0.2.9", "running": True}
        other = {**guest, "key": "m/1", "name": "elsewhere", "ip": None}
        self.atlas.guests("m", [other])
        self.atlas.guests("n", [guest])
        self.atlas.guests("n", [{**guest, "ip": None, "running": False}])
        self.assertEqual((self.one("web")["ip"], self.one("web")["status"]), (None, "off"))
        self.atlas.guests("n", [guest])
        self.assertEqual(self.round(1.0), ["web (192.0.2.9) is back"])
        self.atlas.guests("n", [{**guest, "ip": None, "running": False}])
        self.atlas.guests("n", [])
        self.assertEqual([d["name"] for d in self.atlas.picture()["devices"]], ["elsewhere"])
        self.atlas.guests("n", [guest])  # deleted while it was running
        self.atlas.guests("n", [])
        self.assertEqual([d["name"] for d in self.atlas.picture()["devices"]], ["elsewhere"])

    def test_the_hardware_address_decides_who_a_guest_is(self):
        guest = {"key": "n/1", "name": "web", "kind": "vm", "node_ip": None, "ip": "192.0.2.5", "macs": ["bc2411000001"], "running": True}
        self.atlas.store([dev(mac="aa0000000001", name="stranger")])
        self.atlas.guests("n", [{**guest, "ip": None, "running": False}])
        self.atlas.guests("n", [guest])  # somebody else has its old address
        self.assertEqual({(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]}, {("stranger", "192.0.2.5"), ("web", None)})
        self.atlas.store([dev("192.0.2.8", mac="bc2411000001", name="")])
        self.atlas.guests("n", [{**guest, "ip": None}])  # does not tell its address
        self.assertEqual({(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]}, {("stranger", "192.0.2.5"), ("web", "192.0.2.8")})
        self.atlas.guests("m", [{**guest, "key": "m/1", "name": "clone", "ip": None}])  # a copy with the same hardware address
        self.assertEqual({(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]}, {("stranger", "192.0.2.5"), ("web", "192.0.2.8"), ("clone", None)})

    def test_a_device_that_was_there_before_the_guest_started_is_not_the_guest(self):
        guest = {"key": "n/1", "name": "web", "kind": "vm", "node_ip": None, "ip": "192.0.2.5", "running": True}
        self.atlas.guests("n", [{**guest, "ip": None, "running": False}])
        self.now += 100
        self.atlas.store([dev(name="stranger")])  # its hardware address is not known
        self.atlas.guests("n", [{**guest, "started": self.now + 50}])
        self.assertEqual({(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]}, {("stranger", "192.0.2.5"), ("web", None)})
        self.atlas.guests("n", [{**guest, "started": self.now - 50}])  # found after the start: that is the guest
        self.assertEqual([(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]], [("web", "192.0.2.5")])

    def test_a_device_that_left_does_not_keep_the_address_from_a_guest(self):
        guest = {"key": "n/1", "name": "web", "kind": "vm", "node_ip": None, "ip": "192.0.2.5", "running": True}
        for found_again in (False, True):  # the guest is seen first by Proxmox, or by a scan of the network
            with self.subTest(found_again):
                self.atlas.guests("n", [])
                self.atlas.guests("n", [{**guest, "ip": None, "running": False}])
                self.atlas.store([dev(name="stranger")])
                for _ in range(3):
                    self.round(None)
                started, self.now = self.now + 10, self.now + 100
                if found_again:
                    self.atlas.store([dev(name="")])
                self.atlas.guests("n", [{**guest, "started": started}])
                self.assertEqual([(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]], [("web", "192.0.2.5")])

    def test_a_guest_that_changes_its_address(self):
        guest = {"key": "n/1", "name": "web", "kind": "vm", "node_ip": None, "ip": "192.0.2.5", "running": True}
        self.atlas.guests("n", [guest])  # behind a router: no hardware address
        number = self.one("web")["id"]
        self.atlas.guests("n", [{**guest, "ip": "192.0.2.6"}])
        self.assertEqual([(d["id"], d["ip"]) for d in self.atlas.picture()["devices"]], [(number, "192.0.2.6")])
        self.assertEqual(self.atlas.picture()["events"][0]["text"], "moved from 192.0.2.5 to 192.0.2.6")
        self.atlas.guests("n", [{**guest, "ip": "192.0.2.7", "ips": ["192.0.2.7", "192.0.2.6"]}])  # a second address is no move
        self.assertEqual(self.one("web")["ip"], "192.0.2.6")
        self.atlas.store([dev("192.0.2.8", mac="aa0000000001", name="stranger")])
        self.atlas.guests("n", [{**guest, "ip": "192.0.2.8", "macs": ["bc2411000001"]}])  # the new address is somebody else's: the old one is wrong all the same
        self.assertEqual({(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]}, {("web", None), ("stranger", "192.0.2.8")})

    def test_a_database_without_the_newest_column_is_brought_up_to_date(self):
        self.atlas.store([dev()])
        with closing(self.atlas.open()) as db, db:
            db.execute("ALTER TABLE devices DROP COLUMN since")
        for _ in range(2):
            atlas = la.Atlas(self.atlas.path, clock=lambda: self.now)
        with closing(atlas.open()) as db:
            self.assertEqual(db.execute("SELECT since FROM devices").fetchone()["since"], self.now)

    def test_two_guests_with_the_same_address_stay_two(self):
        guest = {"name": "a", "kind": "vm", "node_ip": None, "ip": "192.0.2.5", "running": True}
        for _ in range(2):
            self.atlas.guests("n", [{**guest, "key": "n/1"}, {**guest, "key": "n/2", "name": "b"}])
        self.assertEqual({(d["name"], d["ip"]) for d in self.atlas.picture()["devices"]}, {("a", "192.0.2.5"), ("b", None)})

    def test_one_unreadable_guest_does_not_stop_the_others(self):
        def answer(request, **_):
            path = request.full_url.split("/api2/json")[1]
            if path == "/nodes/a/lxc/1/config":
                raise OSError("gone")
            data = {"/cluster/status": [{"type": "node", "name": "a", "ip": "192.0.2.5"}], "/cluster/resources?type=vm": [{"vmid": v, "node": "a", "type": "lxc", "name": f"g{v}", "status": "stopped"} for v in (1, 2)],
                    "/nodes/a/lxc/2/config": {"net0": "name=eth0,hwaddr=BC:24:11:00:00:02,ip=dhcp"}}[path]
            return mock.MagicMock(__enter__=lambda s: mock.Mock(read=lambda: json.dumps({"data": data}).encode()))
        with mock.patch.object(la.urllib.request, "urlopen", side_effect=answer):
            source, guests = la.proxmox_guests("https://pve.lan:8006", "t")
        self.assertEqual((source, [(g["key"], g["macs"]) for g in guests]), ("pve.lan", [("pve.lan/1", []), ("pve.lan/2", ["bc2411000002"])]))

    def test_edits(self):
        self.atlas.store([dev(), dev("192.0.2.6", name="b")])
        a, b = self.one()["id"], self.one("b")["id"]
        self.atlas.edit(b, {"parent": a})
        for bad in ({"parent": b}, {"parent": 99}, {"kind": "<x>"}, {"parent": "1"}, {"parent": True}):
            with self.subTest(bad), self.assertRaises(ValueError):
                self.atlas.edit(a, bad)
        with self.assertRaises(KeyError):
            self.atlas.edit(99, {"name": "x"})


class Snapshot(Base):
    def test_one_file_without_connections_and_without_foreign_markup(self):
        self.atlas.store([dev(name="</script><img src=x onerror=alert(1)>")])
        page = la.snapshot(self.atlas.picture())
        self.assertNotIn("<img src=x", page)
        self.assertNotRegex(page, r'(src|href)="(?!data:|api/orrery|\$\{)')
        self.assertNotRegex(page, r"(?m)^(import|export) ")


class Watching(Base):
    def test_down_after_three_rounds_and_back_at_once(self):
        self.atlas.store([dev(ports={22: "ssh"})])
        self.assertEqual([self.round(None, [22]) for _ in range(2)], [[], []])
        self.assertEqual(self.round(None, [22]), ["box (192.0.2.5) does not answer"])
        self.assertEqual(self.round(None, [22]), [])
        self.assertEqual(self.round(1.0), ["box (192.0.2.5) is back"])

    def test_a_scan_that_finds_a_device_again_says_so(self):
        self.atlas.store([dev(ports={22: "ssh"})])
        for _ in range(3):
            self.round(None, [22])
        self.now += 60
        with mock.patch.object(self.atlas, "tell") as tell:
            self.atlas.store([dev(ports={22: "ssh"}, ms=3.0)])
            self.atlas.store([dev(ports={22: "ssh"}, ms=4.0)])
        self.assertEqual([c.args[0] for c in tell.call_args_list], ["Network Atlas: box (192.0.2.5) is back"])
        self.assertEqual((self.one()["status"], self.one()["ms"], self.one()["last_seen"]), ("up", 4.0, self.now))
        self.assertEqual(self.round(None, [22]), [])  # counts from the beginning again

    def test_a_scan_does_not_clear_a_missing_service(self):
        self.atlas.store([dev(ports={22: "ssh", 80: "http"})])
        for _ in range(3):
            self.round(1.0, [80])
        self.atlas.store([dev(ports={22: "ssh"})])
        self.assertEqual(self.one()["status"], "warn")

    def test_a_missing_service_is_a_warning_and_then_a_failure(self):
        self.atlas.store([dev(ports={22: "ssh", 80: "http"})])
        self.assertEqual([self.round(1.0, [80]) for _ in range(3)][-1], ["box (192.0.2.5) answers, but not on http (80)"])
        self.assertEqual(self.round(None, [22, 80]), ["box (192.0.2.5) does not answer"])

    def test_a_result_for_an_old_state_is_dropped(self):
        self.atlas.store([dev(mac="aa0000000001"), dev("192.0.2.6", name="b")])
        with closing(self.atlas.open()) as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM devices ORDER BY id")]
        self.atlas.store([dev("192.0.2.77", mac="aa0000000001")])
        self.atlas.edit(self.one("b")["id"], {"hidden": True})
        for _ in range(4):
            self.assertEqual(self.atlas.record(rows, [(None, []), (None, [])]), [])
        self.assertEqual({d["status"] for d in self.atlas.picture()["devices"]}, {"up"})

    def test_a_forgotten_port_is_no_warning(self):
        self.atlas.store([dev(ports={22: "ssh", 80: "http"})])
        for _ in range(3):
            self.round(1.0, [80])
        self.atlas.edit(self.one()["id"], {"forget_port": 80})
        self.assertEqual((list(self.one()["ports"]), self.round(1.0)), ([22], ["box (192.0.2.5) is back"]))
        with self.assertRaises(ValueError):
            self.atlas.edit(self.one()["id"], {"forget_port": 80})

    def test_when_nothing_answers_the_watcher_is_blind(self):
        self.atlas.store([dev(), dev("192.0.2.6", name="b")])
        with mock.patch.object(la, "ping", return_value=None), mock.patch.object(la, "connect", return_value=None):
            for _ in range(5):
                self.assertEqual(self.atlas.watch(), [])
        self.assertTrue(self.atlas.picture()["blind"])
        self.assertEqual({d["status"] for d in self.atlas.picture()["devices"]}, {"up"})

    def test_new_devices_are_announced_but_not_on_the_first_scan(self):
        with mock.patch.object(self.atlas, "tell") as tell:
            self.atlas.store([dev()])
            tell.assert_not_called()
            self.atlas.store([dev(), dev("192.0.2.6", name="visitor")])
            self.assertIn("visitor", tell.call_args[0][0])
        self.assertEqual([d["new"] for d in self.atlas.picture()["devices"]], [False, True])


class Page(Base):
    def go(self, editable=True):
        server = la.ThreadingHTTPServer(("127.0.0.1", 0), la.handler(self.atlas, {"localhost"}, editable, ["http://ha.local:8123"], lambda: True))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}"

    def ask(self, path, body=None, **headers):
        request = urllib.request.Request(self.base + path, None if body is None else json.dumps(body).encode(), {k.replace("_", "-"): v for k, v in headers.items()})
        try:
            with urllib.request.urlopen(request, timeout=5) as reply:
                return reply.status, reply.headers, reply.read()
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.headers, error.read()

    def test_changes_only_from_the_own_page(self):
        self.atlas.store([dev()])
        self.go()
        path, change, kind = f"/api/device/{self.one()['id']}", {"name": "new"}, {"Content_Type": "application/json"}
        self.assertEqual(self.ask(path, change, Origin="http://evil.example", **kind)[0], 403)
        self.assertEqual(self.ask(path, change, **kind)[0], 403)
        self.assertEqual(self.ask(path, change, Origin=self.base, Content_Type="text/plain")[0], 403)
        self.assertEqual(self.ask(path, change, Origin=self.base, **kind)[0], 200)
        self.assertEqual(self.ask("/api/device/99", change, Origin=self.base, **kind)[0], 404)
        self.assertEqual(self.one("new")["ip"], "192.0.2.5")

    def test_read_only_and_foreign_names(self):
        self.go(editable=False)
        self.assertEqual(self.ask("/api/scan", {}, Origin=self.base, Content_Type="application/json")[0], 403)
        self.assertEqual(self.ask("/api/atlas", Host="evil.example")[0], 403)
        status, headers, _ = self.ask("/")
        self.assertEqual(status, 200)
        self.assertIn("frame-ancestors 'self' http://ha.local:8123", headers["Content-Security-Policy"])
        for path in ("/network-atlas.db", "/../network_atlas.py", "/web/app.js", "/%2e%2e/network_atlas.py"):
            self.assertEqual(self.ask(path)[0], 404, path)

    def test_the_orrery_file(self):
        self.atlas.store([dev(ports={23: "telnet"}), dev("192.0.2.6", name="b")])
        self.atlas.edit(self.one("b")["id"], {"parent": self.one()["id"]})
        made = la.orrery(self.atlas.picture())
        self.assertEqual(made["edges"], [{"a": "device-1", "b": "device-2", "kind": "flow", "policy": "allow"}])
        self.assertEqual((made["nodes"][0]["risk"], made["nodes"][0]["ring"], made["nodes"][0]["accessPoints"][0]["port"]), ("high", "apps", 23))


if __name__ == "__main__":
    unittest.main()
