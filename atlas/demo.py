"""A made-up network to look around in. The addresses are reserved for documentation."""
import random
import tempfile
from pathlib import Path

from sqlalchemy import select

from .db import Device, Event, Fact, Interface, Sample, Traffic
from .export import frozen
from .oui import OuiDatabase
from .store import Store

MOMENT = 1_798_200_000  # a fixed time, so that the same program always gives the same data

LAN, IOT, LAB = "192.0.2.", "198.51.100.", "203.0.113."
# address, hardware address, names, open ports, announced services, more
DEVICES = (
    (LAN + "1", "00:08:A2:10:20:01", {"dns": "edge-firewall", "page": "pfSense - Login"}, {53: "dns", 443: "https"}, (), {}),
    (LAN + "2", "78:8A:20:10:20:02", {"snmp": "core-switch"}, {22: "ssh", 443: "https"}, (), {"role": "switch", "facts": {"brand": "Ubiquiti", "model": "USW-24-PoE"}}),
    (LAN + "3", "78:8A:20:10:20:03", {"controller": "hall-ap"}, {22: "ssh"}, (), {"role": "ap", "facts": {"brand": "Ubiquiti", "model": "U6-Pro"}}),
    (LAN + "4", "78:8A:20:10:20:04", {"snmp": "garage-switch"}, {443: "https"}, (), {"role": "switch", "facts": {"brand": "Ubiquiti", "model": "USW-Flex"}}),
    (LAN + "10", "3C:EC:EF:10:20:10", {"dns": "node-alpha", "page": "node-alpha - Proxmox Virtual Environment"}, {22: ("ssh", "OpenSSH 9.2p1"), 8006: "proxmox"}, (), {"os": "Linux 6.8"}),
    (LAN + "11", "3C:EC:EF:10:20:11", {"dns": "node-beta", "page": "node-beta - Proxmox Virtual Environment"}, {22: ("ssh", "OpenSSH 9.2p1"), 8006: "proxmox"}, (), {"os": "Linux 6.8"}),
    (LAN + "20", "00:11:32:10:20:20", {"mdns": "tank", "netbios": "TANK"}, {445: ("smb", "Samba 4.15"), 2049: "nfs", 443: "https"}, ("_smb._tcp", "_adisk._tcp"), {"facts": {"model": "DS923+"}}),
    (LAN + "21", "00:1B:21:10:20:21", {"dns": "night-keeper-backup"}, {22: "ssh", 8007: "proxmox-backup"}, (), {"os": "Linux 6.8"}),
    (LAN + "50", "D8:BB:C1:10:20:50", {"netbios": "DESKTOP-7Q2KM4X"}, {445: "smb", 3389: "rdp"}, (), {"os": "Microsoft Windows 11 23H2", "facts": {"dhcp_vendor": "MSFT 5.0"}}),
    (LAN + "51", "3C:06:30:10:20:51", {"mdns": "Travel-MacBook-Pro"}, {22: "ssh"}, ("_companion-link._tcp", "_smb._tcp"), {}),
    (LAN + "60", "DA:A1:19:10:20:60", {"mdns": "Robins-iPhone"}, {}, ("_companion-link._tcp",), {}),
    (LAN + "61", "6E:4B:90:10:20:61", {"dhcp": "Galaxy-S24"}, {}, (), {"facts": {"dhcp_vendor": "android-dhcp-14"}}),
    (LAN + "62", "A2:7F:11:10:20:62", {}, {}, (), {}),
    (LAB + "10", "BC:24:11:10:20:10", {"guest": "thinker-ollama"}, {22: "ssh", 11434: "ollama"}, (), {"on": LAN + "10", "guest": "vm"}),
    (LAB + "11", "BC:24:11:10:20:11", {"guest": "ledger-db"}, {22: "ssh", 5432: ("postgres", "PostgreSQL DB 15")}, (), {"on": LAN + "10", "guest": "container"}),
    (LAB + "12", "BC:24:11:10:20:12", {"guest": "strongbox-vault"}, {8200: "vault"}, (), {"on": LAN + "10", "guest": "container"}),
    (LAB + "13", "BC:24:11:10:20:13", {"guest": "lookout-grafana"}, {3000: ("web", "Grafana http"), 9090: "prometheus"}, (), {"on": LAN + "11", "guest": "container"}),
    (LAB + "14", "BC:24:11:10:20:14", {"guest": "resolver"}, {53: ("dns", "dnsmasq pi-hole"), 80: "http"}, (), {"on": LAN + "11", "guest": "container"}),
    (LAB + "15", "BC:24:11:10:20:15", {"guest": "storefront-web"}, {80: "http", 443: ("https", "nginx 1.26")}, (), {"on": LAN + "11", "guest": "container"}),
    (LAB + "16", "BC:24:11:10:20:16", {"guest": "builder-git"}, {22: "ssh"}, (), {"on": LAN + "11", "guest": "vm"}),
    (IOT + "10", "EC:71:DB:10:20:10", {"dns": "porch-cam"}, {554: "rtsp"}, (), {}),
    (IOT + "11", "EC:71:DB:10:20:11", {"dns": "drive-cam"}, {554: "rtsp"}, (), {}),
    (IOT + "20", "DC:A6:32:10:20:20", {"mdns": "homeassistant"}, {22: "ssh", 8123: "home-assistant"}, ("_home-assistant._tcp",), {"os": "Linux 6.6"}),
    (IOT + "21", "24:0A:C4:10:20:21", {"mdns": "tasmota-hall-sensor"}, {80: "http"}, (), {}),
    (IOT + "22", "50:02:91:10:20:22", {"dhcp": "ESP_3A2B1C"}, {}, ("_esphomelib._tcp",), {}),
    (IOT + "30", "00:1B:A9:10:20:30", {"mdns": "BRW001BA9102030"}, {515: "printer", 631: "ipp", 9100: ""}, ("_ipp._tcp",), {"facts": {"brand": "Brother", "model": "HL-L2370DW"}}),
    (IOT + "31", "7A:33:D0:10:20:31", {"mdns": "Living-Room-Chromecast"}, {8009: "cast"}, ("_googlecast._tcp",), {"facts": {"brand": "Google", "model": "Chromecast Ultra"}}),
)
# who hangs where: device, parent, port
CABLES = ((LAN + "2", LAN + "1", "igc1"), (LAN + "3", LAN + "2", "port 1"), (LAN + "4", LAN + "2", "port 24"), (LAN + "10", LAN + "2", "port 3"), (LAN + "11", LAN + "2", "port 4"), (LAN + "20", LAN + "2", "port 5"),
          (LAN + "21", LAN + "2", "port 6"), (LAN + "50", LAN + "2", "port 9"), (LAN + "51", LAN + "3", "Wi-Fi home"), (LAN + "60", LAN + "3", "Wi-Fi home"), (LAN + "61", LAN + "3", "Wi-Fi home"),
          (LAN + "62", LAN + "3", "Wi-Fi guests"), (IOT + "31", LAN + "3", "Wi-Fi things"), (IOT + "22", LAN + "3", "Wi-Fi things"), (IOT + "21", LAN + "3", "Wi-Fi things"), (IOT + "10", LAN + "4", "port 1"),
          (IOT + "11", LAN + "4", "port 2"), (IOT + "20", LAN + "2", "port 12"), (IOT + "30", LAN + "2", "port 14"))


def fill(store):
    dice, now = random.Random(7), store.clock()
    store.fact("gateway", LAN + "1")
    store.merge([{"ip": ip, "mac": mac, "network": ip.rsplit(".", 1)[0] + ".0/24", "ms": 1.0, "names": names, "ports": ports, "services": services, **{k: v for k, v in more.items() if k in ("role", "facts", "os")},
                  "ipv6": [f"2001:db8::{ip.rsplit('.', 1)[1]}"] if ip.startswith(LAN) else ()} for ip, mac, names, ports, services, more in DEVICES], first=True, whole=True)
    with store.session.begin() as db:
        rows = {d.ip: d for d in db.scalars(select(Device))}
        for ip, _, _, _, _, more in DEVICES:
            if "guest" in more:
                rows[ip].guest_type, rows[ip].guest_key, rows[ip].parent_id, rows[ip].parent_by = more["guest"], f"demo/{rows[ip].id}", rows[more["on"]].id, "guest"
        for ip, parent, port in CABLES:
            rows[ip].parent_id, rows[ip].parent_port, rows[ip].parent_by = rows[parent].id, port, "controller" if "Wi-Fi" in port else "snmp"
        db.flush()
        for ip, row in rows.items():
            store.judge(db, row)
            base = dice.uniform(0.3, 9)
            hole = dice.randrange(5, 40) if dice.random() < 0.25 else -9
            row.first_seen, row.changed, row.fingerprinted, row.known = now - 40 * 86400, now - 86400, now - 7200, ip != LAN + "62"
            for slot in range(48):
                up = slot not in (hole, hole + 1) and not (ip == IOT + "11" and slot < 3)
                db.add(Sample(device_id=row.id, at=now - slot * 1800 - 5, up=up, ms=round(base * dice.uniform(0.8, 1.5), 1) if up else None))
        for ip in (LAN + "1", LAN + "10", LAN + "11", LAN + "20", LAB + "13"):
            rows[ip].critical = True
        rows[LAN + "62"].first_seen = now - 3600
        rows[IOT + "11"].status, rows[IOT + "11"].ms, rows[IOT + "11"].changed = "down", None, now - 5000
        rows[LAB + "13"].status = "warn"
        for ip, level, text, ago in ((LAN + "62", "new", "new device on the network, with a random hardware address", 3600), (LAB + "13", "warn", "answers, but not on prometheus (9090)", 2400), (IOT + "11", "bad", "does not answer", 5000)):
            db.add(Event(at=now - ago, device_id=rows[ip].id, level=level, text=text))
        meters = [(LAN + "1", "snmp", "igc0 (WAN)", 1e9, 9e7, 1.4e7), (LAN + "1", "snmp", "igc1 (LAN)", 1e9, 2e7, 9.5e7)]
        meters += [(LAN + "2", "snmp", f"port {n}", 1e9, dice.uniform(1e5, 6e7), dice.uniform(1e5, 6e7)) for n in (1, 3, 4, 5, 6, 9, 24)]
        meters += [(ip, "guest", "all cards", None, dice.uniform(1e4, 3e7), dice.uniform(1e4, 2e7)) for ip in rows if ip.startswith(LAB)]
        for ip, source, name, speed, rx, tx in meters:
            card = Interface(device_id=rows[ip].id, source=source, name=name, speed=speed, up=True, rx=rx, tx=tx, counted=now)
            db.add(card)
            db.flush()
            for n in range(96):
                day = 1 + 0.7 * ((n * 7 + card.id * 13) % 48) / 48
                db.add(Traffic(interface_id=card.id, at=now - n * 900 - 5, rx=rx * day * dice.uniform(.3, 1.1), tx=tx * day * dice.uniform(.3, 1.1)))
        db.merge(Fact(name="watched", value=str(now)))
    number = store.begin_scan("schedule")
    store.end_scan(number, len(DEVICES), 1, [])


def data():
    """The demo without a server, for a website."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        store = Store(Path(folder) / "demo.db", OuiDatabase(), clock=lambda: MOMENT)
        fill(store)
        result = {"atlas": frozen(store.picture()), "traffic": store.traffic()}
        store.engine.dispose()
        return result
