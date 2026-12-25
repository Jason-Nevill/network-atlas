#!/usr/bin/env python3
"""Network Atlas: finds the devices on your network, draws them and keeps watching them.

One file, Python 3.9 or newer, no packages to install. Runs on Linux, Windows and macOS.

    python network_atlas.py demo              look around with made-up devices
    python network_atlas.py serve             scan the networks this computer is on, then watch them
    python network_atlas.py scan 192.0.2.0/24 scan once and print the result
    python network_atlas.py snapshot map.html write the current map into one file that opens anywhere

Scan only networks that you own or are allowed to scan.
"""
import argparse
import concurrent.futures as cf
import hmac
import html
import ipaddress
import json
import math
import os
import platform
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "0.1.0"
HERE = Path(__file__).resolve().parent
WINDOWS = platform.system() == "Windows"
MAX_ADDRESSES = 4096  # a /20; larger ranges are refused
FAILS_UNTIL_DOWN = 3
KEEP_DAYS = 30
PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 139: "netbios", 443: "https", 445: "smb",
    515: "printer", 548: "afp", 554: "rtsp", 631: "ipp", 1883: "mqtt", 2049: "nfs", 3000: "web", 3306: "mysql",
    3389: "rdp", 5000: "web", 5432: "postgres", 5900: "vnc", 6379: "redis", 8006: "proxmox", 8007: "proxmox-backup",
    8080: "web", 8123: "home-assistant", 8200: "vault", 8443: "https", 9000: "web", 9090: "prometheus", 9100: "metrics",
    11434: "ollama", 32400: "plex",
}
KNOCK = (443, 80, 22, 445, 53, 8080, 3389)  # tried on every address; the full list only where something answers
WEB_PORTS = (80, 443, 8006, 8007, 8080, 8123, 8443, 3000, 5000, 9000, 9090, 32400)
TLS_PORTS = {443, 8006, 8007, 8443}
KINDS = ("internet", "firewall", "router", "switch", "ap", "hypervisor", "vm", "container", "server", "gpu", "nas", "backup",
         "database", "vault", "dns", "monitor", "camera", "iot", "printer", "tv", "phone", "workstation",
         "web", "chat", "automation", "security", "dev", "certificate", "home", "generic")
# First match wins. Words are compared whole, so "cam" does not match "camille".
WORDS = (
    ("web", "site website blog shop wordpress"), ("chat", "mattermost sms mail matrix rocketchat"), ("backup", "pbs backup backups veeam borg"), ("nas", "nas synology qnap truenas unraid diskstation"),
    ("security", "wazuh crowdsec ids suricata greenbone openvas siem"), ("certificate", "ca pki certificates"),
    ("automation", "n8n nodered automation ansible jenkins"), ("home", "homeassistant haos openhab"), ("dev", "dev jumpbox bastion git gitea gitlab"),
    ("firewall", "firewall pfsense opnsense fortigate sophos"), ("switch", "switch"),
    ("ap", "ap wap accesspoint unifi wifi"), ("hypervisor", "proxmox pve esxi vcenter xcp hyperv"),
    ("router", "router gateway gw openwrt asus asuswrt fritz mikrotik netgear proxy"), ("camera", "cam camera nvr frigate reolink hikvision dahua amcrest"),
    ("printer", "printer laserjet officejet epson brother canon"), ("tv", "tv roku chromecast appletv shield bravia"),
    ("vault", "vault vaultwarden bitwarden openbao secrets"), ("dns", "dns pihole adguard unbound technitium"),
    ("monitor", "monitor grafana prometheus zabbix kuma"), ("database", "db database postgres mysql mariadb mongo redis memory"),
    ("gpu", "gpu ollama llm ai"), ("phone", "phone iphone android ipad pixel galaxy"),
    ("iot", "iot esp esp32 esp8266 shelly tasmota sonoff hue tuya wled thermostat plug sensor"),
    ("workstation", "pc laptop desktop workstation macbook windows"),
)
# The first three bytes of a hardware address name its maker. Only makers that say something about the device.
MAKERS = {
    "bc2411": "Proxmox guest", "525400": "QEMU guest", "005056": "VMware guest", "000c29": "VMware guest", "00155d": "Hyper-V guest",
    "080027": "VirtualBox guest", "0242ac": "Docker", "b827eb": "Raspberry Pi", "dca632": "Raspberry Pi", "e45f01": "Raspberry Pi",
    "d83add": "Raspberry Pi", "2ccf67": "Raspberry Pi", "001132": "Synology", "9009d0": "Synology", "245ebe": "QNAP", "24a43c": "Ubiquiti",
    "788a20": "Ubiquiti", "fcecda": "Ubiquiti", "744d28": "MikroTik", "240ac4": "Espressif", "a4cf12": "Espressif", "ec7186": "Reolink",
}
MAKER_KIND = {"Synology": "nas", "QNAP": "nas", "Espressif": "iot", "Reolink": "camera", "Proxmox guest": "vm", "QEMU guest": "vm",
              "VMware guest": "vm", "Hyper-V guest": "vm", "VirtualBox guest": "vm"}

DDL = """
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY, ip TEXT, mac TEXT, network TEXT, found_name TEXT, name TEXT, found_kind TEXT, kind TEXT, vendor TEXT,
  title TEXT, parent INTEGER, guest_key TEXT, ports TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'new', fails INTEGER NOT NULL DEFAULT 0,
  ms REAL, ping INTEGER NOT NULL DEFAULT 0, hidden INTEGER NOT NULL DEFAULT 0, first_seen REAL NOT NULL, last_seen REAL, changed REAL,
  since REAL);
CREATE UNIQUE INDEX IF NOT EXISTS devices_ip ON devices(ip) WHERE ip IS NOT NULL;
CREATE TABLE IF NOT EXISTS samples (device INTEGER NOT NULL, at REAL NOT NULL, up INTEGER NOT NULL, ms REAL);
CREATE INDEX IF NOT EXISTS samples_device ON samples(device, at);
CREATE INDEX IF NOT EXISTS samples_at ON samples(at);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, at REAL NOT NULL, device INTEGER, level TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS facts (name TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def clean(text, limit=80):
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(text or "")).strip()[:limit]


def run(argv, timeout=10):
    """Output of a system tool, or '' if it is missing or fails."""
    try:
        flags = {"creationflags": 0x08000000} if WINDOWS else {}  # no console window for each ping
        return subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout, **flags).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


# ---------------------------------------------------------------- finding devices

def targets(texts):
    """Checked networks. Public addresses are refused: this tool is for your own network."""
    nets = []
    for text in texts:
        try:
            net = ipaddress.ip_network(text.strip(), strict=False)
        except ValueError:
            raise SystemExit(f"'{text}' is not an address range such as 192.0.2.0/24")
        if net.version != 4:
            raise SystemExit(f"{net}: only IPv4 ranges can be scanned")
        if net.num_addresses > MAX_ADDRESSES:
            raise SystemExit(f"{net} is too large, a /20 is the most")
        if not net.is_private or net.is_loopback or net.is_link_local:
            raise SystemExit(f"{net} is not a private network. Network Atlas scans only your own network.")
        if net not in nets:
            nets.append(net)
    return nets


def own_networks():
    """The private networks this computer is on."""
    found = []
    if WINDOWS:
        out = run(["powershell", "-NoProfile", "-Command",
                   "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.IPAddress + '/' + $_.PrefixLength }"], 30)
        pairs = out.split()
    elif platform.system() == "Darwin":
        pairs = [f"{ip}/{bin(int(mask, 16)).count('1')}" for ip, mask in re.findall(r"inet (\S+) netmask 0x([0-9a-f]+)", run(["ifconfig"]))]
    else:
        pairs = [m.group(2) for m in re.finditer(r"^\d+: (\S+)\s+inet (\S+)", run(["ip", "-o", "-4", "addr"]), re.M)
                 if not re.match(r"lo|docker|br-|veth|virbr|tailscale|wg", m.group(1))]
    for pair in pairs:
        try:
            net = ipaddress.ip_interface(pair).network
        except ValueError:
            continue
        if net.is_private and not net.is_loopback and not net.is_link_local and 2 < net.num_addresses <= MAX_ADDRESSES and net not in found:
            found.append(net)
    return found


def gateway():
    if WINDOWS:
        out = run(["powershell", "-NoProfile", "-Command", "(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric)[0].NextHop"], 30)
    elif platform.system() == "Darwin":
        out = "".join(re.findall(r"gateway: (\S+)", run(["route", "-n", "get", "default"])))
    else:
        out = "".join(re.findall(r"default via (\S+)", run(["ip", "-4", "route"]))[:1])
    try:
        return str(ipaddress.ip_address(out.strip()))
    except ValueError:
        return None


def hardware_addresses():
    """What this computer has learned about its neighbours: {ip: mac}."""
    table = Path("/proc/net/arp")
    text = table.read_text() if table.exists() else run(["arp", "-a"] if WINDOWS else ["arp", "-an"])
    pairs = {}
    for line in text.splitlines():
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac = re.search(r"\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b", line)
        if ip and mac:
            value = "".join(part.zfill(2) for part in re.split("[:-]", mac.group(1).lower()))
            if value not in ("000000000000", "ffffffffffff"):
                pairs[ip.group(1)] = value
    return pairs


def ping(ip, wait=1.0):
    """Milliseconds, or None without an answer."""
    argv = ["ping", "-n", "1", "-w", str(int(wait * 1000)), ip] if WINDOWS else ["ping", "-n", "-c", "1", "-W", str(max(1, math.ceil(wait))), ip]
    if platform.system() == "Darwin":
        argv[5] = str(int(wait * 1000))
    # Windows also reports success for "destination unreachable", so the answer must carry a TTL.
    out = run(argv, wait + 3)
    if not re.search(r"ttl[=:]", out, re.I):
        return None
    ms = re.search(r"[=<]\s*([\d.,]+)\s*ms", out)
    return float(ms.group(1).replace(",", ".")) if ms else 1.0


def connect(ip, port, wait=0.8):
    begin = time.perf_counter()
    try:
        with socket.create_connection((ip, port), wait):
            return round((time.perf_counter() - begin) * 1000, 1)
    except OSError:
        return None


def web_title(ip, port):
    """What the device says about itself on its web page. The text comes from the device, so it is never trusted."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # only reads a public start page, sends nothing secret
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), StayHere(ip))
    try:
        with opener.open(f"{'https' if port in TLS_PORTS else 'http'}://{ip}:{port}/", timeout=2.5) as reply:
            page = reply.read(65536).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - devices answer with every kind of nonsense
        return ""
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    return clean(html.unescape(title.group(1)), 80) if title else ""


class StayHere(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only on the same device."""

    def __init__(self, ip):
        self.ip = ip

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).hostname != self.ip:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_names(path):
    """Your own names from a file in the format of /etc/hosts: an address and a name on each line."""
    names = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        parts = line.split("#")[0].split()
        if len(parts) >= 2:
            names[parts[0]] = clean(parts[1], 60)
    return names


def name_of(ip):
    try:
        return clean(socket.gethostbyaddr(ip)[0].split(".")[0], 60)
    except OSError:
        return ""


def named_kind(text):
    """What a name such as 'porch-cam2' says about the device, or None."""
    words = set(re.split(r"[^a-z0-9]+", text.lower())) | set(re.split(r"[^a-z]+", text.lower()))
    return next((kind for kind, listed in WORDS if words & set(listed.split())), None)


def kind_of(name, title, vendor, ports, is_gateway=False):
    """The best guess at what a device is. The user can correct it."""
    ports = set(ports)
    if 8007 in ports:
        return "backup"
    if 8006 in ports:
        return "hypervisor"
    named = named_kind(name) or named_kind(title)
    if is_gateway:
        return named if named in ("firewall", "router") else "router"
    if named:
        return named
    for port, kind in ((554, "camera"), (515, "printer"), (631, "printer"), (32400, "tv"), (8200, "vault"), (11434, "gpu"), (8123, "home"), (1883, "iot")):
        if port in ports:
            return kind
    if vendor in MAKER_KIND:
        return MAKER_KIND[vendor]
    if 3389 in ports:
        return "workstation"
    if ports & {3306, 5432, 6379}:
        return "database"
    if 53 in ports:
        return "dns"
    if 9090 in ports:
        return "monitor"
    if 2049 in ports:
        return "nas"
    if ports & {22, 80, 443, 3000, 5000, 8080, 8443, 9000, 25}:
        return "server"
    return "generic"


def alive(ip):
    return ping(ip) is not None or any(connect(ip, port) is not None for port in KNOCK)


def look_at(ip, ports=PORTS):
    """One device, or None if nothing answers."""
    ms = ping(ip)
    open_ports = {}
    for port in ports:
        took = connect(ip, port)
        if took is not None:
            open_ports[port] = ports[port]
            ms = took if ms is None else ms
    if ms is None:
        return None
    title = next((t for t in (web_title(ip, port) for port in WEB_PORTS if port in open_ports) if t), "")
    return {"ip": ip, "ms": ms, "name": name_of(ip), "ports": open_ports, "title": title}


def scan(nets, workers=64, progress=lambda done, total: None, names=None):
    """Looks at every address. Few connections per device at a time, so small devices are not flooded."""
    addresses = [str(ip) for net in nets for ip in (net.hosts() if net.num_addresses > 2 else net)]
    found, router = [], gateway()
    with cf.ThreadPoolExecutor(workers) as pool:
        answers = []
        for done, answer in enumerate(pool.map(alive, addresses), 1):
            answers.append(answer)
            progress(done, len(addresses) * 2)
        # A neighbour that ignores all of this still had to give its hardware address, so it is there.
        macs = hardware_addresses()
        there = [ip for ip, answer in zip(addresses, answers) if answer or ip in macs]
        for done, (ip, result) in enumerate(zip(there, pool.map(look_at, there)), 1):
            progress(len(addresses) + done * len(addresses) // len(there), len(addresses) * 2)
            if result:
                found.append(result)
    macs.update(hardware_addresses())
    for item in found:
        # Many devices tell their name only in the title of their page: "node1 - Proxmox Virtual Environment".
        said = re.match(r"([A-Za-z0-9][\w.-]{1,30}) - (?:Proxmox|TrueNAS|Synology)", item["title"])
        item["name"] = (names or {}).get(item["ip"]) or item["name"] or (said.group(1) if said else "")
        item["network"] = str(next(net for net in nets if ipaddress.ip_address(item["ip"]) in net))
        item["mac"] = macs.get(item["ip"])
        item["vendor"] = MAKERS.get((item["mac"] or "")[:6], "")
        item["kind"] = kind_of(item["name"], item["title"], item["vendor"], item["ports"], item["ip"] == router)
    return found


# ---------------------------------------------------------------- Proxmox

def proxmox_guests(url, token, ca=None, insecure=False):
    """(name of the source, virtual machines and containers with their host). Needs a token that may only read (role PVEAuditor)."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("the Proxmox address must start with https://")
    context = ssl.create_default_context(cafile=ca)
    if insecure:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE

    def get(path):
        request = urllib.request.Request(f"{url.rstrip('/')}/api2/json{path}", headers={"Authorization": f"PVEAPIToken={token}"})
        with urllib.request.urlopen(request, timeout=10, context=context) as reply:
            return json.loads(reply.read())["data"]

    nodes = {n["name"]: n.get("ip") for n in get("/cluster/status") if n.get("type") == "node"}
    source, guests = urllib.parse.urlsplit(url).hostname, []
    for item in get("/cluster/resources?type=vm"):
        if item.get("template"):
            continue
        node, vmid, kind = item["node"], int(item["vmid"]), "container" if item["type"] == "lxc" else "vm"
        ip, ips = None, []
        try:
            config = get(f"/nodes/{node}/{'lxc' if kind == 'container' else 'qemu'}/{vmid}/config")
        except Exception:  # noqa: BLE001 - deleted a moment ago, or its node is away: the others still count
            config = {}
        macs = [m.replace(":", "").lower() for k, v in config.items() if re.fullmatch(r"net\d+", k) for m in re.findall(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", str(v))]
        if item.get("status") == "running":
            try:
                if kind == "container":
                    cards = [c.get("inet", "") for c in get(f"/nodes/{node}/lxc/{vmid}/interfaces") if c.get("name") != "lo"]
                else:
                    cards = [a["ip-address"] for c in get(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces")["result"]
                             for a in c.get("ip-addresses", []) if a.get("ip-address-type") == "ipv4" and not a["ip-address"].startswith("127.")]
                ips = [c.split("/")[0] for c in cards if c and not c.startswith("172.17.")]
                ip = ips[0] if ips else None
            except Exception:  # noqa: BLE001 - no guest agent
                ip = None
        guests.append({"key": f"{source}/{vmid}", "name": clean(item.get("name") or vmid, 60), "kind": kind, "node": node, "node_ip": nodes.get(node),
                       "ip": ip, "ips": ips, "macs": macs, "started": time.time() - (item.get("uptime") or 0), "running": item.get("status") == "running"})
    return source, guests


# ---------------------------------------------------------------- memory and watching

class Atlas:
    def __init__(self, path, webhook=None, clock=time.time):
        self.path, self.webhook, self.clock = str(path), webhook, clock
        self.lock = threading.RLock()
        self.progress = None
        self.nets = []
        with closing(self.open()) as db, db:
            db.executescript(DDL)
            if "since" not in {c["name"] for c in db.execute("PRAGMA table_info(devices)")}:  # a database from before this column
                db.execute("ALTER TABLE devices ADD COLUMN since REAL")
            db.execute("UPDATE devices SET since = first_seen WHERE since IS NULL")

    def open(self):
        db = sqlite3.connect(self.path, timeout=20)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        return db

    def event(self, db, device, level, text):
        db.execute("INSERT INTO events (at, device, level, text) VALUES (?,?,?,?)", (self.clock(), device, level, text))

    def store(self, found, first=False):
        """Merges a scan. A device keeps its identity when its address changes, as long as its hardware address is known."""
        now, new, back = self.clock(), [], []
        with self.lock, closing(self.open()) as db, db:
            first = first or not db.execute("SELECT 1 FROM devices").fetchone()
            for item in found:
                row = item["mac"] and db.execute("SELECT * FROM devices WHERE mac = ? ORDER BY ip = ? DESC", (item["mac"], item["ip"])).fetchone()
                # One hardware address on several IP addresses is one computer with several addresses, or a router: keep them apart.
                if row and row["ip"] != item["ip"] and any(o["mac"] == item["mac"] and o["ip"] == row["ip"] for o in found):
                    row = None
                holder = db.execute("SELECT * FROM devices WHERE ip = ?", (item["ip"],)).fetchone()
                if not row and holder and (not holder["mac"] or not item["mac"] or holder["mac"] == item["mac"]):
                    row = holder
                if holder and (not row or holder["id"] != row["id"]):
                    db.execute("UPDATE devices SET ip = NULL, status = 'down', changed = ? WHERE id = ?", (now, holder["id"]))
                ports = json.dumps(item["ports"])
                if row:
                    old = {int(p): s for p, s in json.loads(row["ports"]).items()}
                    if row["ip"] and row["ip"] != item["ip"]:
                        self.event(db, row["id"], "info", f"moved from {row['ip']} to {item['ip']}")
                    for port in sorted(set(item["ports"]) - set(old)):
                        self.event(db, row["id"], "info", f"new open port {port} ({item['ports'][port]})")
                    # A port that is silent now stays known: that it is missing is what the watch must report.
                    ports = json.dumps({**old, **item["ports"]})
                    db.execute("UPDATE devices SET ip=?, mac=coalesce(?, mac), network=?, found_name=coalesce(nullif(?, ''), found_name), "
                               "found_kind=CASE WHEN guest_key IS NULL THEN ? ELSE found_kind END, vendor=coalesce(nullif(?, ''), vendor), title=?, ports=?, ping=? WHERE id=?",
                               (item["ip"], item["mac"], item["network"], item["name"], item["kind"], item["vendor"], item["title"], ports, 1, row["id"]))
                    # It answered. A warning stays: a scan does not say that the missing service is back.
                    db.execute("UPDATE devices SET ms = coalesce(?, ms), last_seen = ? WHERE id = ?", (item["ms"], now, row["id"]))
                    if row["status"] in ("down", "off"):
                        db.execute("UPDATE devices SET status = 'up', fails = 0, changed = ?, since = ? WHERE id = ?", (now, now, row["id"]))
                        if row["status"] == "down" and not row["hidden"]:
                            self.event(db, row["id"], "good", "is back")
                            back.append(f"{row['name'] or row['found_name'] or item['ip']} ({item['ip']}) is back")
                else:
                    cur = db.execute("INSERT INTO devices (ip, mac, network, found_name, found_kind, vendor, title, ports, status, ms, first_seen, last_seen, changed, since) "
                                     "VALUES (?,?,?,?,?,?,?,?,'up',?,?,?,?,?)", (item["ip"], item["mac"], item["network"], item["name"], item["kind"], item["vendor"],
                                                                              item["title"], ports, item["ms"], now, now, now, now))
                    if not first:
                        self.event(db, cur.lastrowid, "new", "new device on the network")
                        new.append(item["name"] or item["ip"])
            db.execute("INSERT OR REPLACE INTO facts VALUES ('scanned', ?)", (str(now),))
        if new:
            self.tell(f"Network Atlas: {len(new)} new on the network: {', '.join(new[:10])}")
        if back:
            self.tell("Network Atlas: " + "; ".join(back[:8]) + (f" and {len(back) - 8} more" if len(back) > 8 else ""))

    def guests(self, source, guests):
        """Places virtual machines and containers under their host. `guests` is everything that exists there now."""
        now = self.clock()
        with self.lock, closing(self.open()) as db, db:
            here = {g["key"] for g in guests}
            for row in db.execute("SELECT id, guest_key FROM devices WHERE substr(guest_key, 1, ?) = ?", (len(source) + 1, source + "/")).fetchall():
                if row["guest_key"] not in here:
                    self.forget(db, row["id"])  # deleted; whoever uses its address later is found as a new device
            for g in guests:
                kind = named_kind(g["name"]) or g["kind"]
                host = db.execute("SELECT id FROM devices WHERE ip = ?", (g["node_ip"],)).fetchone() if g["node_ip"] else None
                row = db.execute("SELECT * FROM devices WHERE guest_key = ?", (g["key"],)).fetchone()
                macs, address = g.get("macs", []), g["ip"]
                holder = db.execute("SELECT * FROM devices WHERE ip = ?", (address,)).fetchone() if address else None
                # Behind a router a hardware address is never seen. Then the guest's own word counts, which Proxmox asked for a moment ago, unless the
                # guest is known already and the device has been at that address without a break since before the guest started: then it cannot be the
                # guest. A device that is gone, or came back only after the start, does not block the address.
                before = (holder and row and holder["id"] != row["id"] and not holder["mac"] and holder["status"] != "down"
                          and holder["since"] < g.get("started", 0))
                if holder and (before or (holder["mac"] and macs and holder["mac"] not in macs) or holder["guest_key"] not in (None, g["key"])):
                    holder = address = None  # another device or another guest answers there
                seen = None
                if not holder and g["running"] and macs:  # a virtual machine often does not tell its address, but its hardware address gives it away
                    holder = seen = db.execute(f"SELECT * FROM devices WHERE mac IN ({','.join('?' * len(macs))}) AND ip IS NOT NULL AND (guest_key IS NULL OR guest_key = ?) LIMIT 1", (*macs, g["key"])).fetchone()
                if row and holder and holder["id"] != row["id"]:
                    # The same guest, first known without its address. What the user set stays.
                    db.execute("UPDATE devices SET name = coalesce(name, ?), kind = coalesce(kind, ?), hidden = max(hidden, ?) WHERE id = ?", (row["name"], row["kind"], row["hidden"], holder["id"]))
                    self.forget(db, row["id"], holder["id"])
                row = holder or row
                if row:
                    ip = row["ip"] or address
                    if ip and g["ip"] and ip not in g.get("ips", [g["ip"]]) and (address or not seen):  # it has another address now
                        ip = address
                        self.event(db, row["id"], "info", f"moved from {row['ip']} to {g['ip']}")
                    db.execute("UPDATE devices SET guest_key=?, found_name=?, found_kind=?, parent=coalesce(?, parent), ip=? WHERE id=?",
                               (g["key"], g["name"], kind, host and host["id"], ip, row["id"]))
                    if not g["running"]:  # its address may belong to somebody else by now
                        db.execute("UPDATE devices SET status='off', ip=NULL, fails=0, ms=NULL WHERE id=?", (row["id"],))
                    elif not ip:
                        db.execute("UPDATE devices SET status='up' WHERE id=?", (row["id"],))
                else:
                    db.execute("INSERT INTO devices (ip, found_name, found_kind, parent, guest_key, status, first_seen, last_seen, changed, since) VALUES (?,?,?,?,?,?,?,?,?,?)",
                               (address, g["name"], kind, host and host["id"], g["key"], "up" if g["running"] else "off", now, now, now, now))

    @staticmethod
    def forget(db, device, heir=None):
        db.execute("UPDATE devices SET parent = ? WHERE parent = ?", (heir, device))
        for table in ("samples", "events"):
            db.execute(f"DELETE FROM {table} WHERE device = ?", (device,))
        db.execute("DELETE FROM devices WHERE id = ?", (device,))

    def watch(self, workers=32):
        """One round: every device with an address is checked. Down after three rounds without an answer."""
        with closing(self.open()) as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM devices WHERE ip IS NOT NULL AND hidden = 0")]

        def check(row):
            ports = [int(p) for p in json.loads(row["ports"])]
            answers = {port: connect(row["ip"], port, 2) for port in ports}
            ms = ping(row["ip"])
            times = [t for t in answers.values() if t is not None]
            return ms if ms is not None else (min(times) if times else None), [p for p, t in answers.items() if t is None]

        with cf.ThreadPoolExecutor(workers) as pool:
            results = list(pool.map(check, rows))
        # When nothing at all answers, this computer has lost its network. That is one problem, not one for each device.
        if len(rows) > 1 and all(ms is None for ms, _ in results):
            with self.lock, closing(self.open()) as db, db:
                db.execute("INSERT OR REPLACE INTO facts VALUES ('blind', ?)", (str(self.clock()),))
            return []
        return self.record(rows, results)

    def record(self, rows, results):
        now, messages = self.clock(), []
        with self.lock, closing(self.open()) as db, db:
            db.execute("DELETE FROM facts WHERE name = 'blind'")
            for checked, (ms, silent) in zip(rows, results):
                # The checks took a while. A scan or the user may have changed the device since: then this result says nothing about it.
                row = db.execute("SELECT * FROM devices WHERE id = ?", (checked["id"],)).fetchone()
                if not row or row["hidden"] or row["ip"] != checked["ip"]:
                    continue
                fails = 0 if ms is not None and not silent else row["fails"] + 1
                if fails == 0:
                    status = "up"
                elif fails < FAILS_UNTIL_DOWN:
                    status = row["status"] if row["status"] != "new" else "up"
                else:
                    status = "down" if ms is None else "warn"
                # A device that was a warning and now answers nothing at all must not wait another three rounds unseen.
                name = row["name"] or row["found_name"] or row["ip"]
                if status != row["status"]:
                    ports = json.loads(row["ports"])
                    text = {"up": "is back", "down": "does not answer",
                            "warn": "answers, but not on " + ", ".join(f"{ports.get(str(p), 'port')} ({p})" for p in silent[:5])}[status]
                    self.event(db, row["id"], {"up": "good", "down": "bad", "warn": "warn"}[status], text)
                    messages.append(f"{name} ({row['ip']}) {text}")
                if row["status"] == "down" and status != "down":
                    db.execute("UPDATE devices SET since = ? WHERE id = ?", (now, row["id"]))
                db.execute("UPDATE devices SET status=?, fails=?, ms=?, last_seen=CASE WHEN ? THEN ? ELSE last_seen END, changed=CASE WHEN status<>? THEN ? ELSE changed END WHERE id=?",
                           (status, fails, ms, ms is not None, now, status, now, row["id"]))
                db.execute("INSERT INTO samples VALUES (?,?,?,?)", (row["id"], now, int(ms is not None), ms))
            db.execute("DELETE FROM samples WHERE at < ?", (now - KEEP_DAYS * 86400,))
            db.execute("DELETE FROM events WHERE at < ?", (now - KEEP_DAYS * 86400,))
            db.execute("INSERT OR REPLACE INTO facts VALUES ('watched', ?)", (str(now),))
        if messages:
            self.tell("Network Atlas: " + "; ".join(messages[:8]) + (f" and {len(messages) - 8} more" if len(messages) > 8 else ""))
        return messages

    def tell(self, text):
        """Sends a message to a webhook. Discord reads 'content', Slack and Mattermost read 'text'."""
        if not self.webhook:
            return
        body = json.dumps({"content": text[:1900], "text": text[:1900]}).encode()
        try:
            urllib.request.urlopen(urllib.request.Request(self.webhook, body, {"Content-Type": "application/json", "User-Agent": "Network Atlas"}), timeout=10).close()
        except Exception as error:  # noqa: BLE001 - the address of the webhook is a secret, so only the kind of error is shown
            print(f"the message could not be sent: {type(error).__name__}", file=sys.stderr)

    def edit(self, device, change):
        """The user's own name, kind, parent and visibility win over what a scan finds."""
        with self.lock, closing(self.open()) as db, db:
            if not db.execute("SELECT 1 FROM devices WHERE id = ?", (device,)).fetchone():
                raise KeyError(device)
            if "name" in change:
                db.execute("UPDATE devices SET name = ? WHERE id = ?", (clean(change["name"], 60) or None, device))
            if "kind" in change:
                if change["kind"] not in KINDS + (None,):
                    raise ValueError("unknown kind")
                db.execute("UPDATE devices SET kind = ? WHERE id = ?", (change["kind"], device))
            if "forget_port" in change:  # a service that was removed on purpose; a scan finds it again if it is still there
                ports = json.loads(db.execute("SELECT ports FROM devices WHERE id = ?", (device,)).fetchone()["ports"])
                if ports.pop(str(change["forget_port"]), None) is None:
                    raise ValueError("no such port")
                db.execute("UPDATE devices SET ports = ? WHERE id = ?", (json.dumps(ports), device))
            if "hidden" in change:
                db.execute("UPDATE devices SET hidden = ? WHERE id = ?", (int(bool(change["hidden"])), device))
            if "parent" in change:
                parent, seen = change["parent"], {device}
                if parent is not None and type(parent) is not int:
                    raise ValueError("parent must be a device number")
                step = parent
                while step is not None:
                    if step in seen:
                        raise ValueError("a device cannot be below itself")
                    seen.add(step)
                    row = db.execute("SELECT parent FROM devices WHERE id = ?", (step,)).fetchone()
                    if not row:
                        raise ValueError("unknown parent")
                    step = row["parent"]
                db.execute("UPDATE devices SET parent = ? WHERE id = ?", (parent, device))

    def picture(self):
        """Everything the page needs."""
        now = self.clock()
        with closing(self.open()) as db:
            facts = dict(db.execute("SELECT name, value FROM facts").fetchall())
            history = {}
            for r in db.execute("SELECT device, CAST((? - at) / 1800 AS INTEGER) AS slot, avg(up) AS up, avg(ms) AS ms FROM samples WHERE at > ? GROUP BY device, slot", (now, now - 86400)):
                if 0 <= r["slot"] < 48:
                    history.setdefault(r["device"], {})[r["slot"]] = [round(r["up"], 3), r["ms"] and round(r["ms"], 1)]
            uptime = {r[0]: r[1] for r in db.execute("SELECT device, avg(up) FROM samples WHERE at > ? GROUP BY device", (now - 7 * 86400,))}
            fresh = {r[0] for r in db.execute("SELECT device FROM events WHERE level = 'new' AND at > ?", (now - 86400,))}
            devices = []
            for r in db.execute("SELECT * FROM devices ORDER BY id"):
                past = history.get(r["id"], {})
                devices.append({
                    "id": r["id"], "ip": r["ip"], "mac": r["mac"] and ":".join(re.findall("..", r["mac"])), "network": r["network"],
                    "name": r["name"] or r["found_name"] or r["ip"] or "unnamed", "kind": r["kind"] or r["found_kind"] or "generic", "vendor": r["vendor"], "title": r["title"],
                    "parent": r["parent"], "ports": {int(p): s for p, s in json.loads(r["ports"]).items()}, "status": r["status"], "ms": r["ms"], "hidden": bool(r["hidden"]),
                    "new": r["id"] in fresh, "first_seen": r["first_seen"], "last_seen": r["last_seen"], "changed": r["changed"],
                    "uptime": uptime.get(r["id"]), "history": [past.get(slot) for slot in range(47, -1, -1)]})
            events = [dict(r) for r in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 60")]
        return {"version": VERSION, "now": now, "scanned": float(facts.get("scanned", 0)) or None, "watched": float(facts.get("watched", 0)) or None, "blind": "blind" in facts,
                "scanning": self.progress, "gateway": facts.get("gateway"), "devices": devices, "events": events}


RINGS = {"firewall": "mgmt", "router": "mgmt", "switch": "mgmt", "hypervisor": "mgmt", "monitor": "mgmt", "dns": "edge", "ap": "wifi", "phone": "wifi", "camera": "iot", "iot": "iot",
         "printer": "iot", "tv": "iot", "workstation": "workstations", "generic": "workstations", "vault": "core", "database": "core", "backup": "core", "nas": "core",
         "security": "mgmt", "certificate": "core", "home": "iot"}
ORRERY_KIND = {"firewall": "control", "router": "control", "switch": "control", "hypervisor": "control", "monitor": "monitor", "dns": "edge", "ap": "wifi", "phone": "wifi",
               "camera": "iot", "iot": "iot", "printer": "iot", "tv": "iot", "workstation": "workstation", "generic": "workstation", "gpu": "compute", "vault": "vault",
               "database": "database", "backup": "backup", "nas": "database", "security": "monitor", "certificate": "vault", "home": "iot"}


def orrery(picture):
    """The same devices as a file for the Network Orrery (import it there as JSON)."""
    shown = [d for d in picture["devices"] if not d["hidden"] and d["ip"]][:119]
    counts, nodes = {}, []
    for d in shown:
        ring = RINGS.get(d["kind"], "apps")
        counts[ring] = counts.get(ring, 0) + 1
    seen = {}
    for d in shown:
        ring = RINGS.get(d["kind"], "apps")
        seen[ring] = seen.get(ring, 0) + 1
        admin = sorted(set(d["ports"]) & {21, 22, 23, 445, 3389, 5900})
        nodes.append({"id": f"device-{d['id']}", "label": d["name"][:28], "ring": ring, "angle": round(seen[ring] / counts[ring] * math.tau + len(ring), 4),
                      "kind": ORRERY_KIND.get(d["kind"], "server"), "ip": d["ip"], "subnet": d["network"] or "unknown", "ports": sorted(d["ports"]),
                      "role": f"{d['kind']}, {len(d['ports'])} open ports", "risk": "high" if set(admin) & {21, 23} else "medium" if admin else "low",
                      "accessPoints": [{"port": p, "protocol": "tcp", "service": d["ports"][p], "risk": "high" if p in (21, 23) else "medium",
                                        "reason": "Sends passwords unencrypted." if p in (21, 23) else "Remote access: allow it only from where it is needed."} for p in admin]})
    known = {d["id"] for d in shown}
    edges = [{"a": f"device-{d['parent']}", "b": f"device-{d['id']}", "kind": "flow", "policy": "allow"} for d in shown if d["parent"] in known]
    return {"schemaVersion": "1.0", "source": "network-atlas", "title": "Network Atlas", "nodes": nodes, "edges": edges}


# ---------------------------------------------------------------- web page

TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}


def handler(atlas, hosts, editable, frames, rescan):
    class Page(BaseHTTPRequestHandler):
        server_version = "Network Atlas"
        sys_version = ""
        timeout = 20

        def log_message(self, *args):
            pass

        def allowed(self):
            """Only requests addressed to this computer by a known name: a foreign web page cannot read your map through your browser."""
            host = re.sub(r":\d+$", "", self.headers.get("Host", "")).strip("[]").lower()
            try:
                return host in hosts or not ipaddress.ip_address(host).is_global
            except ValueError:
                return host in hosts

        def send(self, status, body, kind="application/json"):
            body = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            for name, value in {
                "Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": f"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'self' {' '.join(frames)}".strip(),
            }.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if not self.allowed():
                return self.send(403, {"error": "unknown host name, see --host-name"})
            if path == "/api/atlas":
                return self.send(200, {**atlas.picture(), "editable": editable})
            if path == "/api/orrery.json":
                return self.send(200, orrery(atlas.picture()))
            if path == "/health":
                return self.send(200, {"ok": True})
            name = "index.html" if path == "/" else path[1:]
            file = HERE / "web" / name
            if re.fullmatch(r"[a-z]+\.(html|js|css|svg)", name) and file.is_file():
                return self.send(200, file.read_bytes(), TYPES[file.suffix])
            return self.send(404, {"error": "not found"})

        do_HEAD = do_GET

        def do_POST(self):
            size = self.headers.get("Content-Length", "")
            origin = urllib.parse.urlsplit(self.headers.get("Origin", "")).netloc
            if not self.allowed() or not editable or not hmac.compare_digest(origin, self.headers.get("Host", "")) or self.headers.get_content_type() != "application/json":
                self.close_connection = True
                return self.send(403, {"error": "changes are switched off here, or the request came from another page"})
            if not size.isdigit() or int(size) > 4096:
                self.close_connection = True
                return self.send(413, {"error": "too large"})
            try:
                change = json.loads(self.rfile.read(int(size)) or b"{}")
                if not isinstance(change, dict):
                    raise ValueError("expected an object")
                if self.path == "/api/scan":
                    return self.send(202 if rescan() else 409, {"ok": True})
                match = re.fullmatch(r"/api/device/(\d{1,9})", self.path)
                if not match:
                    return self.send(404, {"error": "not found"})
                atlas.edit(int(match.group(1)), change)
                return self.send(200, {"ok": True})
            except KeyError:
                return self.send(404, {"error": "no such device"})
            except ValueError as error:
                return self.send(400, {"error": clean(error, 120)})

    return Page


def full_scan(atlas, nets, names=None):
    """Scan, gateway, Proxmox. A part that fails is reported and does not stop the rest."""
    def progress(done, total):
        atlas.progress = [done, total]
    try:
        atlas.progress = [0, 1]
        atlas.store(scan(nets, progress=progress, names=read_names(names) if names else None))
        router = gateway()
        if router:
            with atlas.lock, closing(atlas.open()) as db, db:
                db.execute("INSERT OR REPLACE INTO facts VALUES ('gateway', ?)", (router,))
        for number in ("", *(f"_{n}" for n in range(2, 10))):
            url, token = os.environ.get(f"NETWORK_ATLAS_PVE{number}_URL"), os.environ.get(f"NETWORK_ATLAS_PVE{number}_TOKEN")
            if url and token:
                try:
                    atlas.guests(*proxmox_guests(url, token, os.environ.get("NETWORK_ATLAS_PVE_CA"), os.environ.get("NETWORK_ATLAS_PVE_INSECURE") == "1"))
                except Exception as error:  # noqa: BLE001
                    print(f"Proxmox could not be read: {type(error).__name__}", file=sys.stderr)
    finally:
        atlas.progress = None


def demo_devices():
    """A made-up network, with addresses that are reserved for documentation."""
    lan, iot, lab = "192.0.2.", "198.51.100.", "203.0.113."
    rows = [(lan + "1", "edge-firewall", "firewall", {443: "https", 53: "dns"}), (lan + "2", "core-switch", "switch", {80: "http", 22: "ssh"}), (lan + "3", "hall-ap", "ap", {443: "https"}),
            (lan + "10", "node-alpha", "hypervisor", {22: "ssh", 8006: "proxmox"}), (lan + "11", "node-beta", "hypervisor", {22: "ssh", 8006: "proxmox"}),
            (lan + "20", "tank", "nas", {445: "smb", 2049: "nfs", 443: "https"}), (lan + "21", "night-keeper", "backup", {8007: "proxmox-backup", 22: "ssh"}),
            (lan + "50", "studio-pc", "workstation", {3389: "rdp", 445: "smb"}), (lan + "51", "travel-laptop", "workstation", {22: "ssh"}), (lan + "60", "pocket", "phone", {}),
            (lab + "10", "thinker", "gpu", {22: "ssh", 11434: "ollama"}), (lab + "11", "ledger", "database", {5432: "postgres", 22: "ssh"}), (lab + "12", "strongbox", "vault", {8200: "vault"}),
            (lab + "13", "lookout", "monitor", {3000: "web", 9090: "prometheus"}), (lab + "14", "resolver", "dns", {53: "dns", 80: "http"}), (lab + "15", "storefront", "web", {80: "http", 443: "https"}),
            (lab + "16", "builder", "dev", {22: "ssh"}), (iot + "10", "porch-cam", "camera", {554: "rtsp"}), (iot + "11", "drive-cam", "camera", {554: "rtsp"}), (iot + "20", "home-hub", "home", {8123: "home-assistant"}),
            (iot + "21", "hall-sensor", "iot", {1883: "mqtt"}), (iot + "30", "paper-mill", "printer", {631: "ipp"}), (iot + "31", "den-tv", "tv", {32400: "plex"})]
    return [{"ip": ip, "name": name, "kind": kind, "ports": ports, "mac": None, "vendor": "", "title": "", "ms": 1.0, "network": ip.rsplit(".", 1)[0] + ".0/24"} for ip, name, kind, ports in rows]


def fill_demo(atlas):
    import random
    dice = random.Random(7)
    atlas.store(demo_devices(), first=True)
    now = atlas.clock()
    with closing(atlas.open()) as db, db:
        ids = {r["found_name"]: r["id"] for r in db.execute("SELECT id, found_name FROM devices")}
        for name, parent in {"thinker": "node-alpha", "ledger": "node-alpha", "strongbox": "node-alpha", "lookout": "node-beta", "resolver": "node-beta", "storefront": "node-beta", "builder": "node-beta"}.items():
            db.execute("UPDATE devices SET parent = ? WHERE id = ?", (ids[parent], ids[name]))
        for name, number in ids.items():
            base = dice.uniform(0.3, 9)
            hole = dice.randrange(5, 40) if dice.random() < 0.25 else -9
            for slot in range(48):
                up = slot not in (hole, hole + 1) and not (name == "drive-cam" and slot < 3)
                db.execute("INSERT INTO samples VALUES (?,?,?,?)", (number, now - slot * 1800 - 5, int(up), round(base * dice.uniform(0.8, 1.5), 1) if up else None))
        db.execute("UPDATE devices SET first_seen = ?, changed = ?", (now - 40 * 86400, now - 86400))
        db.execute("UPDATE devices SET first_seen = ? WHERE id = ?", (now - 3600, ids["pocket"]))
        db.execute("UPDATE devices SET status = 'down', ms = NULL, changed = ? WHERE id = ?", (now - 5000, ids["drive-cam"]))
        db.execute("UPDATE devices SET status = 'warn' WHERE id = ?", (ids["lookout"],))
        db.executemany("INSERT INTO facts VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value = excluded.value", [("gateway", "192.0.2.1"), ("watched", str(now))])
        for name, level, text, ago in (("pocket", "new", "new device on the network", 3600), ("lookout", "warn", "answers, but not on prometheus (9090)", 2400), ("drive-cam", "bad", "does not answer", 5000)):
            db.execute("INSERT INTO events (at, device, level, text) VALUES (?,?,?,?)", (now - ago, ids[name], level, text))


def snapshot(picture):
    """The page, its drawings and the current state in one file without any connection."""
    web = {f.name: f.read_text(encoding="utf-8") for f in (HERE / "web").iterdir()}
    script = web["art.js"].replace("export const", "const") + re.sub(r"^import .*?;$", "", web["app.js"], count=1, flags=re.M)
    parts = {"data": json.dumps({**picture, "editable": False}).replace("<", "\\u003c"), "css": json.dumps(web["map.css"]).replace("<", "\\u003c")}
    icon = "data:image/svg+xml," + urllib.parse.quote(web["icon.svg"])
    page = web["index.html"].replace('<link rel="stylesheet" href="style.css">', f"<style>{web['style.css']}</style>").replace('"icon.svg"', f'"{icon}"')
    return page.replace('<script type="module" src="app.js"></script>', "".join(f'<script type="application/json" id="snap-{k}">{v}</script>' for k, v in parts.items()) + f'<script type="module">{script}</script>')


def serve(args, demo=False):
    path = args.data
    if demo:  # a file that disappears with the program
        import tempfile
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True) if sys.version_info >= (3, 10) else tempfile.TemporaryDirectory()
        path = Path(folder.name) / "demo.db"
    atlas = Atlas(path, os.environ.get("NETWORK_ATLAS_WEBHOOK"))
    nets = [] if demo else targets(args.network) if args.network else own_networks()
    if demo:
        fill_demo(atlas)
    elif not nets:
        raise SystemExit("No private network found. Name one, for example: --network 192.0.2.0/24")
    if args.names:
        read_names(args.names)  # a wrong path is an error now, not in the first scan
    due = threading.Event()

    def rescan():
        if demo or atlas.progress:
            return False
        due.set()
        return True

    def scanning():
        while True:
            try:
                full_scan(atlas, nets, args.names)
            except Exception as error:  # noqa: BLE001 - the next scan may work
                print(f"the scan failed: {type(error).__name__}: {error}", file=sys.stderr)
            due.wait(args.scan_hours * 3600)
            due.clear()

    def watching():
        while True:
            begin = time.monotonic()
            try:
                atlas.watch()
            except Exception as error:  # noqa: BLE001
                print(f"a check failed: {type(error).__name__}: {error}", file=sys.stderr)
            time.sleep(max(5, args.every - (time.monotonic() - begin)))

    if not demo:
        for work in (scanning, watching):
            threading.Thread(target=work, daemon=True).start()
    local = args.listen in ("127.0.0.1", "localhost")
    hosts = {"localhost", socket.gethostname().lower(), *(h.lower() for h in args.host_name)}
    server = ThreadingHTTPServer((args.listen, args.port), handler(atlas, hosts, not demo and (local or args.allow_changes), args.allow_frame, rescan))
    server.daemon_threads = True
    print(f"Network Atlas {VERSION}: http://{'127.0.0.1' if local else args.listen}:{args.port}/" + ("  (made-up devices)" if demo else f"  watching {', '.join(map(str, nets))}"))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(description="Finds the devices on your network, draws them and keeps watching them.")
    sub = parser.add_subparsers(dest="command", required=True)
    one = sub.add_parser("scan", help="scan once and print JSON")
    one.add_argument("network", nargs="*")
    file = sub.add_parser("snapshot", help="write the current map into one HTML file")
    file.add_argument("file")
    file.add_argument("--data", default=str(HERE / "network-atlas.db"))
    for name in ("serve", "demo"):
        s = sub.add_parser(name, help={"serve": "scan, watch and show the map", "demo": "show a made-up network"}[name])
        s.add_argument("--listen", default="127.0.0.1", help="address to listen on; 0.0.0.0 shows the map to your whole network")
        s.add_argument("--port", type=int, default=8095)
        s.add_argument("--network", action="append", default=[], help="range to scan, can be repeated; default: the networks this computer is on")
        s.add_argument("--names", help="file with your own names, one 'address name' on each line, like /etc/hosts")
        s.add_argument("--data", default=str(HERE / "network-atlas.db"))
        s.add_argument("--every", type=int, default=60, help="seconds between two checks")
        s.add_argument("--scan-hours", type=float, default=6, help="hours between two scans for new devices")
        s.add_argument("--allow-changes", action="store_true", help="let everyone who can open the page rename devices and start scans")
        s.add_argument("--host-name", action="append", default=[], help="name under which the page is opened, if not localhost or an address")
        s.add_argument("--allow-frame", action="append", default=[], help="page that may embed the map, for example http://homeassistant.local:8123")
    args = parser.parse_args(argv)
    if args.command == "scan":
        nets = targets(args.network) if args.network else own_networks()
        print(json.dumps(scan(nets, progress=lambda d, t: print(f"\r{d}/{t}", end="", file=sys.stderr)), indent=1))
        return
    if args.command == "snapshot":
        if not Path(args.data).is_file():
            parser.error("there is nothing to write yet, run 'serve' first")
        Path(args.file).write_text(snapshot(Atlas(args.data).picture()), encoding="utf-8")
        return
    for frame in args.allow_frame:
        if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?", frame):
            parser.error("--allow-frame needs an address such as http://homeassistant.local:8123")
    if args.every < 10 or args.scan_hours <= 0:
        parser.error("--every must be at least 10 and --scan-hours more than 0")
    serve(args, args.command == "demo")


if __name__ == "__main__":
    main()
