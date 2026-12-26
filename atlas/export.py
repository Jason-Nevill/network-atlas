"""The inventory as CSV and JSON, the map as a file for the Vector Visualizer, and the whole page in one file."""
import csv
import io
import json
import math
import re
import time
import urllib.parse
from pathlib import Path

from . import __version__

WEB = Path(__file__).parent / "web"
COLUMNS = ("name", "status", "ip", "ipv6", "mac", "randomized_mac", "vendor", "category", "brand", "model", "os", "confidence", "reason", "open_ports", "services", "network", "connected_to", "port", "known", "watchlist",
           "first_seen", "last_seen", "notes")


def rows(picture):
    names = {d["id"]: d["name"] for d in picture["devices"]}
    when = lambda at: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at)) if at else ""  # noqa: E731
    return [{"name": d["name"], "status": d["status"], "ip": d["ip"] or "", "ipv6": " ".join(a["ip"] for a in d["addresses"] if a["version"] == 6), "mac": d["mac"] or "", "randomized_mac": d["is_randomized_mac"],
             "vendor": d["vendor"], "category": d["category"], "brand": d["brand"], "model": d["model"], "os": d["os"], "confidence": d["confidence"], "reason": d["reason"],
             "open_ports": " ".join(f"{p['port']}/{p['service']}" if p["service"] else str(p["port"]) for p in d["ports"]), "services": " ".join(d["services"]), "network": d["network"] or "",
             "connected_to": names.get(d["parent"], ""), "port": d["parent_port"], "known": d["known"], "watchlist": d["critical"], "first_seen": when(d["first_seen"]), "last_seen": when(d["last_seen"]), "notes": d["notes"]}
            for d in picture["devices"]]


def as_csv(picture):
    out = io.StringIO()
    writer = csv.DictWriter(out, COLUMNS)
    writer.writeheader()
    for row in rows(picture):
        # A device could call itself =cmd(...). A spreadsheet must see text, not a formula.
        writer.writerow({k: f"'{v}" if isinstance(v, str) and re.match(r"[=+\-@\t\r]", v) else v for k, v in row.items()})
    return out.getvalue()


RINGS = {"firewall": "mgmt", "router": "mgmt", "switch": "mgmt", "hypervisor": "mgmt", "monitor": "mgmt", "dns": "edge", "ap": "wifi", "phone": "wifi", "camera": "iot", "iot": "iot", "printer": "iot", "tv": "iot",
         "workstation": "workstations", "generic": "workstations", "vault": "core", "database": "core", "backup": "core", "nas": "core", "security": "mgmt", "certificate": "core", "home": "iot"}
ORRERY_KIND = {"firewall": "control", "router": "control", "switch": "control", "hypervisor": "control", "monitor": "monitor", "dns": "edge", "ap": "wifi", "phone": "wifi", "camera": "iot", "iot": "iot", "printer": "iot",
               "tv": "iot", "workstation": "workstation", "generic": "workstation", "gpu": "compute", "vault": "vault", "database": "database", "backup": "backup", "nas": "database", "security": "monitor",
               "certificate": "vault", "home": "iot"}


def orrery(picture):
    """The same devices as a file for the Network Orrery (import it there as JSON)."""
    shown = [d for d in picture["devices"] if not d["hidden"] and d["ip"]][:119]
    counts, seen, nodes = {}, {}, []
    for d in shown:
        ring = RINGS.get(d["kind"], "apps")
        counts[ring] = counts.get(ring, 0) + 1
    for d in shown:
        ring, ports = RINGS.get(d["kind"], "apps"), {p["port"]: p["service"] or "service" for p in d["ports"]}
        seen[ring] = seen.get(ring, 0) + 1
        admin = sorted(set(ports) & {21, 22, 23, 445, 3389, 5900})
        nodes.append({"id": f"device-{d['id']}", "label": d["name"][:28], "ring": ring, "angle": round(seen[ring] / counts[ring] * math.tau + len(ring), 4), "kind": ORRERY_KIND.get(d["kind"], "server"), "ip": d["ip"],
                      "subnet": d["network"] or "unknown", "ports": sorted(ports), "role": f"{d['category']}, {len(ports)} open ports", "risk": "high" if set(admin) & {21, 23} else "medium" if admin else "low",
                      "accessPoints": [{"port": p, "protocol": "tcp", "service": ports[p], "risk": "high" if p in (21, 23) else "medium",
                                        "reason": "Sends passwords unencrypted." if p in (21, 23) else "Remote access: allow it only from where it is needed."} for p in admin]})
    known = {d["id"] for d in shown}
    return {"schemaVersion": "1.0", "source": "network-atlas", "title": "Network Atlas", "nodes": nodes,
            "edges": [{"a": f"device-{d['parent']}", "b": f"device-{d['id']}", "kind": "flow", "policy": "allow"} for d in shown if d["parent"] in known]}


def frozen(picture):
    """What the page gets when there is no server behind it."""
    return {**picture, "version": __version__, "editable": False, "demo": True, "scanning": None, "networks": sorted({d["network"] for d in picture["devices"] if d["network"]}), "sources": {},
            "alerts": {"channels": [], "topics": [], "error": ""}}


def snapshot(picture, traffic):
    """The page and the current state in one file that opens anywhere, without any connection."""
    page = (WEB / "index.html").read_text(encoding="utf-8")
    script, style = ((WEB / "assets" / name).read_text(encoding="utf-8") for name in ("app.js", "app.css"))
    icon = "data:image/svg+xml," + urllib.parse.quote((WEB / "icon.svg").read_text(encoding="utf-8"))
    data = json.dumps({"atlas": picture, "traffic": traffic}, separators=(",", ":")).replace("<", "\\u003c")
    page = re.sub(r'\s*<link rel="stylesheet"[^>]*>', lambda _: f"<style>{style}</style>", page)
    page = re.sub(r'href="[^"]*icon\.svg"', lambda _: f'href="{icon}"', page)
    page = re.sub(r'\s*<script type="module"[^>]*></script>', "", page)
    script = script.replace("</script", "<\\/script").replace("<!--", "<\\!--")
    return page.replace("</body>", f'<script type="application/json" id="snapshot">{data}</script><script type="module">{script}</script></body>')
