"""Proxmox VE: which virtual machine or container runs on which host, and how much traffic it has. A token with the role PVEAuditor is enough."""
import re
import time
import urllib.parse

from .web import Api


def counters(url, token, ca=None, insecure=False):
    """The traffic counters of all running guests with one request: [(guest key, bytes in, bytes out)]"""
    api = Api(url, {"Authorization": f"PVEAPIToken={token}"}, ca, insecure)
    host = urllib.parse.urlsplit(url).hostname
    return [(f"{host}/{int(i['vmid'])}", i["netin"], i["netout"]) for i in api.get("/api2/json/cluster/resources?type=vm")["data"] if i.get("status") == "running" and i.get("netin") is not None and i.get("netout") is not None]


def guests(url, token, ca=None, insecure=False):
    """(name of the source, guests for Store.guests)"""
    api = Api(url, {"Authorization": f"PVEAPIToken={token}"}, ca, insecure)

    def get(path):
        return api.get(f"/api2/json{path}")["data"]

    nodes = {n["name"]: n.get("ip") for n in get("/cluster/status") if n.get("type") == "node"}
    result = []
    for item in get("/cluster/resources?type=vm"):
        if item.get("template"):
            continue
        node, vmid, kind = item["node"], int(item["vmid"]), "container" if item["type"] == "lxc" else "vm"
        ips, config = [], {}
        try:
            config = get(f"/nodes/{node}/{'lxc' if kind == 'container' else 'qemu'}/{vmid}/config")
        except Exception:  # noqa: BLE001 - deleted a moment ago, or its node is away: the others still count
            pass
        macs = [m for k, v in config.items() if re.fullmatch(r"net\d+", k) for m in re.findall(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", str(v))]
        if item.get("status") == "running":
            try:
                if kind == "container":
                    found = [c.get("inet", "") for c in get(f"/nodes/{node}/lxc/{vmid}/interfaces") if c.get("name") != "lo"]
                else:
                    found = [a["ip-address"] for c in get(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces")["result"] if not c["name"].startswith(("lo", "docker", "br-", "veth"))
                             for a in c.get("ip-addresses", []) if a["ip-address-type"] == "ipv4"]
                ips = [i.split("/")[0] for i in found if i and not i.startswith(("127.", "169.254.", "172.17."))]
            except Exception:  # noqa: BLE001 - no guest agent
                pass
        result.append({"key": f"{urllib.parse.urlsplit(url).hostname}/{vmid}", "name": item.get("name") or str(vmid), "kind": kind, "node_ip": nodes.get(node), "ip": next(iter(ips), None), "ips": ips, "macs": macs,
                       "started": time.time() - (item.get("uptime") or 0), "running": item.get("status") == "running", "rx": item.get("netin"), "tx": item.get("netout")})
    return urllib.parse.urlsplit(url).hostname, result
