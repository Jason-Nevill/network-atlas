"""UniFi Network controller: which client hangs on which switch port or access point. With an API key of a read-only administrator."""
import urllib.parse

from .web import Api

ROLES = {"usw": "switch", "uap": "ap", "ugw": "router", "udm": "router", "uxg": "router"}


def read(url, key, site="default", ca=None, insecure=False):
    """{devices: infrastructure for Store.merge, links: [(mac, ip, mac of the parent, port)], clients: names}"""
    api = Api(url, {"X-API-KEY": key}, ca, insecure)
    base = f"/proxy/network/api/s/{urllib.parse.quote(site, safe='')}"
    boxes, clients = api.get(f"{base}/stat/device")["data"], api.get(f"{base}/stat/sta")["data"]
    result = {"devices": [], "links": [], "clients": []}
    for box in boxes:
        if not box.get("mac"):
            continue
        result["devices"].append({"mac": box["mac"], "ip": box.get("ip"), "names": {"controller": box.get("name") or ""}, "role": ROLES.get(box.get("type"), ""), "facts": {"brand": "Ubiquiti", "model": box.get("model") or ""}})
        up = box.get("uplink") or {}
        if up.get("uplink_mac"):
            result["links"].append((box["mac"], None, up["uplink_mac"], f"port {up['uplink_remote_port']}" if up.get("uplink_remote_port") else "wireless" if up.get("type") == "wireless" else ""))
    for client in clients:
        if not client.get("mac"):
            continue
        if client.get("name") or client.get("hostname"):
            result["clients"].append({"mac": client["mac"], "ip": client.get("ip"), "names": {"controller": client.get("name") or client["hostname"]}})
        if client.get("is_wired") and client.get("sw_mac"):
            result["links"].append((client["mac"], None, client["sw_mac"], f"port {client.get('sw_port', '?')}"))
        elif client.get("ap_mac"):
            result["links"].append((client["mac"], None, client["ap_mac"], f"Wi-Fi {client['essid']}" if client.get("essid") else "Wi-Fi"))
    return result
