"""OPNsense and pfSense: hardware addresses and names of devices in networks that this computer does not see directly."""
import base64

from .web import Api


def opnsense(url, key, secret, ca=None, insecure=False):
    """With an API key that may read "Diagnostics: ARP Table" and the DHCP leases. [{mac, ip, names}]"""
    api = Api(url, {"Authorization": "Basic " + base64.b64encode(f"{key}:{secret}".encode()).decode()}, ca, insecure)
    rows = {r["ip"]: {"mac": r["mac"], "ip": r["ip"], "names": {"leases": r["hostname"]} if r.get("hostname") else {}} for r in api.get("/api/diagnostics/interface/getArp") if r.get("ip") and r.get("mac") and not r.get("expired")}
    for path in ("/api/kea/leases4/search", "/api/dhcpv4/leases/searchLease", "/api/dnsmasq/leases/search"):  # whichever DHCP server is in use
        try:
            leases = api.get(path).get("rows", [])
        except Exception:  # noqa: BLE001 - this one is not installed
            continue
        for lease in leases:
            ip, mac, name = lease.get("address"), lease.get("hwaddr") or lease.get("mac"), lease.get("hostname")
            if ip and mac and name:
                rows[ip] = {"mac": mac, "ip": ip, "names": {"leases": name.rstrip(".").split(".")[0]}}
    return list(rows.values())


def pfsense(url, key, ca=None, insecure=False):
    """With the package pfSense-pkg-RESTAPI (version 2) and a key that may read the ARP table and the DHCP leases."""
    api = Api(url, {"X-API-Key": key}, ca, insecure)
    rows = {}
    for r in api.get("/api/v2/diagnostics/arp_table?limit=0").get("data") or []:
        if r.get("ip_address") and r.get("mac_address"):
            name = (r.get("hostname") or r.get("dnsresolve") or "").strip("?. ")
            rows[r["ip_address"]] = {"mac": r["mac_address"], "ip": r["ip_address"], "names": {"leases": name.split(".")[0]} if name else {}}
    try:
        leases = api.get("/api/v2/status/dhcp_server/leases?limit=0").get("data") or []
    except Exception:  # noqa: BLE001 - DHCP runs elsewhere
        leases = []
    for r in leases:
        if r.get("ip") and r.get("mac") and r.get("hostname"):
            rows[r["ip"]] = {"mac": r["mac"], "ip": r["ip"], "names": {"leases": r["hostname"].split(".")[0]}}
    return list(rows.values())
