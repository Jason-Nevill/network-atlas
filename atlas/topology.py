"""Who hangs where? Puts together what several switches, access points and routers report."""
from .classifier import normalize_mac


def links(reports, devices, gateway=None):
    """reports: {device id: result of snmp.read}. devices: [{id, mac, ip, name}]. Returns [(mac, ip, parent id, port, source)] for Store.place.

    Every switch on the way sees a device, but only the last one sees it on a port of its own. So:
      1. A port where another switch or access point is the neighbour is a connection between them, not the place of a device.
      2. Of the remaining ports the one with the fewest devices on it is the right one.
    """
    by_mac = {d["mac"]: d["id"] for d in devices if d.get("mac")}
    by_name = {d["name"].lower(): d["id"] for d in devices if d.get("name")}
    by_ip = {d["ip"]: d["id"] for d in devices if d.get("ip")}
    of = {d["id"]: d for d in devices}
    root = by_ip.get(gateway)
    beside, trunks = {}, set()
    for box, report in reports.items():
        for n in report["neighbours"]:
            other = by_mac.get(n["mac"]) or by_ip.get(n.get("ip")) or by_name.get(n["name"].lower())
            if other in reports and other != box:
                beside.setdefault(box, {})[other] = n["port"]
                trunks.add((box, n["port"]))
        for mac, port in report["seen"].items():  # without LLDP: a port behind which another reporting switch is seen
            if by_mac.get(mac) in reports and by_mac[mac] != box:
                trunks.add((box, port))
    load = {}
    for box, report in reports.items():
        for port in report["seen"].values():
            load[box, port] = load.get((box, port), 0) + 1

    # The switches among themselves: a tree that grows from the one closest to the gateway.
    placed, parents = set(), {}
    start = root if root in reports else None
    if start is None:
        router = of.get(root, {}).get("mac")
        near = [(load[box, r["seen"][router]], box) for box, r in reports.items() if router in r["seen"]]
        start = min(near)[1] if near else next(iter(sorted(reports)), None)
        if start is not None and root is not None:
            parents[start] = (root, reports[start]["seen"].get(router, ""))
    line = [start] if start is not None else []
    while line:
        box = line.pop(0)
        placed.add(box)
        around = dict(beside.get(box, {}))
        around.update({o: "" for o, seen in beside.items() if box in seen and o not in around})
        if not around:
            # No LLDP: whoever is seen on the emptiest port comes next.
            around = {by_mac[m]: p for m, p in reports[box]["seen"].items() if by_mac.get(m) in reports}
        for other, port in sorted(around.items()):
            if other not in placed and other not in line and other not in parents:
                parents[other] = (box, port)
                line.append(other)

    result = [(of[box].get("mac"), of[box].get("ip"), parent, port, "snmp") for box, (parent, port) in parents.items() if box in of and parent != box]
    best = {}
    for box, report in reports.items():
        for mac, port in report["seen"].items():
            device = by_mac.get(mac)
            if device is None or device in reports or device == root or (box, port) in trunks:
                continue
            if mac not in best or load[box, port] < best[mac][0]:
                best[mac] = (load[box, port], box, port)
    result += [(normalize_mac(mac), None, box, port, "snmp") for mac, (_, box, port) in best.items()]
    return result
