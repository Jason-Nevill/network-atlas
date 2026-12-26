from atlas.oui import OuiDatabase
from atlas.store import Store

LAN = "192.0.2."


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def new_store(folder, **more):
    told, clock = [], Clock()
    store = Store(folder / "atlas.db", more.pop("oui", None) or OuiDatabase(), clock=clock, tell=lambda *a: told.append(a))
    store.told, store.time = told, clock
    return store


def seen(last, mac=None, **more):
    return {"ip": LAN + str(last), "mac": mac, "ms": 1.0, "network": "192.0.2.0/24", **more}


def by_ip(store):
    return {d["ip"]: d for d in store.picture()["devices"]}
