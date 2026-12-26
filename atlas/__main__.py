"""Network Atlas: finds, identifies, draws and watches the devices on your network.

    python -m atlas demo                look around with made-up devices
    python -m atlas serve               scan the networks this computer is on, then watch them
    python -m atlas snapshot map.html   write the current map into one file that opens anywhere
    python -m atlas explain NAME...     what the classifier makes of a hardware address and a name

Scan only networks that you own or are allowed to scan.
"""
import argparse
import contextlib
import json
import os
import socket
import sys
import tempfile
from pathlib import Path

from . import __version__
from .config import Settings, env, words, yes


def parser():
    main = argparse.ArgumentParser(prog="network-atlas", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    main.add_argument("--version", action="version", version=__version__)
    sub = main.add_subparsers(dest="command", required=True)
    for name, text in (("serve", "scan, watch and show the network"), ("demo", "show a made-up network")):
        s = sub.add_parser(name, help=text)
        s.add_argument("--listen", default=env("LISTEN", "127.0.0.1"), help="address to listen on; 0.0.0.0 shows the page to your whole network")
        s.add_argument("--port", type=int, default=int(env("PORT", "8095")))
        s.add_argument("--host-name", action="append", default=words(env("HOST_NAMES")), help="name under which the page is opened, if not localhost or an address")
        s.add_argument("--allow-frame", action="append", default=words(env("ALLOW_FRAMES")), help="page that may embed this one, for example http://homeassistant.local:8123")
        if name == "demo":
            continue
        s.add_argument("--network", action="append", default=words(env("NETWORKS")), help="range to scan, can be repeated; default: the networks this computer is on")
        s.add_argument("--data", default=env("DATA", "atlas.db"), help="the database file")
        s.add_argument("--import-v1", default="", help="database of version 1 to take over; default: network-atlas.db beside the new one")
        s.add_argument("--names", default=env("NAMES"), help="file with your own names, one 'address name' on each line, like /etc/hosts")
        s.add_argument("--leases", default=env("LEASES"), help="lease file of your DHCP server (dnsmasq, Pi-hole, Kea, ISC)")
        s.add_argument("--every", type=int, default=int(env("EVERY", "60")), help="seconds between two checks")
        s.add_argument("--scan-hours", type=float, default=float(env("SCAN_HOURS", "6")), help="hours between two scans")
        s.add_argument("--nmap-days", type=float, default=float(env("NMAP_DAYS", "7")), help="days until nmap looks at an unchanged device again")
        s.add_argument("--no-nmap", action="store_true", default=yes(env("NO_NMAP")), help="do not use nmap")
        s.add_argument("--no-passive", action="store_true", default=yes(env("NO_PASSIVE")), help="do not use mDNS, UPnP and NetBIOS and do not listen")
        s.add_argument("--snmp-host", action="append", default=words(env("SNMP_HOSTS")), help="device to ask by SNMP; default: the switches, routers and access points that you know")
        s.add_argument("--netflow-port", type=int, default=int(env("NETFLOW_PORT", "0")), help="receive NetFlow v5 on this UDP port")
        s.add_argument("--allow-changes", action="store_true", default=yes(env("ALLOW_CHANGES")), help="with --listen: everyone who can open the page may change names and start scans")
    s = sub.add_parser("snapshot", help="write the current map into one HTML file")
    s.add_argument("file")
    s.add_argument("--data", default=env("DATA", "atlas.db"))
    sub.add_parser("demo-data", help="write the made-up network of the demo as JSON, always the same (for docs/demo.json)")
    s = sub.add_parser("explain", help="what the classifier makes of a device")
    s.add_argument("--mac", default="")
    s.add_argument("--name", default="")
    s.add_argument("--service", action="append", default=[])
    s.add_argument("--open", type=int, action="append", default=[], help="open port")
    return main


def serve(settings, demo=False, old=""):
    import uvicorn

    from .alerts import Alerts
    from .api import create_app
    from .demo import fill
    from .engine import Engine
    from .oui import OuiDatabase
    from .store import Store, is_v1

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        path = Path(folder) / "demo.db" if demo else settings.data
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_file() and is_v1(path):
            raise ValueError(f"{path} belongs to version 1. Leave it where it is and give the new database another name, for example --data atlas.db: it is taken over from there.")
        oui = OuiDatabase(None if demo else path.with_name("oui.tsv.gz"))
        alerts = None if demo else Alerts.from_env()
        store = Store(path, oui, tell=alerts.tell if alerts else None)
        if demo:
            fill(store)
        elif (old := Path(old) if old else path.with_name("network-atlas.db")).is_file():
            count = store.import_v1(old)
            if count:
                print(f"{count} devices with their history were taken over from version 1")
        engine = None if demo else Engine(store, settings, oui)
        app = create_app(store, settings, engine, alerts)

        @contextlib.asynccontextmanager
        async def life(_app):
            if engine:
                await engine.start()
                print(f"watching {', '.join(map(str, engine.nets))}; " + ", ".join(k for k, on in engine.state()["sources"].items() if on), flush=True)
            yield
            if engine:
                await engine.stop()

        app.router.lifespan_context = life
        print(f"Network Atlas {__version__}: http://{'127.0.0.1' if settings.listen in ('0.0.0.0', 'localhost') else settings.listen}:{settings.port}/" + ("  (made-up devices)" if demo else ""), flush=True)

        class Server(uvicorn.Server):
            async def startup(self, sockets=None):
                await super().startup(sockets)
                if self.started:
                    ready()

        server = Server(uvicorn.Config(app, host=settings.listen, port=settings.port, log_level="warning", server_header=False, access_log=False, timeout_graceful_shutdown=3))
        with contextlib.suppress(KeyboardInterrupt):
            server.run()
        if not server.started:
            sys.exit(3)
        store.engine.dispose()


def ready():
    """Tells systemd that the page can be opened. The installer waits for this and puts the earlier version back if it does not come."""
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as wire:
            wire.sendto(b"READY=1", "\0" + address[1:] if address[0] == "@" else address)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "explain":
            from .classifier import DeviceClassifier, Host
            from .oui import OuiDatabase
            print(json.dumps(DeviceClassifier(OuiDatabase()).classify(Host(mac=args.mac, names={"dhcp": args.name} if args.name else {}, services=tuple(args.service), ports={p: "" for p in args.open})).as_dict(), indent=1))
        elif args.command == "snapshot":
            from .export import frozen, snapshot
            from .oui import OuiDatabase
            from .store import Store
            if not Path(args.data).is_file():
                raise ValueError("there is nothing to write yet, run 'serve' first")
            store = Store(args.data, OuiDatabase())
            Path(args.file).write_text(snapshot(frozen(store.picture()), store.traffic()), encoding="utf-8")
        elif args.command == "demo-data":
            from .demo import data
            print(json.dumps(data(), separators=(",", ":")))
        elif args.command == "demo":
            serve(Settings(listen=args.listen, port=args.port, host_names=args.host_name, frames=args.allow_frame).check(), demo=True)
        else:
            local = args.listen in ("127.0.0.1", "localhost", "::1")
            serve(Settings(Path(args.data), args.listen, args.port, args.network, args.every, args.scan_hours, args.nmap_days, not args.no_nmap, not args.no_passive, args.names, args.leases, local or args.allow_changes,
                           args.host_name, args.allow_frame, args.netflow_port, args.snmp_host).check(), old=args.import_v1)
    except ValueError as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
