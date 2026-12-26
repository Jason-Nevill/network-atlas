# Network Atlas

**Version 2.** Try it with made-up devices at [htx-tek.com/network-atlas](https://htx-tek.com/network-atlas).

Finds the devices on your home network or homelab, works out what each one is and says why, draws how they are connected, and tells you when something new joins or something important goes away. You host it yourself: no cloud, no account.

![The map: a gateway, a switch, an access point and what hangs on them. The way of one device is marked.](docs/screenshot.png)

## Start

**With Docker, on a Linux host:**

```sh
cp .env.example .env      # look inside: networks, alerts, SNMP
docker compose up -d
```

Open `http://ADDRESS-OF-THE-HOST:8095`. The first devices appear after seconds; identifying the services of 40 devices takes about three minutes. The container uses the network of the host, because ARP and multicast are not visible anywhere else. Of all the rights of root it keeps two, `NET_RAW` and `NET_ADMIN`.

**Without Docker** (Python 3.10 or newer, and `nmap` if you want services and systems identified):

- Linux: `sudo sh install.sh --listen 0.0.0.0` installs a systemd service without root rights.
- Windows: `powershell -ExecutionPolicy Bypass -File install.ps1` in a window opened as administrator installs a scheduled task. Windows gives programs no raw access to the network, so listening for ARP and DHCP is left out there.

**Only look around:** `pip install -r requirements.lock`, then `python -m atlas demo`. It shows made-up devices and scans nothing.

Scan only networks that you own or are allowed to scan. Network Atlas refuses public addresses.

**There is no login.** With Docker the page is open to your network, but read-only. `NETWORK_ATLAS_ALLOW_CHANGES=1` lets everyone who can open it scan, rename and remove. Do not publish the port to the internet.

## What it does

**Discovery in four stages**, every six hours and when you press *Scan now*:

1. **Who is there?** ARP for the networks the computer is on, ping and common ports for all others, and IPv6 addresses.
2. **What do they say?** mDNS, UPnP, NetBIOS, DNS names, web page titles and 45 common ports.
3. **What is connected where?** Switches, routers and access points by SNMP (forwarding tables, LLDP, CDP), a UniFi controller, and Proxmox. OPNsense and pfSense add the hardware addresses of networks behind them.
4. **What runs there?** `nmap -sV -O --osscan-guess`, only for devices that are new, that changed, or that were last looked at a week ago.

In between it checks every device once a minute and listens for ARP and DHCP, so a new device is noticed the moment it speaks.

**Classification that explains itself.** Every device gets a category, a brand and model if they can be told, a system, and a confidence with the reason: *"Randomized MAC detected; identified as Apple iPhone via DHCP name "Robins-iPhone""*. The order is fixed:

1. The hardware address is normalized. If its second digit is `2`, `6`, `A` or `E`, the device made it up: it is marked as a randomized MAC, and no maker is looked up.
2. Otherwise the maker comes from the IEEE list, which is included and updates itself every month.
3. A random address, or a maker whose parts are in everything (Espressif, Intel, Hon Hai, AzureWave), says little. Then names, announced services and open ports decide.

Try it: `python -m atlas explain --mac DA:A1:19:00:00:01 --name Annas-iPhone`

**The page.** A map with the gateway on top, a searchable list with copy buttons for name, IP and MAC address and export as CSV and JSON, events with a watchlist, and the traffic of each interface. Click a device to see the evidence, its ports, its history and its way to the gateway, and to correct what is wrong. Your corrections always win.

![The list of devices](docs/devices.png)

**Alerts** to Discord, Slack, Gotify, ntfy or any webhook: when an unknown device joins (`new`), when a device on the watchlist goes offline or comes back (`critical`), or for every device (`state`). Two hardware addresses that answer for one IP address are reported too: that is a second network card, an address conflict, or ARP spoofing. If nothing at all answers, Network Atlas says that it has lost its own network instead of reporting every device.

**Traffic** from SNMP counters, Proxmox guests, NetFlow version 5 and the computer it runs on.

## Settings

Every setting is explained in [`.env.example`](.env.example). For the service on Linux they go into `/etc/network-atlas.env`; `python -m atlas serve --help` lists the same as options. Secrets are read from the environment or from files, never shown in the page and never written to the log.

| To see | You need |
|---|---|
| Which switch port a device is on | SNMP switched on at your switches, and `NETWORK_ATLAS_SNMP_COMMUNITY` or `NETWORK_ATLAS_SNMP_USER` |
| Which access point a device uses | `NETWORK_ATLAS_UNIFI_URL` and `_KEY` |
| Guests inside their host, with traffic | `NETWORK_ATLAS_PVE_URL` and `_TOKEN` (role `PVEAuditor`, which may only read). More: `NETWORK_ATLAS_PVE_2_URL` and so on |
| Names and hardware addresses behind a router | `NETWORK_ATLAS_OPNSENSE_URL`, `_KEY`, `_SECRET`, or `NETWORK_ATLAS_PFSENSE_URL`, `_KEY` (needs the package pfSense-pkg-RESTAPI) |
| Names from your DHCP server | `--leases` with the lease file of dnsmasq, Pi-hole, Kea or ISC |
| Your own names | `--names` with one `address name` on each line, like `/etc/hosts` |

**In Home Assistant:** set `NETWORK_ATLAS_ALLOW_FRAMES=http://homeassistant.local:8123`, then add a dashboard of the type *Webpage* with the address of Network Atlas. If you open Home Assistant over https, Network Atlas needs https too, for example behind a reverse proxy.

**From version 1:** the installers take over its devices, corrections and history. By hand: `python -m atlas serve --import-v1 network-atlas.db`.

## How it is built

```
atlas/
  classifier.py, rules.py    what is it? pure logic, no network
  oui.py, data/              the makers, from the IEEE
  discovery/                 stages 1, 2 and 4, and the listeners
  plugins/                   SNMP, UniFi, OPNsense, pfSense, Proxmox
  topology.py                switch tables to a tree
  engine.py                  runs everything side by side
  db.py, store.py            SQLite with SQLAlchemy: devices, addresses, ports, history, traffic
  api.py                     FastAPI
  alerts.py, flows.py, export.py
  web/                       the built page
frontend/                    its source: React, TypeScript, React Flow
tests/
```

```sh
pip install -r requirements.lock pytest httpx && python -m pytest
cd frontend && npm ci && npm test && npm run build
```

## Limits

- SNMP was tested with net-snmp and lldpd. The tables of real switches, UniFi, OPNsense and pfSense were tested with answers written after their documentation, not with the products themselves. Please report what does not fit.
- Unmanaged switches are invisible. A dashed line on the map means: connected somewhere below, the port is not known.
- Hardware addresses are visible only in the networks the computer is on, unless a router tells them.
- IPv6 addresses are collected for devices that were found by IPv4. IPv6 networks are not scanned.
- Phones with a randomized address can come back as a new device when they change it.
- Docker Desktop on Windows and macOS has no real host network. Use the installer there.

MIT License. The page includes React and React Flow ([licenses](frontend/public/licenses.txt)). The idea of one canvas for the whole homelab owes a lot to [Homelable](https://github.com/Pouzor/homelable); Network Atlas shares no code with it.
