# Network Atlas

**Version 1.** Try the demo at [htx-tek.com/network-atlas](https://htx-tek.com/network-atlas).

Finds the devices on your network, draws them as a flowchart and keeps watching them. One Python file, no packages to install, no cloud, no account.

![A network drawn by Network Atlas](docs/screenshot.png)

## Look around first

```sh
python3 network_atlas.py demo        # Windows: py network_atlas.py demo
```

Open http://127.0.0.1:8095. The demo shows made-up devices and scans nothing.

## Use it

```sh
python3 network_atlas.py serve
```

It finds the networks this computer is on, scans them, draws the map and checks every device once a minute. To keep it running after a restart:

- **Linux:** `sudo sh install.sh` (a systemd service with its own user)
- **Windows:** `powershell -ExecutionPolicy Bypass -File install.ps1` in a window opened as administrator (a scheduled task)

Needs Python 3.9 or newer. Scan only networks that you own or are allowed to scan.

## What you get

- **A drawing for each kind of device:** 29 of them, from firewall and switch to camera, database and AI server. Lights blink when the device answers and turn red when it does not.
- **Networks as areas**, with the way to the internet on top. Virtual machines and containers stand inside their host.
- **Watching:** ping and every open port that was found. A device is down after three missed checks. One that answers, but not on a known port, is a warning.
- **Details on click:** open ports with links, answer time and reachability, what happened and when.
- **Corrections:** change name, kind and host in the page. Your changes win over later scans. The ✕ beside a port stops watching a service that you removed.
- **Messages** about new, silent and returning devices to Discord, Slack or Mattermost.
- **Export:** picture, one-file snapshot (`python3 network_atlas.py snapshot map.html`), and a file for the [Vector Visualizer](https://htx-tek.com/cyber/vector-visualizer).

If nothing at all answers, Network Atlas says that it has lost its own network instead of reporting every device.

## Settings

`python3 network_atlas.py serve --help` lists all options. The most useful:

| Option | Meaning |
|---|---|
| `--network 192.0.2.0/24` | Range to scan, can be repeated. Private ranges only, up to a /20 |
| `--listen 0.0.0.0` | Show the map to your whole network. It is then read-only |
| `--allow-changes` | Together with `--listen`: everyone who can open the page may change it |
| `--host-name map.lan` | The page is opened under this name |
| `--allow-frame http://homeassistant.local:8123` | This page may embed the map |
| `--names names.txt` | Your own names, one `address name` on each line, like `/etc/hosts` |

These come from the environment, because they are secret:

| Variable | Meaning |
|---|---|
| `NETWORK_ATLAS_WEBHOOK` | Address for messages |
| `NETWORK_ATLAS_PVE_URL`, `NETWORK_ATLAS_PVE_TOKEN` | Proxmox, to place guests in their host. More: `NETWORK_ATLAS_PVE_2_URL` and so on. Use a token with the role `PVEAuditor`, which may only read |
| `NETWORK_ATLAS_PVE_CA` | Certificate file of your Proxmox. `NETWORK_ATLAS_PVE_INSECURE=1` skips the check |

## In Home Assistant

1. Start Network Atlas with `--listen 0.0.0.0 --allow-frame http://homeassistant.local:8123` (the address in your browser when you use Home Assistant).
2. In Home Assistant: **Settings → Dashboards → Add dashboard → Webpage**, and enter `http://ADDRESS-OF-THE-ATLAS:8095`.

If you open Home Assistant over https, Network Atlas needs https too, for example behind a reverse proxy: browsers do not show an http page inside an https page.

## Limits

- It learns from outside: a scan sees what answers, not cables. Which switch port a device is on is not shown.
- Hardware addresses are visible only in the network this computer is on. Elsewhere a device that changes its address counts as a new one.
- IPv4 only.
- There is no login. By default only the computer it runs on can open it.

The idea of one canvas for the whole homelab owes a lot to [Homelable](https://github.com/Pouzor/homelable). Network Atlas shares no code with it.
