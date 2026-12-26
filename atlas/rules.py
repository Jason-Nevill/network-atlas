"""What names, services, ports and makers say about a device. Only tables: the logic is in classifier.py.

Every rule carries a weight from 0 to 1: how sure one is of the category when this is all that is known.
"""
import re

ROUTER, SWITCH, AP, SERVER, NAS, COMPUTER, PHONE, MEDIA, CAMERA, IOT, PRINTER, UNKNOWN = CATEGORIES = (
    "Router/Firewall", "Switch", "Access Point", "Server/Hypervisor", "NAS", "Desktop/Laptop", "Smartphone/Tablet", "Smart TV/Media", "IP Camera",
    "IoT/Smart Home", "Printer", "Unknown")

# The drawing for a device is finer than its category. Each belongs to exactly one category, so a correction by hand sets both.
KIND_CATEGORY = {
    "firewall": ROUTER, "router": ROUTER, "switch": SWITCH, "ap": AP, "hypervisor": SERVER, "vm": SERVER, "container": SERVER, "server": SERVER, "gpu": SERVER, "nas": NAS,
    "backup": SERVER, "database": SERVER, "vault": SERVER, "dns": SERVER, "monitor": SERVER, "camera": CAMERA, "iot": IOT, "printer": PRINTER, "tv": MEDIA, "phone": PHONE,
    "workstation": COMPUTER, "web": SERVER, "chat": SERVER, "automation": SERVER, "security": SERVER, "dev": SERVER, "certificate": SERVER, "home": IOT, "generic": UNKNOWN,
}
CATEGORY_KIND = {ROUTER: "router", SWITCH: "switch", AP: "ap", SERVER: "server", NAS: "nas", COMPUTER: "workstation", PHONE: "phone", MEDIA: "tv", CAMERA: "camera", IOT: "iot",
                 PRINTER: "printer", UNKNOWN: "generic"}


def _name(pattern, kind, weight, brand="", model="", os=""):
    return re.compile(pattern, re.I), kind, weight, brand, model, os


# B and E: start and end of a word. A digit or a separator may follow, a letter may not, so "cam" does not match "camille".
B, E = r"(?<![a-z])", r"(?![a-z])"

# Names that devices give themselves. First match wins, so the precise ones stand above the general ones.
NAMES = (
    _name(r"apple[-_ ]?tv", "tv", .92, "Apple", "Apple TV", "tvOS"), _name(r"home[-_ ]?pod", "tv", .92, "Apple", "HomePod", "audioOS"),
    _name(r"iphone", "phone", .93, "Apple", "iPhone", "iOS"), _name(r"ipad", "phone", .93, "Apple", "iPad", "iPadOS"),
    _name(r"mac[-_ ]?book", "workstation", .93, "Apple", "MacBook", "macOS"), _name(r"i-?mac" + E + r"|mac[-_ ]?(mini|studio|pro)" + E, "workstation", .9, "Apple", "Mac", "macOS"),
    _name(r"apple[-_ ]?watch", "phone", .9, "Apple", "Apple Watch", "watchOS"),
    _name(r"galaxy[-_ ]?tab", "phone", .92, "Samsung", "Galaxy Tab", "Android"), _name(r"galaxy[-_ ]?(s|a|z|note|m|xcover)[-_ ]?(fold|flip|\d)|galaxy", "phone", .92, "Samsung", "Galaxy", "Android"),
    _name(B + r"sm-[a-z]\d{3}", "phone", .88, "Samsung", "Galaxy", "Android"), _name(B + r"pixel([-_ ]?(\d|fold|tablet|pro))?" + E, "phone", .88, "Google", "Pixel", "Android"),
    _name(B + r"(oneplus|redmi|poco|huawei-p\d|moto-?[ge])", "phone", .85, "", "", "Android"), _name(r"android[-_][0-9a-f]{8,}|" + B + r"android" + E, "phone", .8, "", "", "Android"),
    _name(B + r"(phone|smartphone|tablet)" + E, "phone", .7),
    _name(r"chromecast", "tv", .93, "Google", "Chromecast"), _name(r"google[-_ ]?(home|nest)|nest[-_ ]?(hub|mini|audio)", "iot", .88, "Google", "Nest"),
    _name(r"fire[-_ ]?tv|aft[a-z]{1,3}" + E, "tv", .88, "Amazon", "Fire TV", "Fire OS"), _name(B + r"(echo|alexa)" + E, "iot", .82, "Amazon", "Echo"),
    _name(B + r"roku", "tv", .92, "Roku", "Roku", "Roku OS"), _name(r"bravia", "tv", .92, "Sony", "Bravia", "Android TV"), _name(r"lg[-_ ]?webos|webos[-_ ]?tv", "tv", .92, "LG", "webOS TV", "webOS"),
    _name(r"nvidia[-_ ]?shield|shield[-_ ]?tv", "tv", .9, "NVIDIA", "Shield TV", "Android TV"), _name(r"sonos", "tv", .92, "Sonos", "Sonos"),
    _name(r"playstation|" + B + r"ps[45]" + E, "tv", .9, "Sony", "PlayStation"), _name(r"xbox", "tv", .9, "Microsoft", "Xbox"), _name(r"nintendo", "tv", .88, "Nintendo", "Switch"),
    _name(B + r"(tv|smarttv|samsungtv)" + E, "tv", .75), _name(B + r"(kodi|plex|jellyfin|emby)" + E, "tv", .6),
    _name(B + r"ring[-_]", "camera", .85, "Ring", "Ring"), _name(B + r"(reolink|hikvision|dahua|amcrest|wyzecam|eufycam|arlo)", "camera", .92),
    _name(B + r"(frigate|nvr)" + E, "camera", .75), _name(B + r"(ip)?cam(era)?" + E, "camera", .8),
    _name(B + r"esp[-_]?(32|8266|home|[0-9a-f]{6})?" + E, "iot", .85, "Espressif", "ESP"), _name(r"tasmota", "iot", .93, "", "Tasmota", "Tasmota"),
    _name(r"shelly", "iot", .93, "Shelly", "Shelly"), _name(r"sonoff", "iot", .92, "Sonoff", "Sonoff"), _name(B + r"(tuya|wled|zigbee2mqtt|zwave)", "iot", .9),
    _name(r"philips[-_ ]?hue|" + B + r"hue([-_ ]?bridge)?" + E, "iot", .88, "Philips", "Hue"), _name(r"roborock|roomba|dreame[-_ ]?vacuum", "iot", .92, "", "Robot vacuum"),
    _name(r"(eco|nest)?thermostat|ecobee", "iot", .85), _name(B + r"(plug|bulb|sensor|doorlock|hygrometer|iot)" + E, "iot", .7), _name(r"home[-_ ]?assistant|" + B + r"(haos|hassio|openhab)" + E, "home", .92, "", "Home Assistant", "Home Assistant"),
    _name(r"laserjet|officejet|deskjet|envy[-_ ]?\d{4}|" + B + r"hp[0-9a-f]{6}" + E, "printer", .92, "HP", "Printer"), _name(r"^brw?[n]?[0-9a-f]{12}$|brother", "printer", .9, "Brother", "Printer"),
    _name(r"epson", "printer", .88, "Epson", "Printer"), _name(B + r"canon", "printer", .82, "Canon", "Printer"), _name(B + r"printer" + E, "printer", .85),
    _name(r"desktop-[a-z0-9]{6,}", "workstation", .92, "", "Windows PC", "Windows"), _name(r"laptop-[a-z0-9]{6,}", "workstation", .92, "", "Windows laptop", "Windows"),
    # Services and roles that people put into the names of their servers.
    _name(B + r"(pbs|backup|backups|veeam|borg)" + E, "backup", .75), _name(r"proxmox|" + B + r"(pve|esxi|vcenter|xcp|hyperv)" + E, "hypervisor", .92),
    _name(r"true[-_ ]?nas", "nas", .94, "iXsystems", "TrueNAS", "TrueNAS"), _name(r"synology|disk[-_ ]?station", "nas", .94, "Synology", "DiskStation", "DSM"), _name(r"qnap", "nas", .93, "QNAP", "QNAP", "QTS"),
    _name(B + r"(nas|unraid|openmediavault|omv)" + E, "nas", .88), _name(r"pf[-_ ]?sense|opn[-_ ]?sense", "firewall", .95, "", "", "FreeBSD"), _name(B + r"(firewall|fw|fortigate|sophos)" + E, "firewall", .88),
    _name(B + r"(openwrt|dd-?wrt|mikrotik|routeros|fritz[-_ ]?box|asuswrt|edgerouter)" + E, "router", .9), _name(B + r"(router|gateway|gw|rt-a[cx]\d+[a-z]?)" + E, "router", .82),
    _name(B + r"(ap|wap|accesspoint|unifi[-_ ]?ap|uap|u6|u7)" + E, "ap", .8), _name(B + r"(switch|usw|gs\d{3}[a-z]*|sg\d{3})" + E, "switch", .82),
    _name(B + r"(wazuh|crowdsec|suricata|greenbone|openvas|siem|ids)" + E, "security", .85), _name(B + r"(ca|pki|step-ca|certificates)" + E, "certificate", .7),
    _name(B + r"(vault|vaultwarden|bitwarden|openbao)" + E, "vault", .85), _name(B + r"(dns|pi-?hole|adguard|unbound|technitium|resolver)" + E, "dns", .85),
    _name(B + r"(grafana|prometheus|zabbix|uptime-?kuma|kuma|librenms|netdata|monitor|monitoring)" + E, "monitor", .8), _name(B + r"(postgres|postgresql|mysql|mariadb|mongo|mongodb|redis|influxdb|db|database)" + E, "database", .82),
    _name(B + r"(ollama|gpu|llm|comfyui)" + E, "gpu", .82), _name(B + r"(n8n|nodered|node-red|ansible|jenkins|automation)" + E, "automation", .82), _name(B + r"(mattermost|matrix|rocketchat|mail|smtp)" + E, "chat", .8),
    _name(B + r"(git|gitea|gitlab|dev|bastion|jumpbox|jumphost)" + E, "dev", .75), _name(B + r"(web|www|nginx|caddy|traefik|proxy|website|wordpress|nextcloud)" + E, "web", .72),
    _name(B + r"(docker|k3s|k8s|kube|node|server|srv|ubuntu|debian|raspberrypi)" + E, "server", .65), _name(B + r"(pc|laptop|desktop|workstation|thinkpad|surface)" + E, "workstation", .8),
)

# Services that devices announce by mDNS/Bonjour, or their UPnP device type.
SERVICES = {
    "_companion-link._tcp": ("phone", .55, "Apple"), "_apple-mobdev2._tcp": ("phone", .85, "Apple"), "_airplay._tcp": ("tv", .6, ""), "_raop._tcp": ("tv", .5, ""),
    "_googlecast._tcp": ("tv", .85, "Google"), "_androidtvremote2._tcp": ("tv", .9, ""), "_amzn-wplay._tcp": ("tv", .8, "Amazon"), "_spotify-connect._tcp": ("tv", .45, ""), "_sonos._tcp": ("tv", .92, "Sonos"),
    "_roku-rcp._tcp": ("tv", .9, "Roku"), "_ipp._tcp": ("printer", .88, ""), "_ipps._tcp": ("printer", .88, ""), "_printer._tcp": ("printer", .85, ""), "_pdl-datastream._tcp": ("printer", .9, ""),
    "_scanner._tcp": ("printer", .75, ""), "_uscan._tcp": ("printer", .75, ""), "_smb._tcp": ("workstation", .35, ""), "_afpovertcp._tcp": ("nas", .5, ""), "_adisk._tcp": ("nas", .75, ""), "_nfs._tcp": ("nas", .6, ""),
    "_hap._tcp": ("iot", .8, ""), "_hap._udp": ("iot", .8, ""), "_matter._tcp": ("iot", .85, ""), "_matterc._udp": ("iot", .85, ""), "_meshcop._udp": ("iot", .7, ""), "_esphomelib._tcp": ("iot", .95, "Espressif"),
    "_shelly._tcp": ("iot", .95, "Shelly"), "_hue._tcp": ("iot", .93, "Philips"), "_miio._udp": ("iot", .9, "Xiaomi"), "_mqtt._tcp": ("iot", .5, ""), "_home-assistant._tcp": ("home", .95, ""),
    "_axis-video._tcp": ("camera", .93, "Axis"), "_rtsp._tcp": ("camera", .7, ""), "_workstation._tcp": ("workstation", .4, ""), "_rfb._tcp": ("workstation", .5, ""), "_rdp._tcp": ("workstation", .7, ""),
    "_sftp-ssh._tcp": ("server", .25, ""), "_ssh._tcp": ("server", .3, ""),
    "InternetGatewayDevice": ("router", .85, ""), "WLANAccessPointDevice": ("ap", .85, ""), "MediaRenderer": ("tv", .7, ""), "MediaServer": ("nas", .4, ""), "dial": ("tv", .75, ""), "Printer": ("printer", .85, ""),
    "Basic": ("iot", .1, ""), "hue-bridgeid": ("iot", .92, "Philips"), "ZonePlayer": ("tv", .92, "Sonos"),
}

# Open TCP ports. 9100 is both the raw printer port and the usual port of the Prometheus node exporter; classifier.py decides.
PORTS = {
    9100: ("printer", .8, "raw printing"), 515: ("printer", .7, "LPD printing"), 631: ("printer", .55, "IPP printing"), 554: ("camera", .8, "RTSP video"), 8554: ("camera", .6, "RTSP video"),
    37777: ("camera", .85, "Dahua"), 8006: ("hypervisor", .92, "Proxmox VE"), 8007: ("backup", .92, "Proxmox Backup Server"), 902: ("hypervisor", .75, "VMware ESXi"), 32400: ("tv", .8, "Plex"),
    8096: ("tv", .65, "Jellyfin"), 8123: ("home", .92, "Home Assistant"), 8009: ("tv", .55, "Google Cast"), 7000: ("tv", .3, "AirPlay"), 62078: ("phone", .85, "Apple device sync"), 1883: ("iot", .4, "MQTT"),
    6053: ("iot", .85, "ESPHome"), 6668: ("iot", .75, "Tuya"), 3389: ("workstation", .7, "Remote Desktop"), 5900: ("workstation", .4, "VNC"), 2049: ("nas", .5, "NFS"), 548: ("nas", .5, "AFP"),
    445: ("workstation", .25, "Windows file sharing"), 5432: ("database", .7, "PostgreSQL"), 3306: ("database", .7, "MySQL"), 6379: ("database", .6, "Redis"), 27017: ("database", .7, "MongoDB"),
    8200: ("vault", .6, "Vault"), 11434: ("gpu", .8, "Ollama"), 9090: ("monitor", .5, "Prometheus"), 10050: ("server", .5, "Zabbix agent"), 53: ("dns", .4, "DNS"), 22: ("server", .3, "SSH"), 25: ("chat", .4, "SMTP"),
    8291: ("router", .85, "MikroTik Winbox"), 80: ("server", .1, "web page"), 443: ("server", .12, "web page"), 8080: ("server", .12, "web page"), 8443: ("server", .15, "web page"),
}

# What an operating system says. Text from nmap, DHCP, SNMP and service banners.
SYSTEMS = (
    _name(r"pfsense|opnsense|fortios|sonicos", "firewall", .9), _name(r"routeros|openwrt|dd-wrt|asuswrt|edgeos|junos|fritz!os", "router", .85), _name(r"cisco ios|ios-xe|nx-os|arubaos-s|procurve|switchos", "switch", .7),
    _name(r"proxmox|vmware esxi", "hypervisor", .85), _name(r"synology|dsm \d|qts|truenas|freenas", "nas", .85),
    _name(r"apple ios|iphone os|ipados|(?<!cisco )" + B + r"ios \d", "phone", .75, "Apple", "", "iOS"), _name(r"tvos", "tv", .85, "Apple", "", "tvOS"), _name(r"mac ?os", "workstation", .65, "Apple", "", "macOS"),
    _name(r"android[ -]?tv", "tv", .85), _name(r"android", "phone", .65, "", "", "Android"), _name(r"windows server", "server", .75, "", "", "Windows Server"), _name(r"msft|windows", "workstation", .6, "", "", "Windows"),
    _name(r"lwip|freertos|esp-idf", "iot", .7), _name(r"jetdirect|printer", "printer", .8), _name(r"linux", "server", .2, "", "", "Linux"), _name(r"freebsd", "server", .2, "", "", "FreeBSD"),
)

# Makers that say what a device is. A tuple: pattern, kind, weight, brand.
VENDORS = tuple((re.compile(p, re.I), k, w, b) for p, k, w, b in (
    (r"synology", "nas", .9, "Synology"), (r"^qnap", "nas", .9, "QNAP"), (r"proxmox server", "vm", .85, "Proxmox guest"), (r"^vmware|pcs systemtechnik|xensource|parallels", "vm", .8, "Virtual machine"),
    (r"ubiquiti", "ap", .45, "Ubiquiti"), (r"routerboard|mikrotik", "router", .75, "MikroTik"), (r"netgate|adi engineering", "firewall", .85, "Netgate"), (r"deciso", "firewall", .85, "Deciso"), (r"fortinet|sonicwall|sophos|watchguard", "firewall", .85, ""),
    (r"^avm ", "router", .8, "AVM"), (r"^eero", "ap", .85, "eero"), (r"^gl technologies", "router", .7, "GL.iNet"), (r"ruckus|aruba", "ap", .6, ""), (r"arista|juniper|brocade", "switch", .6, ""), (r"^cisco", "switch", .4, "Cisco"), (r"^netgear", "router", .4, "Netgear"),
    (r"asustek", "workstation", .2, "ASUS"), (r"tp-link", "iot", .25, "TP-Link"), (r"hikvision|dahua|reolink|amcrest|axis communications|wyze|hanwha", "camera", .88, ""), (r"^ring ", "camera", .85, "Ring"),
    (r"roku", "tv", .88, "Roku"), (r"sonos", "tv", .92, "Sonos"), (r"vizio|tcl |hisense|lg electronics", "tv", .5, ""), (r"sony (interactive|computer)", "tv", .85, "Sony"), (r"nintendo", "tv", .85, "Nintendo"),
    (r"signify|philips lighting", "iot", .9, "Philips Hue"), (r"shelly|allterco", "iot", .92, "Shelly"), (r"sonoff|itead|tuya|ecobee|irobot|roborock|dreame|lutron|leviton|nest labs|belkin|lifx|bond ", "iot", .85, ""),
    (r"brother industries|seiko epson|canon |lexmark|kyocera|xerox|ricoh", "printer", .8, ""), (r"amazon tech", "iot", .5, "Amazon"), (r"^google", "iot", .35, "Google"), (r"raspberry pi", "server", .45, "Raspberry Pi"),
    (r"super micro", "server", .75, "Supermicro"), (r"hewlett packard enterprise", "server", .6, "HPE"), (r"dell", "workstation", .3, "Dell"), (r"lenovo|micro-star|gigabyte|framework computer", "workstation", .4, ""),
    (r"^(hp inc|hewlett packard)", "workstation", .3, "HP"), (r"^apple", "phone", .3, "Apple"), (r"samsung electronics", "phone", .35, "Samsung"), (r"oneplus|guangdong oppo|vivo mobile|motorola mobility|xiaomi comm", "phone", .6, ""),
    (r"yamaha|denon|onkyo|bose|harman", "tv", .75, ""),
))
# Makers of chips and boards that sit in anything. Their name says nothing about the device, so it is identified by what it says itself.
GENERIC_VENDORS = re.compile(r"espressif|hon hai|foxconn|^intel|azurewave|realtek|liteon|lite-on|murata|texas instruments|qualcomm|mediatek|broadcom|silicon lab|quectel|wistron|pegatron|compal|quanta|universal global|"
                             r"cloud network|chongqing fugui|ampak|shenzhen|gaoshengda|ieee registration|^private$|bouffalo|beken|telink|u-blox|asix|tp-link|asustek", re.I)
