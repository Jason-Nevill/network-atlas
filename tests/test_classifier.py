"""The waterfall: hardware address, then names, services and ports, then a category with a confidence and a reason."""
import pytest

from atlas import rules
from atlas.classifier import RANDOM_VENDOR, DeviceClassifier, Host, is_randomized, normalize_mac
from atlas.oui import LEAST, OuiDatabase, pack, parse_csv, unpack

MAKERS = {"BC:24:11": "Proxmox Server Solutions GmbH", "00:11:32": "Synology Incorporated", "24:0A:C4": "Espressif Inc.", "3C:06:30": "Apple, Inc.", "EC:71:DB": "Reolink Innovation Limited",
          "8C:16:45": "LCFC(Hefei) Electronics Technology co., ltd", "A4:4C:C8": "Dell Inc.", "00:1B:21": "Intel Corporate", "E0:D5:5E": "Hon Hai Precision Ind. Co.,Ltd.", "80:A5:89": "AzureWave Technology Inc.",
          "00:1B:A9": "Brother industries, LTD."}


@pytest.fixture
def judge():
    return DeviceClassifier(OuiDatabase(makers=MAKERS))


# ---- step 1: the hardware address

@pytest.mark.parametrize("text", ["bc:24:11:0a:0b:0c", "BC-24-11-0A-0B-0C", "bc24.110a.0b0c", "bc24110a0b0c", " bc:24:11:a:b:c ", "BC 24 11 0A 0B 0C"])
def test_every_way_to_write_an_address_becomes_one(text):
    assert normalize_mac(text) == "BC:24:11:0A:0B:0C"


@pytest.mark.parametrize("text", [None, "", "bc:24:11", "zz:24:11:0a:0b:0c", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "bc:24:11:0a:0b:0c:0d", "192.0.2.1"])
def test_what_is_no_address_of_a_device(text):
    assert normalize_mac(text) is None


@pytest.mark.parametrize("digit", "0123456789ABCDEF")
def test_exactly_2_6_a_and_e_are_random(judge, digit):
    mac = f"D{digit}:A1:19:00:00:01"
    random = digit in "26AE"
    assert is_randomized(mac) is random
    result = judge.classify(Host(mac=mac.lower()))
    assert result.is_randomized_mac is random
    assert (result.vendor == RANDOM_VENDOR) is random
    assert result.mac == mac


def test_a_random_address_is_never_looked_up():
    # Even when somebody has registered this prefix.
    judge = DeviceClassifier(OuiDatabase(makers={"DA:A1:19": "Google, Inc."}))
    assert judge.classify(Host(mac="da:a1:19:00:00:01")).vendor == "Locally Administered (Randomized MAC)"


@pytest.mark.parametrize("mac, vendor, category", [
    ("00:11:32:aa:bb:cc", "Synology Incorporated", rules.NAS), ("ec:71:db:aa:bb:cc", "Reolink Innovation Limited", rules.CAMERA),
    ("bc:24:11:aa:bb:cc", "Proxmox Server Solutions GmbH", rules.SERVER), ("00:1b:a9:aa:bb:cc", "Brother industries, LTD.", rules.PRINTER)])
def test_a_telling_maker_identifies_the_device(judge, mac, vendor, category):
    result = judge.classify(Host(mac=mac))
    assert (result.vendor, result.category, result.is_randomized_mac) == (vendor, category, False)
    assert vendor in result.reason and result.confidence >= 80


def test_an_unlisted_maker_stays_empty(judge):
    result = judge.classify(Host(mac="00:00:5e:00:53:01"))
    assert (result.vendor, result.category, result.confidence) == ("", rules.UNKNOWN, 0)


# ---- step 2: names, services and ports

@pytest.mark.parametrize("name, category, brand, system", [
    ("Annas-iPhone", rules.PHONE, "Apple", "iOS"), ("iPad-von-Ben", rules.PHONE, "Apple", "iPadOS"), ("Galaxy-S24", rules.PHONE, "Samsung", "Android"), ("Pixel-8-Pro", rules.PHONE, "Google", "Android"),
    ("MacBook-Pro", rules.COMPUTER, "Apple", "macOS"), ("DESKTOP-4F7K2QX", rules.COMPUTER, "", "Windows"), ("Ring-a1b2c3", rules.CAMERA, "Ring", ""), ("ESP_3A2B1C", rules.IOT, "Espressif", ""),
    ("tasmota-kitchen", rules.IOT, "", "Tasmota"), ("proxmox", rules.SERVER, "", ""), ("truenas", rules.NAS, "iXsystems", "TrueNAS"), ("homeassistant", rules.IOT, "", "Home Assistant"),
    ("roborock-vacuum-a15", rules.IOT, "", ""), ("Chromecast-Ultra", rules.MEDIA, "Google", ""), ("Apple-TV", rules.MEDIA, "Apple", "tvOS"), ("BRW30055CABCDEF", rules.PRINTER, "Brother", "")])
def test_the_name_decides_behind_a_random_address(judge, name, category, brand, system):
    result = judge.classify(Host(mac="da:a1:19:00:00:01", names={"dhcp": name}))
    assert (result.category, result.brand, result.os) == (category, brand, system)
    assert result.vendor == RANDOM_VENDOR and result.confidence >= 70
    assert result.reason.startswith("Randomized MAC detected; identified as ") and name in result.reason


@pytest.mark.parametrize("mac", ["24:0a:c4:00:00:01", "e0:d5:5e:00:00:01", "00:1b:21:00:00:01", "80:a5:89:00:00:01"])
def test_makers_of_parts_say_nothing_so_the_name_decides(judge, mac):
    alone = judge.classify(Host(mac=mac))
    assert alone.category == rules.UNKNOWN and alone.vendor and not any(e["step"] == "vendor" for e in alone.evidence)
    named = judge.classify(Host(mac=mac, names={"mdns": "Living-Room-Roku"}))
    assert named.category == rules.MEDIA and "makes parts for many devices" in named.reason


@pytest.mark.parametrize("name", ["camille", "caprice", "esperanza", "dnsmith", "mapple", "switzerland", "nasty", "apollo", "ringo"])
def test_parts_of_words_do_not_count(judge, name):
    assert judge.classify(Host(names={"dhcp": name})).category == rules.UNKNOWN


@pytest.mark.parametrize("service, category", [
    ("_airplay._tcp", rules.MEDIA), ("_googlecast._tcp", rules.MEDIA), ("_ipp._tcp", rules.PRINTER), ("_smb._tcp", rules.COMPUTER), ("_hap._tcp", rules.IOT), ("_esphomelib._tcp", rules.IOT), ("InternetGatewayDevice", rules.ROUTER)])
def test_announced_services(judge, service, category):
    result = judge.classify(Host(mac="da:a1:19:00:00:01", services=(service,)))
    assert result.category == category and service in result.reason


@pytest.mark.parametrize("port, category, kind", [(9100, rules.PRINTER, "printer"), (554, rules.CAMERA, "camera"), (8006, rules.SERVER, "hypervisor"), (32400, rules.MEDIA, "tv"), (8123, rules.IOT, "home")])
def test_ports(judge, port, category, kind):
    result = judge.classify(Host(ports={port: ""}))
    assert (result.category, result.kind) == (category, kind) and str(port) in result.reason


def test_port_9100_on_a_linux_server_is_no_printer(judge):
    assert judge.classify(Host(ports={22: "ssh", 9100: ""})).category == rules.SERVER
    assert judge.classify(Host(ports={9100: "", 631: "ipp"})).category == rules.PRINTER


def test_model_and_brand_from_upnp(judge):
    result = judge.classify(Host(mac="da:a1:19:00:00:01", facts={"brand": "Roku", "model": "Roku Ultra"}, services=("dial",)))
    assert (result.category, result.brand, result.model) == (rules.MEDIA, "Roku", "Roku Ultra")


# ---- step 3: confidence and reason

def test_the_example_from_the_specification(judge):
    result = judge.classify(Host(mac="da:a1:19:00:00:01", names={"mdns": "Annas-iPhone"}, services=("_companion-link._tcp",)))
    assert (result.category, result.brand, result.model) == (rules.PHONE, "Apple", "iPhone")
    assert result.reason == 'Randomized MAC detected; identified as Apple iPhone via mDNS name "Annas-iPhone" and mDNS _companion-link._tcp'
    assert result.confidence >= 95


def test_agreement_raises_and_contradiction_lowers_the_confidence(judge):
    one = judge.classify(Host(names={"dhcp": "porch-cam"})).confidence
    both = judge.classify(Host(names={"dhcp": "porch-cam"}, ports={554: ""})).confidence
    against = judge.classify(Host(names={"dhcp": "porch-cam"}, ports={8006: ""}))
    assert one < both <= 98 and against.confidence < 92 and "speaks against it" in against.reason


@pytest.mark.parametrize("name", ["home-router", "dd-wrt-repeater"])
def test_many_common_hints_do_not_outvote_a_clear_name(judge, name):
    got = judge.classify(Host(names={"dns": name}, ports={22: "", 53: "", 80: "", 443: "", 8443: ""}, os="Linux 2.6.32"))
    assert got.category == rules.ROUTER and got.confidence >= 65


def test_a_video_recorder_in_a_virtual_machine_is_no_camera(judge):
    got = judge.classify(Host(names={"guest": "frigate"}, ports={22: "", 8554: ""}, os="Linux 2.6.32", guest="vm"))
    assert got.category == rules.SERVER


def test_an_open_web_page_alone_is_no_knowledge(judge):
    result = judge.classify(Host(ports={80: "http"}))
    assert (result.category, result.kind) == (rules.UNKNOWN, "generic") and result.confidence < 15


def test_the_user_has_the_last_word(judge):
    result = judge.classify(Host(mac="00:11:32:aa:bb:cc", kind="camera"))
    assert (result.category, result.kind, result.confidence, result.reason) == (rules.CAMERA, "camera", 100, "Set by you")


def test_gateway_and_guests(judge):
    assert judge.classify(Host(gateway=True, ports={53: "", 443: ""})).category == rules.ROUTER
    assert judge.classify(Host(gateway=True, names={"dns": "pfsense"})).kind == "firewall"
    assert judge.classify(Host(mac="bc:24:11:00:00:01", guest="container", names={"guest": "grafana"})).kind == "monitor"
    assert judge.classify(Host(mac="02:42:ac:11:00:02", guest="container")).kind == "container"


def test_text_from_devices_is_only_text(judge):
    result = judge.classify(Host(names={"mdns": "<script>iphone</script>"}, facts={"model": "x" * 500}))
    assert len(result.model) <= 60 and result.category == rules.PHONE


def test_every_rule_points_to_a_known_kind():
    kinds = [r[1] for r in rules.NAMES + rules.SYSTEMS + rules.VENDORS] + [v[0] for v in (*rules.SERVICES.values(), *rules.PORTS.values())]
    assert set(kinds) <= set(rules.KIND_CATEGORY)
    assert set(rules.KIND_CATEGORY.values()) == set(rules.CATEGORIES) and set(rules.CATEGORY_KIND) == set(rules.CATEGORIES)


# ---- the list of makers

def test_the_bundled_list_works_without_internet():
    makers = OuiDatabase()
    assert len(makers.makers) > LEAST and makers.lookup("BC:24:11:00:00:01").startswith("Proxmox")


def test_a_broken_download_keeps_the_old_list(tmp_path):
    makers = OuiDatabase(tmp_path / "oui.gz", makers=MAKERS)
    assert makers.refresh(lambda: "<html>try later</html>") == 0 and makers.lookup("00:11:32:00:00:01") == "Synology Incorporated"


def test_a_good_download_is_cached(tmp_path):
    cache = tmp_path / "oui.gz"
    makers = OuiDatabase(cache)
    assert makers.stale()
    lines = "Registry,Assignment,Organization Name,Organization Address\n" + "".join(f'MA-L,{n:06X},"Maker {n}, Inc.",Somewhere\n' for n in range(LEAST + 5))
    assert makers.refresh(lambda: lines) == LEAST + 5 and not makers.stale()
    assert OuiDatabase(cache).lookup("00:00:07:00:00:00") == "Maker 7, Inc."
    assert unpack(pack(parse_csv(lines)))["000001"] == "Maker 1, Inc."
