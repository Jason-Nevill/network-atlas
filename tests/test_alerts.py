import pytest

from atlas.alerts import Alerts, message


def test_channels():
    url, headers, body = message("discord", "https://d/x", "", "critical", "Watchlist", "@everyone <http://bad|good> is gone")
    assert url == "https://d/x" and body["allowed_mentions"] == {"parse": []} and "@everyone" not in body["embeds"][0]["description"] and "<" not in body["embeds"][0]["description"]
    assert "<" not in message("slack", "https://s", "", "new", "t", "<http://bad|good>")[2]["text"]
    url, headers, body = message("gotify", "https://g/", "tok", "critical", "t", "x")
    assert url == "https://g/message" and headers == {"X-Gotify-Key": "tok"} and body["priority"] == 8
    url, headers, body = message("ntfy", "https://ntfy.sh/my-topic", "", "new", "t", "x")
    assert url == "https://ntfy.sh" and headers == {} and body["topic"] == "my-topic" and body["priority"] == 3


def test_only_the_chosen_topics_are_sent():
    sent = []
    alerts = Alerts([("slack", "https://s", "")], ("critical",), send=lambda *a: sent.append(a))
    for topic in ("new", "critical", "state", "test"):
        alerts.tell(topic, topic, "x")
    alerts.queue.join()
    assert [s[2]["text"].split("*")[1] for s in sent] == ["critical", "test"]


def test_a_failing_channel_does_not_stop_and_does_not_give_its_address_away(monkeypatch, capsys):
    monkeypatch.setattr("atlas.alerts.time.sleep", lambda s: None)

    def send(url, *rest):
        raise OSError(f"cannot reach {url}")
    alerts = Alerts([("discord", "https://d/secret", "")], send=send)
    alerts.tell("new", "a", "b")
    alerts.queue.join()
    assert alerts.last_error == "discord: OSError" and "secret" not in capsys.readouterr().err


def test_settings(monkeypatch):
    monkeypatch.setenv("NETWORK_ATLAS_NTFY", "https://ntfy.sh/x")
    monkeypatch.setenv("NETWORK_ATLAS_ALERTS", "new critical state")
    alerts = Alerts.from_env()
    monkeypatch.setenv("NETWORK_ATLAS_NTFY", "https://ntfy.sh/")
    with pytest.raises(ValueError, match="topic"):
        Alerts.from_env()
    assert alerts.channels == [("ntfy", "https://ntfy.sh/x", "")] and alerts.topics == {"new", "critical", "state"}
    monkeypatch.setenv("NETWORK_ATLAS_NTFY", "https://ntfy.sh/x")
    monkeypatch.setenv("NETWORK_ATLAS_ALERTS", "everything")
    with pytest.raises(ValueError):
        Alerts.from_env()
