"""Messages to Discord, Slack, Gotify, ntfy or any webhook."""
import json
import queue
import sys
import threading
import time
import urllib.parse
import urllib.request

from .config import TOPICS, env, words


def plain(text):
    """Names come from devices. They must not mention people or hide links in a chat."""
    return text.replace("@", "@\u200b").replace("<", "\u2039").replace(">", "\u203a")


def message(kind, url, token, topic, title, text):
    """(address, headers, body) for one channel."""
    urgent = topic == "critical"
    if kind == "discord":
        return url, {}, {"username": "Network Atlas", "allowed_mentions": {"parse": []}, "embeds": [{"title": title[:250], "description": plain(text)[:3900], "color": 0xFF5370 if urgent else 0x00D4FF}]}
    if kind == "slack":
        return url, {}, {"text": f"*{plain(title)}*\n{plain(text)}"[:3900]}
    if kind == "gotify":
        return url.rstrip("/") + "/message", {"X-Gotify-Key": token}, {"title": f"Network Atlas: {title}", "message": text[:3900], "priority": 8 if urgent else 4}
    if kind == "ntfy":  # as JSON to the server, the topic is the last part of the address
        server, _, name = url.rstrip("/").rpartition("/")
        return server, {"Authorization": f"Bearer {token}"} if token else {}, {"topic": name, "title": f"Network Atlas: {title}", "message": text[:3900], "priority": 5 if urgent else 3, "tags": ["rotating_light" if urgent else "satellite"]}
    return url, {}, {"content": plain(f"Network Atlas: {title}\n{text}")[:1900], "text": plain(f"Network Atlas: {title}\n{text}")[:1900], "topic": topic}  # Discord reads 'content', Slack and Mattermost read 'text'


class Alerts:
    def __init__(self, channels, topics=("new", "critical"), send=None):
        self.channels, self.topics = channels, set(topics)
        self.send = send or self.post
        self.queue = queue.Queue(200)
        self.last_error = ""
        if channels:
            threading.Thread(target=self.work, daemon=True, name="alerts").start()

    @classmethod
    def from_env(cls):
        channels = [(kind, env(name), env(f"{name}_TOKEN")) for kind, name in (("discord", "DISCORD"), ("slack", "SLACK"), ("gotify", "GOTIFY"), ("ntfy", "NTFY"), ("webhook", "WEBHOOK")) if env(name)]
        for kind, url, _ in channels:
            if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
                raise ValueError(f"the address for {kind} must start with https:// or http://")
            if kind == "ntfy" and not urllib.parse.urlsplit(url).path.strip("/"):
                raise ValueError("the address for ntfy must end with your topic, for example https://ntfy.sh/my-topic")
        topics = words(env("ALERTS", "new,critical"))
        if set(topics) - set(TOPICS):
            raise ValueError(f"{'NETWORK_ATLAS_ALERTS'} knows {', '.join(TOPICS)}")
        return cls(channels, topics)

    def tell(self, topic, title, text):
        """Never waits and never fails: a chat that is down must not stop the watch."""
        if self.channels and (topic in self.topics or topic == "test"):
            try:
                self.queue.put_nowait((topic, title, text))
            except queue.Full:
                pass

    @staticmethod
    def post(url, headers, body):
        request = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", "User-Agent": "NetworkAtlas/2", **headers})
        urllib.request.urlopen(request, timeout=10).close()

    def work(self):
        while True:
            topic, title, text = self.queue.get()
            for kind, url, token in self.channels:
                for pause in (2, 10, None):
                    try:
                        self.send(*message(kind, url, token, topic, title, text))
                        self.last_error = ""
                        break
                    except Exception as error:  # noqa: BLE001 - the address is a secret, so only the kind of error is shown
                        self.last_error = f"{kind}: {type(error).__name__}"
                        if pause is None:
                            print(f"a message could not be sent ({self.last_error})", file=sys.stderr)
                        else:
                            time.sleep(pause)
            self.queue.task_done()
