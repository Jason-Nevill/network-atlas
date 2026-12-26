"""Read-only requests to the APIs of routers, controllers and hypervisors."""
import http.cookiejar
import json
import ssl
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):  # a redirect could carry the credentials to another computer
        return None


class Api:
    def __init__(self, url, headers=None, ca=None, insecure=False):
        self.url = url.rstrip("/")
        if urllib.parse.urlsplit(self.url).scheme != "https":
            raise ValueError("the address must start with https://, because a password or key is sent to it")
        context = ssl.create_default_context(cafile=ca or None)
        if insecure:
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        self.headers = {"Accept": "application/json", **(headers or {})}
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect())

    def get(self, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.url + path, data=data, headers={**self.headers, **({"Content-Type": "application/json"} if data else {})})
        with self.opener.open(request, timeout=15) as reply:
            return json.loads(reply.read(32 << 20))
