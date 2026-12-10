"""Small client for the loopback-only 3X-UI API."""

import http.cookiejar
import json
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser


class PanelError(RuntimeError):
    pass


class LoginToken(HTMLParser):
    value = None

    def handle_starttag(self, tag, attributes):
        fields = dict(attributes)
        if tag == "meta" and fields.get("name") == "csrf-token":
            self.value = fields.get("content")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Panel:
    def __init__(self, config):
        self.base = config["panel_url"].rstrip("/") + "/"
        url = urllib.parse.urlsplit(self.base)
        if url.scheme != "http" or url.hostname != "127.0.0.1" or url.port != 29053:
            raise PanelError("Панель 3X-UI должна слушать локальный порт 29053.")
        self.credentials = {"username": config["panel_username"], "password": config["panel_password"]}
        self.csrf = None
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

    def request(self, endpoint, method="GET", payload=None, form=False, raw=False):
        headers = {"X-Requested-With": "XMLHttpRequest"}
        if self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        body = None
        if payload is not None:
            body = urllib.parse.urlencode(payload).encode() if form else json.dumps(payload).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
        request = urllib.request.Request(self.base + endpoint, data=body, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=35) as response:
                content = response.read(16 * 1024 * 1024)
        except OSError as error:
            status = getattr(error, "code", "без ответа")
            raise PanelError(f"3X-UI недоступна при запросе {endpoint} ({status}).") from None
        if raw:
            return content
        try:
            data = json.loads(content)
        except (ValueError, UnicodeError):
            raise PanelError(f"3X-UI вернула неизвестный ответ при запросе {endpoint}.") from None
        if not isinstance(data, dict) or data.get("success") is not True:
            raise PanelError(f"Панель не приняла операцию {endpoint}.")
        return data.get("obj")

    def login(self):
        parser = LoginToken()
        parser.feed(self.request("", raw=True).decode("utf-8", errors="replace"))
        if not parser.value:
            raise PanelError("На странице 3X-UI отсутствует токен входа.")
        self.csrf = parser.value
        self.request("login", "POST", self.credentials)
        self.csrf = self.request("csrf-token")
        if not isinstance(self.csrf, str) or not self.csrf:
            raise PanelError("Панель не подтвердила сессию.")

    def api(self, endpoint, method="GET", payload=None, form=False):
        return self.request("panel/api/" + endpoint, method, payload, form)

    def template(self):
        obj = self.api("xray/", "POST")
        payload = json.loads(obj) if isinstance(obj, str) else obj
        template = payload["xraySetting"]
        return (json.loads(template) if isinstance(template, str) else template), payload["outboundTestUrl"]

    def write_template(self, template, test_url):
        self.api("xray/update", "POST", {"xraySetting": json.dumps(template), "outboundTestUrl": test_url}, form=True)

    def inbound(self, node, domain):
        rows = self.api("inbounds/list")
        existing = [row for row in rows if row.get("port") == node["inbound_port"]]
        if existing:
            if len(existing) != 1 or existing[0].get("remark") != node["label"]:
                raise PanelError("Порт новой ноды уже занят другим входом.")
            return existing[0]
        self.api("inbounds/add", "POST", {
            "enable": False, "remark": node["label"], "listen": "127.0.0.1", "port": node["inbound_port"],
            "protocol": "vless", "settings": {"clients": [], "decryption": "none", "encryption": "none"},
            "streamSettings": {"network": "xhttp", "security": "none", "xhttpSettings": {
                "path": node["path"], "host": domain, "mode": "auto",
            }},
            "sniffing": {"enabled": False}, "expiryTime": 0, "total": 0, "up": 0, "down": 0,
            "trafficReset": "never",
        })
        rows = self.api("inbounds/list")
        result = [r for r in rows if r.get("port") == node["inbound_port"] and r.get("remark") == node["label"]]
        if len(result) != 1 or not result[0].get("tag"):
            raise PanelError("Панель не вернула созданный вход.")
        return result[0]

    def host(self, node, domain):
        groups = self.api(f"hosts/byInbound/{node['inbound_id']}") or []
        if not isinstance(groups, list):
            raise PanelError("Не удалось сверить адрес входа в подписке.")
        if any(group.get("path") == node["path"] and
               (f"{domain}:443" in (group.get("hosts") or []) or
                domain in (group.get("hosts") or []) and group.get("port", 443) == 443)
               for group in groups):
            return
        self.api("hosts/add", "POST", {
            "inboundIds": [node["inbound_id"]], "hosts": [domain], "remark": node["label"],
            "port": 443, "security": "tls", "sni": domain, "hostHeader": domain,
            "path": node["path"], "alpn": ["h2"], "allowInsecure": False,
        })

    def attach_existing(self, inbound_id):
        rows = self.api("clients/export")
        missing = [r["client"]["email"] for r in rows if inbound_id not in r.get("inboundIds", [])]
        for offset in range(0, len(missing), 100):
            self.api("clients/bulkAttach", "POST", {"emails": missing[offset:offset + 100], "inboundIds": [inbound_id]})
        after = {r["client"]["email"]: r.get("inboundIds", []) for r in self.api("clients/export")}
        if any(inbound_id not in after.get(email, []) for email in missing if email in after):
            raise PanelError("Панель ещё не привязала вход ко всем подпискам. Повторите подключение ноды.")
        return len(missing)

    def enable(self, inbound_id):
        self.api(f"inbounds/setEnable/{inbound_id}", "POST", {"enable": True})
