#!/usr/bin/env python3
"""Issue personal 3X-UI subscriptions to authorized Telegram administrators."""

import base64
import http.client
import io
import json
import logging
import os
import re
import secrets
import sqlite3
import ssl
import time
import uuid
from html.parser import HTMLParser
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit

import qrcode
try:
    from qrcode.image.pure import PyPNGImage
except ImportError:
    from qrcode.image.pil import PilImage as PyPNGImage


INBOUND_PORTS = (29101, 29102, 29103)
CREATE_CLIENT = "create-client"
GRANT_ADMIN = re.compile(r"new admin 2 2 ([0-9]{1,16})")


class ServiceError(Exception):
    """Only static, safe diagnostic strings are passed to this exception."""


class TelegramError(ServiceError):
    def __init__(self, status=0, retry_after=0):
        super().__init__("Telegram request failed")
        self.status = status
        self.retry_after = retry_after


def exchange(connection, method, path, headers, body=None):
    try:
        connection.request(method, path, body=body, headers=headers)
        with connection.getresponse() as response:
            return response.status, response.headers, response.read()
    finally:
        connection.close()


def json_object(raw):
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


class Telegram:
    def __init__(self, token, proxy):
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise ValueError("invalid Telegram token format")
        user, password = proxy["user"], proxy["password"]
        if not user or not password or ":" in user:
            raise ValueError("invalid proxy credentials")
        encoded = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        self.proxy_auth = f"Basic {encoded}"
        self.path = f"/bot{token}/"
        self.tls = ssl.create_default_context()

    def call(self, method, payload, timeout=20, content_type="application/json"):
        body = json.dumps(payload).encode() if isinstance(payload, dict) else payload
        connection = http.client.HTTPSConnection(
            "127.0.0.1", 29631, context=self.tls, timeout=timeout
        )
        # http.client wraps the CONNECT tunnel with TLS authenticated to Telegram.
        connection.set_tunnel("api.telegram.org", 443, headers={
            "Host": "api.telegram.org:443",
            "Proxy-Authorization": self.proxy_auth,
        })
        try:
            status, _, raw = exchange(connection, "POST", self.path + method, {
                "Host": "api.telegram.org",
                "Content-Type": content_type,
            }, body)
        except (OSError, http.client.HTTPException):
            raise TelegramError() from None

        try:
            message = json_object(raw)
        except ValueError:
            raise TelegramError(status) from None
        if status != 200 or message.get("ok") is not True:
            params = message.get("parameters")
            delay = params.get("retry_after", 0) if isinstance(params, dict) else 0
            raise TelegramError(status, delay if type(delay) is int else 0)
        return message.get("result")

    def updates(self, offset):
        result = self.call("getUpdates", {
            "offset": offset,
            "timeout": 30,
            "limit": 25,
            "allowed_updates": ["message", "callback_query"],
        }, timeout=45)
        if not isinstance(result, list) or any(
            not isinstance(item, dict) or type(item.get("update_id")) is not int
            for item in result
        ):
            raise TelegramError()
        return sorted(result, key=lambda item: item["update_id"])

    def send_photo(self, chat_id, url):
        png = io.BytesIO()
        qrcode.make(url, image_factory=PyPNGImage).save(png)
        boundary = secrets.token_hex(16)
        body = io.BytesIO()
        for name, value in (("chat_id", str(chat_id)), ("caption", url)):
            body.write(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"'
                       f'\r\n\r\n{value}\r\n'.encode())
        body.write(f'--{boundary}\r\nContent-Disposition: form-data; name="photo"; '
                   'filename="subscription.png"\r\nContent-Type: image/png\r\n\r\n'.encode())
        body.write(png.getvalue())
        body.write(f"\r\n--{boundary}--\r\n".encode())
        self.call("sendPhoto", body.getvalue(), timeout=30,
                  content_type=f"multipart/form-data; boundary={boundary}")


class LoginMeta(HTMLParser):
    token = None

    def handle_starttag(self, tag, attrs):
        if tag == "meta":
            attrs = dict(attrs)
            if attrs.get("name") == "csrf-token":
                self.token = attrs.get("content")


class Panel:
    def __init__(self, access, ports=INBOUND_PORTS):
        self.ports = tuple(ports)
        path = access["path"]
        if not re.fullmatch(r"/?[A-Za-z0-9_.~%/-]*/?", path) or path.startswith("//"):
            raise ValueError("invalid panel path")
        self.path = f"/{path.strip('/')}/" if path.strip("/") else "/"
        self.auth = {"username": access["username"], "password": access["password"]}
        self.cookie = None
        self.csrf = None

    def request(self, method, path, data=None, csrf=None):
        headers = {"X-Requested-With": "XMLHttpRequest"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if csrf:
            headers["X-CSRF-Token"] = csrf
        body = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(data).encode()
        try:
            status, response_headers, raw = exchange(
                http.client.HTTPConnection("127.0.0.1", 29053, timeout=20),
                method, self.path + path, headers, body,
            )
        except (OSError, http.client.HTTPException):
            raise ServiceError("3X-UI connection failed") from None
        for value in response_headers.get_all("Set-Cookie", []):
            cookies = SimpleCookie(value)
            if "3x-ui" in cookies:
                self.cookie = f"3x-ui={cookies['3x-ui'].coded_value}"
        return status, raw

    @staticmethod
    def decode(status, raw):
        if status != 200:
            raise ServiceError("3X-UI HTTP request failed")
        try:
            return json_object(raw)
        except ValueError:
            raise ServiceError("3X-UI returned an invalid response") from None

    def login(self):
        self.cookie = None
        status, raw = self.request("GET", "")
        meta = LoginMeta()
        if status != 200:
            raise ServiceError("3X-UI login page unavailable")
        meta.feed(raw.decode("utf-8", errors="replace"))
        if not meta.token or not self.cookie:
            raise ServiceError("3X-UI login session unavailable")
        status, raw = self.request("POST", "login", self.auth, csrf=meta.token)
        if self.decode(status, raw).get("success") is not True:
            raise ServiceError("3X-UI login failed")
        status, raw = self.request("GET", "csrf-token")
        response = self.decode(status, raw)
        token = response.get("obj")
        if response.get("success") is not True or not isinstance(token, str) or not token:
            raise ServiceError("3X-UI authenticated CSRF token unavailable")
        self.csrf = token

    def api(self, method, path, data=None, allow_missing=False):
        if not self.csrf:
            self.login()
        status, raw = self.request(method, "panel/api/" + path, data, csrf=self.csrf)
        if status in (302, 303, 307, 308, 401, 403):
            self.csrf = None
        response = self.decode(status, raw)
        if response.get("success") is True:
            return response.get("obj")
        if allow_missing and response.get("msg", "").endswith(" (record not found)"):
            return None
        raise ServiceError("3X-UI API operation failed")

    def inbound_ids(self):
        result = self.api("GET", "inbounds/list")
        if not isinstance(result, list):
            raise ServiceError("3X-UI inbound list unavailable")
        by_port = {}
        for inbound in result:
            port = inbound.get("port")
            if port in self.ports and inbound.get("protocol") == "vless" and inbound.get("enable") is True:
                inbound_id = inbound.get("id")
                if port in by_port or type(inbound_id) is not int or inbound_id <= 0:
                    raise ServiceError("3X-UI inbound mapping is ambiguous")
                by_port[port] = inbound_id
        if len(by_port) != len(self.ports) or len(set(by_port.values())) != len(self.ports):
            raise ServiceError("3X-UI required VLESS inbounds unavailable")
        return [by_port[port] for port in self.ports]

    def missing_inbounds(self, job, expected):
        result = self.api("GET", "clients/get/" + job["email"], allow_missing=True)
        if result is None:
            return expected
        client = result.get("client", {})
        actual = result.get("inboundIds")
        if (client.get("email") != job["email"] or client.get("uuid") != job["uuid"]
                or client.get("subId") != job["sub_id"] or client.get("enable") is not True
                or not isinstance(actual, list)):
            raise ServiceError("3X-UI client reconciliation failed")
        return [inbound_id for inbound_id in expected if inbound_id not in actual]

    def add_client(self, job, inbound_ids):
        self.api("POST", "clients/add", {
            "client": {
                "id": job["uuid"], "email": job["email"],
                "subId": job["sub_id"], "enable": True,
            },
            "inboundIds": inbound_ids,
        })


class State:
    def __init__(self, db, first_admin, bot_id=None):
        self.db = db
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS bot_identity (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                telegram_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cursor (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                next_update INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS issuance (
                update_id INTEGER PRIMARY KEY,
                chat_id INTEGER NOT NULL,
                uuid TEXT NOT NULL,
                email TEXT NOT NULL,
                sub_id TEXT NOT NULL,
                inbound_ids TEXT NOT NULL,
                created INTEGER NOT NULL DEFAULT 0
            );
        """)
        if bot_id is not None:
            with db:
                previous = db.execute("SELECT telegram_id FROM bot_identity WHERE id = 1").fetchone()
                if previous and previous["telegram_id"] != bot_id:
                    db.execute("DELETE FROM cursor")
                    db.execute("DELETE FROM issuance")
                db.execute("INSERT OR REPLACE INTO bot_identity VALUES (1, ?)", (bot_id,))
        self.grant(first_admin)

    def grant(self, admin_id):
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO admins (id) VALUES (?)", (admin_id,))

    def is_admin(self, admin_id):
        return self.db.execute("SELECT 1 FROM admins WHERE id = ?", (admin_id,)).fetchone() is not None

    def offset(self):
        row = self.db.execute("SELECT next_update, updated_at FROM cursor WHERE id = 1").fetchone()
        # Telegram may re-seed update IDs after a week without updates. Previous
        # updates expire after 24 hours, so an old offset can safely be discarded.
        if row and time.time() - row["updated_at"] < 6 * 24 * 60 * 60:
            return row["next_update"]
        return 0

    def finish(self, update_id):
        with self.db:
            self.db.execute("""
                INSERT INTO cursor VALUES (1, ?, ?)
                ON CONFLICT (id) DO UPDATE SET
                    next_update = excluded.next_update, updated_at = excluded.updated_at
            """, (update_id + 1, int(time.time())))
            self.db.execute("DELETE FROM issuance WHERE update_id = ?", (update_id,))

    def pending(self):
        return self.db.execute("SELECT * FROM issuance ORDER BY update_id LIMIT 1").fetchone()

    def begin(self, update_id, chat_id, inbound_ids):
        with self.db:
            self.db.execute("""
                INSERT INTO issuance (update_id, chat_id, uuid, email, sub_id, inbound_ids)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (update_id, chat_id, str(uuid.uuid4()), f"tg-{secrets.token_hex(8)}",
                  secrets.token_hex(16), json.dumps(inbound_ids)))
        return self.pending()

    def created(self, update_id):
        with self.db:
            self.db.execute("UPDATE issuance SET created = 1 WHERE update_id = ?", (update_id,))


def valid_admin_id(value):
    return type(value) is int and 0 < value < (1 << 52)


class Bot:
    def __init__(self, telegram, panel, state, subscription_base):
        self.telegram = telegram
        self.panel = panel
        self.state = state
        self.subscription_base = subscription_base

    def issue(self, job, first_attempt=False):
        if not job["created"]:
            inbound_ids = json.loads(job["inbound_ids"])
            missing = inbound_ids
            if not first_attempt:
                missing = self.panel.missing_inbounds(job, inbound_ids)
                if missing and not set(inbound_ids).issubset(self.panel.inbound_ids()):
                    raise ServiceError("3X-UI inbound mapping changed during issuance")
            if missing:
                self.panel.add_client(job, missing)
                if self.panel.missing_inbounds(job, inbound_ids):
                    raise ServiceError("3X-UI client attachments are incomplete")
            self.state.created(job["update_id"])
        self.telegram.send_photo(job["chat_id"], self.subscription_base + job["sub_id"])

    def handle(self, update):
        callback = update.get("callback_query")
        message = callback.get("message", {}) if callback else update.get("message", {})
        sender = (callback or message).get("from", {})
        chat = message.get("chat", {})
        sender_id = sender.get("id")
        if (chat.get("type") != "private" or chat.get("id") != sender_id
                or not valid_admin_id(sender_id) or not self.state.is_admin(sender_id)):
            return
        if callback:
            if callback.get("data") != CREATE_CLIENT:
                return
            try:
                self.telegram.call("answerCallbackQuery", {"callback_query_id": callback["id"]})
            except TelegramError:
                # An expired callback cannot prevent creation or delivery.
                pass
            job = self.state.begin(update["update_id"], sender_id, self.panel.inbound_ids())
            self.issue(job, first_attempt=True)
            return

        text = message.get("text", "")
        if text == "/start":
            self.telegram.call("sendMessage", {
                "chat_id": sender_id,
                "text": "Создайте клиента, чтобы получить персональную ссылку и QR-код.",
                "reply_markup": {"inline_keyboard": [[{
                    "text": "Создать клиента", "callback_data": CREATE_CLIENT,
                }]]},
            })
        else:
            grant = GRANT_ADMIN.fullmatch(text)
            if grant and valid_admin_id(int(grant[1])):
                self.state.grant(int(grant[1]))
                self.telegram.call("sendMessage", {
                    "chat_id": sender_id, "text": "Доступ администратора выдан.",
                })

    def complete(self, update_id, handler, item):
        try:
            handler(item)
        except TelegramError as error:
            if error.status != 403:
                raise
            logging.warning("Telegram refused private message delivery")
        self.state.finish(update_id)

    def run(self):
        delay = 1
        while True:
            try:
                pending = self.state.pending()
                if pending:
                    self.complete(pending["update_id"], self.issue, pending)
                offset = self.state.offset()
                for update in self.telegram.updates(offset):
                    update_id = update["update_id"]
                    if update_id >= offset:
                        self.complete(update_id, self.handle, update)
                        offset = update_id + 1
                delay = 1
            except ServiceError as error:
                retry_after = error.retry_after if isinstance(error, TelegramError) else 0
                logging.warning("%s, retrying", error)
                time.sleep(max(delay, retry_after))
                delay = min(60, delay * 2)


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    os.umask(0o077)
    try:
        credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
        state_dir = Path(os.environ["STATE_DIRECTORY"])
        config = json_object((credentials / "bot-settings").read_bytes())
        first_admin, base = config["first_admin"], config["subscription_base"]
        url = urlsplit(base)
        if (not valid_admin_id(first_admin) or url.scheme != "https" or not url.hostname
                or url.username is not None or "?" in base or "#" in base
                or not base.endswith("/") or len(base) > 512
                or any(ord(char) <= 32 for char in base)):
            raise ValueError("invalid bot settings")
        telegram = Telegram((credentials / "telegram-token").read_text(encoding="utf-8").strip(),
                            json_object((credentials / "proxy-auth").read_bytes()))
        ports_file = credentials / "inbound-ports"
        ports = json.loads(ports_file.read_text(encoding="utf-8")) if ports_file.exists() else INBOUND_PORTS
        if not ports or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise ValueError("invalid bot inbounds")
        panel = Panel(json_object((credentials / "panel-access").read_bytes()), ports)
        db = sqlite3.connect(state_dir / "bot.sqlite3")
        try:
            bot = Bot(telegram, panel, State(db, first_admin, token.partition(':')[0]), base)
            logging.info("Starting private Telegram bot polling")
            bot.run()
        finally:
            db.close()
    except KeyboardInterrupt:
        return 0
    except Exception as error:
        logging.error("Bot stopped (%s)", type(error).__name__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
