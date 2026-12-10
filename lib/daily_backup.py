#!/usr/bin/env python3
"""Create and optionally deliver an encrypted BH22 state archive."""

import argparse
import base64
from contextlib import closing
from datetime import datetime
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import zipfile
from zoneinfo import ZoneInfo

from panel import Panel, PanelError


MAX_DOCUMENT = 50_000_000
MOSCOW = ZoneInfo("Europe/Moscow")
PUBLIC_MANIFEST = {"format": "bh22-backup", "version": 1, "encryption": "age"}
TELEGRAM_HOST = "api.telegram.org"


class BackupError(RuntimeError):
    pass


class RejectedByTelegram(BackupError):
    pass


def private_file(path):
    handle = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf-8")
    info = os.fstat(handle.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        handle.close()
        raise BackupError("Настройки резервного копирования должны принадлежать root и иметь права 0600.")
    return handle


def read_private_json(path):
    with private_file(path) as handle:
        result = json.load(handle)
    if not isinstance(result, dict):
        raise BackupError("Настройки резервного копирования должны содержать объект JSON.")
    return result


def absolute_path(value):
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise BackupError("Укажите абсолютные пути в настройках резервного копирования.")
    return Path(value)


def load_config(path, *, telegram=True):
    config = read_private_json(path)
    config["db_path"] = absolute_path(config.get("db_path"))
    config["archive_dir"] = absolute_path(config.get("archive_dir"))
    if config.get("bot_db_path") is not None:
        config["bot_db_path"] = absolute_path(config["bot_db_path"])
    if not config["db_path"].is_file():
        raise BackupError("База SQLite панели недоступна.")

    recipient = config.get("recipient")
    if not isinstance(recipient, str) or not re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}", recipient):
        raise BackupError("Укажите публичный ключ получателя age.")
    age = shutil.which("age")
    if not age:
        raise BackupError("Для шифрования резервной копии требуется age.")
    config["age"] = age

    if telegram:
        chat_id = config.get("chat_id")
        if type(chat_id) is not int or not 0 < chat_id < 2**63:
            raise BackupError("Укажите положительный Telegram ID администратора.")
        port = config.get("proxy_port", 29631)
        if type(port) is not int or not 1 <= port <= 65535:
            raise BackupError("Некорректный порт локального прокси Telegram.")
        config["proxy_port"] = port
        proxy_auth = None
        if config.get("proxy_auth_path") is not None:
            auth = read_private_json(absolute_path(config["proxy_auth_path"]))
            user, password = auth.get("user"), auth.get("password")
            if not user or not password or not isinstance(user, str) or not isinstance(password, str) or ":" in user:
                raise BackupError("Некорректные учётные данные локального прокси Telegram.")
            proxy_auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        config["proxy_auth"] = proxy_auth

        with private_file(absolute_path(config.get("telegram_token_path"))) as handle:
            token = handle.read(256).strip()
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]{24,200}", token):
            raise BackupError("Некорректный токен Telegram.")
        config["token"] = token

    base = config.get("subscription_base")
    parsed = urlsplit(base) if isinstance(base, str) else None
    if (parsed is None or parsed.scheme != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.path in ("", "/") or not parsed.path.endswith("/")):
        raise BackupError("Укажите точный публичный HTTPS-префикс подписок с завершающим символом /.")
    _ = parsed.port

    config["panel"] = read_private_json(absolute_path(config.get("panel_config_path", "/etc/bh22/main.json")))
    for key in ("panel_url", "panel_username", "panel_password"):
        if not isinstance(config["panel"].get(key), str) or not config["panel"][key]:
            raise BackupError("В конфигурации нет локального адреса или учётных данных панели 3X-UI.")
    Panel(config["panel"])
    directory = config["archive_dir"]
    if directory.exists() or directory.is_symlink():
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise BackupError("Каталог резервных копий должен принадлежать root и иметь права 0700.")
    return config


def open_database(path):
    return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)


def snapshot(source, path):
    deadline = time.monotonic() + 45

    def progress(status, remaining, total):
        if remaining and time.monotonic() > deadline:
            raise BackupError("SQLite не завершила создание снимка за отведённое время.")

    with closing(sqlite3.connect(path)) as destination:
        source.backup(destination, pages=512, progress=progress, sleep=0.05)
        destination.execute("PRAGMA journal_mode=DELETE")
        if destination.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise BackupError("Снимок SQLite не прошёл проверку целостности.")


def inbound_path(stream):
    if isinstance(stream, str):
        stream = json.loads(stream or "{}")
    network = stream.get("network")
    key = {"splithttp": "xhttpSettings", "h2": "httpSettings"}.get(network, f"{network}Settings")
    settings = stream.get(key) or {}
    return settings.get("path", "")


def read_profiles(panel):
    profiles = []
    for row in panel.api("inbounds/list"):
        inbound_id = row["id"]
        groups = panel.api(f"hosts/byInbound/{inbound_id}") or []
        if not isinstance(groups, list) or any(inbound_id not in group["inboundIds"] for group in groups):
            raise BackupError("Не удалось сверить принадлежность публичных HostGroups входу 3X-UI.")
        profiles.append({"inbound_id": inbound_id, "remark": row["remark"],
                         "path": inbound_path(row["streamSettings"]), "host_groups": groups})
    return profiles


def panel_state(database):
    digest = hashlib.sha256()
    for query in (
        "SELECT * FROM clients ORDER BY id",
        "SELECT * FROM client_inbounds ORDER BY client_id, inbound_id",
        "SELECT * FROM hosts ORDER BY id",
        "SELECT id, remark, listen, port, protocol, settings, stream_settings, enable FROM inbounds ORDER BY id",
    ):
        digest.update(query.encode("ascii"))
        for row in database.execute(query):
            digest.update(repr(row).encode("utf-8") + b"\n")
    return digest.digest()


def verify_panel_data(path, clients, profiles):
    with closing(open_database(path)) as database:
        db_profiles = {row[0]: (row[1], inbound_path(row[2])) for row in database.execute(
            "SELECT id, remark, stream_settings FROM inbounds")}
        if db_profiles != {p["inbound_id"]: (p["remark"], p["path"]) for p in profiles}:
            raise BackupError("Входы, полученные через API, отличаются от снимка SQLite.")

        host_groups = {}
        for group_id, inbound_id, row_id in database.execute("SELECT group_id, inbound_id, id FROM hosts"):
            host_groups.setdefault(inbound_id, set()).add(group_id or f"fallback_{row_id}")
        if host_groups != {p["inbound_id"]: {g["groupId"] for g in p["host_groups"]}
                           for p in profiles if p["host_groups"]}:
            raise BackupError("HostGroups, полученные через API, отличаются от снимка SQLite.")

        attachments = {}
        for client_id, inbound_id in database.execute("SELECT client_id, inbound_id FROM client_inbounds"):
            attachments.setdefault(client_id, set()).add(inbound_id)
        db_clients = {email: (uuid or "", sub_id or "", bool(enable), total_gb, expiry_time, limit_ip,
                              attachments.get(client_id, set()))
                      for client_id, email, uuid, sub_id, enable, total_gb, expiry_time, limit_ip in database.execute(
                          "SELECT id, email, uuid, sub_id, enable, total_gb, expiry_time, limit_ip FROM clients")}
        api_clients = {}
        for row in clients:
            client = row["client"]
            api_clients[client["email"]] = (client.get("id", ""), client.get("subId", ""), client["enable"],
                                            client["totalGB"], client["expiryTime"], client["limitIp"],
                                            set(row.get("inboundIds") or []))
        if len(api_clients) != len(clients) or db_clients != api_clients:
            raise BackupError("Идентификаторы или привязки подписчиков в API и SQLite различаются.")


def collect_panel(config, path):
    panel = Panel(config["panel"])
    panel.login()
    for _ in range(3):
        with closing(open_database(config["db_path"])) as source:
            snapshot(source, path)
            clients = panel.api("clients/export")
            if not isinstance(clients, list):
                raise BackupError("API 3X-UI не вернул список подписчиков.")
            profiles = read_profiles(panel)
            source.execute("BEGIN")
            with closing(open_database(path)) as frozen:
                unchanged = panel_state(source) == panel_state(frozen)
            if unchanged:
                verify_panel_data(path, clients, profiles)
                return clients, profiles
        path.unlink()
    raise BackupError("База 3X-UI изменилась при сборе копии. Повторите запуск позже.")


def archive_json(zip_file, name, data):
    zip_file.writestr(name, json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def encrypt(config, source, output):
    with open(source, "rb") as plaintext, open(output, "wb") as ciphertext:
        subprocess.run([config["age"], "--encrypt", "--recipient", config["recipient"]],
                       stdin=plaintext, stdout=ciphertext, stderr=subprocess.DEVNULL, check=True, timeout=120)


def write_archive(config, destination, now):
    with tempfile.TemporaryDirectory(prefix="bh22-backup-") as directory:
        scratch = Path(directory)
        panel_db = scratch / "x-ui.db"
        clients, profiles = collect_panel(config, panel_db)
        inner = scratch / "state.zip"
        with zipfile.ZipFile(inner, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            archive_json(archive, "manifest.json", {"format": "bh22-state", "version": 1,
                         "created_at": now.isoformat(), "subscription_base": config["subscription_base"],
                         "profiles": profiles})
            archive.write(panel_db, "x-ui.db")
            archive_json(archive, "clients.json", clients)
            if config.get("bot_db_path") is not None and config["bot_db_path"].exists():
                bot_db = scratch / "bot.sqlite3"
                with closing(open_database(config["bot_db_path"])) as source:
                    snapshot(source, bot_db)
                archive.write(bot_db, "bot.sqlite3")
        encrypted = scratch / "payload.age"
        encrypt(config, inner, encrypted)

        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".bh22-backup-") as staged:
            with zipfile.ZipFile(staged, "w") as archive:
                archive_json(archive, "manifest.json", PUBLIC_MANIFEST)
                archive.write(encrypted, "payload.age")
            staged.flush()
            if os.fstat(staged.fileno()).st_size > MAX_DOCUMENT:
                raise BackupError("Зашифрованная резервная копия превышает 50 МБ.")
            os.fsync(staged.fileno())
            os.link(staged.name, destination)


class Telegram:
    def __init__(self, config):
        self.port = config["proxy_port"]
        self.authorization = config["proxy_auth"]
        self.token = config["token"]
        self.chat_id = config["chat_id"]

    def connection(self):
        headers = {"Host": f"{TELEGRAM_HOST}:443"}
        if self.authorization is not None:
            headers["Proxy-Authorization"] = self.authorization
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=60, context=ssl.create_default_context())
        connection.set_tunnel(TELEGRAM_HOST, 443, headers=headers)
        return connection

    def result(self, connection, operation):
        with connection.getresponse() as response:
            data = json.loads(response.read(1024 * 1024))
            if not isinstance(data, dict) or type(data.get("ok")) is not bool:
                raise BackupError("Получен неизвестный ответ Telegram.")
            if not data["ok"]:
                raise RejectedByTelegram(f"Telegram отклонил запрос {operation} (HTTP {response.status}).")
            if response.status != 200 or not isinstance(data.get("result"), dict):
                raise BackupError("Telegram не подтвердил результат запроса.")
            return data["result"]

    def request(self, operation, data):
        with closing(self.connection()) as connection:
            connection.request("POST", f"/bot{self.token}/{operation}", json.dumps(data),
                               {"Host": TELEGRAM_HOST, "Content-Type": "application/json"})
            return self.result(connection, operation)

    def check_chat(self):
        chat = self.request("getChat", {"chat_id": self.chat_id})
        if chat.get("id") != self.chat_id or chat.get("type") != "private":
            raise BackupError("Резервные копии отправляются только в личный чат администратора.")

    def send_document(self, connection, path):
        boundary = "bh22-" + secrets.token_hex(16)
        prefix = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n"
                  f"{self.chat_id}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; "
                  f"filename=\"{path.name}\"\r\nContent-Type: application/zip\r\n\r\n").encode("ascii")
        suffix = f"\r\n--{boundary}--\r\n".encode("ascii")
        with open(path, "rb") as document:
            size = os.fstat(document.fileno()).st_size
            if size > MAX_DOCUMENT:
                raise BackupError("Зашифрованная резервная копия превышает 50 МБ.")
            connection.putrequest("POST", f"/bot{self.token}/sendDocument", skip_host=True)
            connection.putheader("Host", TELEGRAM_HOST)
            connection.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            connection.putheader("Content-Length", str(len(prefix) + size + len(suffix)))
            connection.endheaders(prefix)
            connection.send(document)
            connection.send(suffix)
        result = self.result(connection, "sendDocument")
        if (type(result.get("message_id")) is not int or result.get("chat", {}).get("id") != self.chat_id
                or not isinstance(result.get("document"), dict)):
            raise BackupError("Telegram не подтвердил доставку документа в личный чат администратора.")
        return result["message_id"]


def record(path, payload):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, prefix=".bh22-delivery-") as staged:
        json.dump(payload, staged)
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, path)
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def check_archive(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > MAX_DOCUMENT:
            raise BackupError("Локальный файл резервной копии не соответствует требованиям отправки.")
        with zipfile.ZipFile(handle) as archive:
            if (set(archive.namelist()) != {"manifest.json", "payload.age"} or len(archive.infolist()) != 2
                    or json.loads(archive.read("manifest.json")) != PUBLIC_MANIFEST):
                raise BackupError("Неверный формат локального архива BH22.")
            with archive.open("payload.age") as encrypted:
                if encrypted.read(22) != b"age-encryption.org/v1\n":
                    raise BackupError("Локальный архив не содержит зашифрованной копии age.")


def send(config, now):
    day = now.date().isoformat()
    directory = config["archive_dir"]
    sent = directory / f".sent-{day}.json"
    pending = directory / f".pending-{day}.json"
    if sent.exists():
        print("Резервная копия за текущий московский день уже отправлена.")
        return
    if pending.exists():
        raise BackupError("Отправка за текущий московский день ещё не подтверждена. Проверьте личный чат Telegram.")

    destination = directory / f"bh22-{day}.zip"
    if not destination.exists():
        write_archive(config, destination, now)
    check_archive(destination)
    telegram = Telegram(config)
    telegram.check_chat()
    with closing(telegram.connection()) as connection:
        connection.connect()
        record(pending, {"started_at": datetime.now(MOSCOW).isoformat()})
        try:
            message_id = telegram.send_document(connection, destination)
        except RejectedByTelegram:
            pending.unlink()
            raise
        record(sent, {"sent_at": datetime.now(MOSCOW).isoformat(), "message_id": message_id})
        pending.unlink()
    print("Зашифрованная резервная копия отправлена в личный чат администратора.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("command", choices=("send", "create", "check"), nargs="?", default="send")
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise BackupError("Запустите резервное копирование от имени root.")
        os.umask(0o077)
        config = load_config(args.config, telegram=args.command != "create")
        if args.command == "check":
            encrypt(config, Path(os.devnull), Path(os.devnull))
            telegram = Telegram(config)
            if telegram.request("getMe", {}).get("is_bot") is not True:
                raise BackupError("Telegram не подтвердил токен бота.")
            telegram.check_chat()
            print("Настройки шифрования и личный чат администратора проверены.")
            return 0

        directory = config["archive_dir"]
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with os.fdopen(os.open(directory / ".backup.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_WRONLY, 0o600), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            now = datetime.now(MOSCOW)
            if args.command == "create":
                destination = directory / f"bh22-{now:%Y-%m-%d_%H%M%S}-{secrets.token_hex(3)}.zip"
                write_archive(config, destination, now)
                print(destination)
            else:
                send(config, now)
        return 0
    except BlockingIOError:
        print("Резервное копирование уже выполняется.", file=sys.stderr)
    except BackupError as error:
        print(error, file=sys.stderr)
    except PanelError:
        print("Не удалось прочитать данные из локальной панели 3X-UI.", file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, sqlite3.Error, zipfile.BadZipFile,
            subprocess.SubprocessError, http.client.HTTPException):
        print("Резервное копирование прервано. Проверьте настройки и доступность локальных служб.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
