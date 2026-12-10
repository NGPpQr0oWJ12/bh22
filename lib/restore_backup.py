"""Validate an encrypted BH22 backup and restore scoped 3X-UI client state."""

from contextlib import closing
import copy
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import stat
import subprocess
import tempfile
import time
import unicodedata
import urllib.parse
import uuid
import zipfile
import zlib

from panel import Panel, PanelError


MAX_ZIP = 128 * 1024 * 1024
MAX_SQLITE = 64 * 1024 * 1024
MAX_CLIENTS = 16 * 1024 * 1024
MAX_MANIFEST = 1024 * 1024
MAX_ROWS = 10000
MAX_PROFILES = 60
MAX_I64 = (1 << 63) - 1
LEGACY_443 = "/etc/bh22/nginx-routes/00-restore-legacy.conf"
LEGACY_TLS = "/etc/nginx/conf.d/bh22-restore-legacy.conf"
BACKEND_PREFIX = "/sub/"
PATH_PART = r"[A-Za-z0-9_~-][A-Za-z0-9._~-]*"
SAFE_PATH = re.compile(rf"/(?:{PATH_PART}/)*{PATH_PART}/?")
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = re.compile(rf"{DNS_LABEL}(?:\.{DNS_LABEL})+")
SUB_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
TRAFFIC_FIELDS = ("up", "down", "resetCount", "lastOnline", "lastSubFetch")
CLIENT_FIELDS = (
    "enable", "limitIp", "totalGB", "expiryTime", "tgId", "flow", "security", "group",
    "comment", "reset", "resetDay", "resetWeekday", "resetMax", "trafficReset", "trafficResetDay", "limitHwid",
)
HOST_FIELDS = (
    "remark", "serverDescription", "isDisabled", "isHidden", "tags", "sni", "snis", "hostHeader",
    "alpn", "fingerprint", "cipherSuites", "overrideSniFromAddress", "keepSniBlank", "allowInsecure",
    "excludeFromSubTypes", "mihomoIpVersion", "mihomoX25519", "sniSharedRandom",
)
HOST_LIST_FIELDS = {"tags", "snis", "alpn", "excludeFromSubTypes"}
HOST_BOOLEAN_FIELDS = {"isDisabled", "isHidden", "overrideSniFromAddress", "keepSniBlank", "allowInsecure",
                       "mihomoX25519", "sniSharedRandom"}
COUNTRIES = {
    "DE": ("de", "germany", "deutschland", "германия"), "PL": ("pl", "poland", "polska", "польша"),
    "US": ("us", "usa", "united states", "сша", "америка"), "GB": ("gb", "uk", "united kingdom", "великобритания"),
    "NL": ("nl", "netherlands", "нидерланды"), "FR": ("fr", "france", "франция"),
    "FI": ("fi", "finland", "финляндия"), "SE": ("se", "sweden", "швеция"),
    "ES": ("es", "spain", "испания"), "IT": ("it", "italy", "италия"),
}


class RestoreError(RuntimeError):
    """A restore failure without client IDs, subscription tokens or credentials."""


def require(condition, message):
    if not condition:
        raise RestoreError(message)


def unique_keys(items):
    result = {}
    for key, value in items:
        require(key not in result, "Повторяющееся поле в JSON резервной копии.")
        result[key] = value
    return result


def read_json(data):
    def invalid_constant(_value):
        raise ValueError

    try:
        return json.loads(data, object_pairs_hook=unique_keys, parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        raise RestoreError("Некорректный JSON резервной копии.") from None


def zip_members(archive, required, optional=None):
    optional = optional or {}
    members = {}
    for item in archive.infolist():
        name = item.filename
        require(name == item.orig_filename and name not in members and name in required.keys() | optional.keys(),
                "Неожиданный или повторяющийся файл в архиве.")
        mode = item.external_attr >> 16
        limit = required[name] if name in required else optional[name]
        require(not item.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG) and not item.flag_bits & 1
                and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                and 0 < item.file_size <= limit and 0 < item.compress_size <= MAX_ZIP,
                "Недопустимый тип или размер файла в архиве.")
        members[name] = item
    require(required.keys() <= members.keys() and sum(item.file_size for item in members.values()) <= MAX_ZIP,
            "Архив неполон или превышает допустимый размер.")
    return members


def read_member(archive, info):
    with archive.open(info) as stream:
        data = stream.read(info.file_size + 1)
    require(len(data) == info.file_size, "Не удалось прочитать архив целиком.")
    return data


def private_file(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")


def extract_member(archive, info, path):
    with archive.open(info) as source, private_file(path) as target:
        shutil.copyfileobj(source, target, length=65536)
        require(target.tell() == info.file_size, "Не удалось прочитать архив целиком.")


def check_sqlite(path):
    with path.open("rb") as stream:
        require(stream.read(16) == b"SQLite format 3\0", "В архиве повреждён снимок SQLite.")
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as database:
            database.execute("PRAGMA trusted_schema=OFF")
            deadline = time.monotonic() + 20
            database.set_progress_handler(lambda: int(time.monotonic() >= deadline), 10000)
            result = database.execute("PRAGMA quick_check(1)").fetchone()
        require(result == ("ok",), "В архиве повреждён снимок SQLite.")
    except sqlite3.Error:
        raise RestoreError("В архиве повреждён снимок SQLite.") from None


def open_backup(archive, identity, scratch_dir=None):
    archive, identity = Path(archive), Path(identity)
    permissions = identity.stat().st_mode
    require(stat.S_ISREG(permissions) and (os.name != "posix" or not permissions & 0o077),
            "Файл ключа age должен быть закрыт для других пользователей.")
    scratch = scratch_dir if scratch_dir is not None else ("/run" if os.name == "posix" else None)
    try:
        with tempfile.TemporaryDirectory(prefix="bh22-restore-", dir=scratch) as directory:
            directory = Path(directory).resolve()
            encrypted, decrypted = directory / "payload.age", directory / "state.zip"
            with archive.open("rb") as source:
                info = os.fstat(source.fileno())
                require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_ZIP,
                        "Недопустимый размер или тип файла резервной копии.")
                with zipfile.ZipFile(source) as outer:
                    entries = zip_members(outer, {"manifest.json": MAX_MANIFEST, "payload.age": MAX_ZIP}, {})
                    envelope = read_json(read_member(outer, entries["manifest.json"]))
                    require(isinstance(envelope, dict) and envelope.get("format") == "bh22-backup"
                            and type(envelope.get("version")) is int and envelope["version"] == 1
                            and envelope.get("encryption") == "age", "Неизвестный формат резервной копии BH22.")
                    extract_member(outer, entries["payload.age"], encrypted)
            with private_file(decrypted) as target:
                result = subprocess.run(
                    ["age", "-d", "-i", str(identity.resolve()), str(encrypted)],
                    stdin=subprocess.DEVNULL, stdout=target, stderr=subprocess.DEVNULL, timeout=90, check=False,
                )
            require(result.returncode == 0 and 0 < decrypted.stat().st_size <= MAX_ZIP,
                    "Не удалось расшифровать резервную копию указанным ключом age.")
            with zipfile.ZipFile(decrypted) as inner:
                entries = zip_members(inner, {
                    "manifest.json": MAX_MANIFEST, "x-ui.db": MAX_SQLITE, "clients.json": MAX_CLIENTS,
                }, {"bot.sqlite3": MAX_SQLITE})
                manifest = read_json(read_member(inner, entries["manifest.json"]))
                clients = read_json(read_member(inner, entries["clients.json"]))
                for name in ("x-ui.db", "bot.sqlite3"):
                    if name in entries:
                        extract_member(inner, entries[name], directory / name)
                        check_sqlite(directory / name)
                return manifest, clients, "bot.sqlite3" in entries
    except (OSError, RuntimeError, zipfile.BadZipFile, zlib.error, EOFError, subprocess.SubprocessError) as error:
        if isinstance(error, RestoreError):
            raise
        raise RestoreError("Не удалось безопасно открыть архив или запустить age.") from None


def url_path(value):
    require(isinstance(value, str) and len(value) <= 256 and SAFE_PATH.fullmatch(value),
            "Старый префикс URL нельзя безопасно перенести в nginx.")
    return value.rstrip("/") + "/"


def source_url(value, domain):
    require(isinstance(value, str) and 0 < len(value) <= 512,
            "В архиве нет исходного адреса подписок.")
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port or 443
    except ValueError:
        raise RestoreError("В архиве повреждён адрес подписок.") from None
    require(parsed.scheme == "https" and parsed.hostname == domain and not parsed.username
            and not parsed.password and not parsed.query and not parsed.fragment
            and port in (443, 9443) and parsed.path == url_path(parsed.path),
            "Восстановление требует исходного HTTPS-домена, порта и префикса подписки.")
    require(parsed.netloc in (domain, f"{domain}:{port}") and value == parsed.geturl(),
            "В архиве неканонический адрес подписок.")
    return port, parsed.path


def validate_profiles(manifest):
    require(isinstance(manifest, dict) and manifest.get("format") == "bh22-state"
            and type(manifest.get("version")) is int and manifest["version"] == 1 and manifest.get("created_at"),
            "Неизвестный формат внутреннего архива BH22.")
    profiles = manifest.get("profiles")
    require(isinstance(profiles, list) and 0 < len(profiles) <= MAX_PROFILES,
            "В архиве нет списка исходных профилей.")
    by_id = {}
    for profile in profiles:
        require(isinstance(profile, dict), "В архиве повреждён профиль.")
        old = profile.get("inbound_id")
        remark, groups = profile.get("remark"), profile.get("host_groups")
        require(type(old) is int and old > 0 and old not in by_id and isinstance(remark, str) and remark.strip()
                and len(remark) <= 256 and isinstance(groups, list) and 0 < len(groups) <= 64,
                "В архиве повреждены входы или их публичные адреса.")
        by_id[old] = {**profile, "path": url_path(profile.get("path"))}
    return by_id


def normal_label(value):
    return " ".join(re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", value).casefold()))


def country_hint(profile):
    explicit = profile.get("country")
    if isinstance(explicit, str) and re.fullmatch(r"[A-Z]{2}", explicit):
        return explicit
    text = " " + normal_label(profile["remark"]) + " "
    hints = [country for country, names in COUNTRIES.items() if any(f" {name} " in text for name in names)]
    return hints[0] if len(hints) == 1 else None


def target_nodes(nodes, panel, domain):
    rows = panel.api("inbounds/list")
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
            "3X-UI не вернула список новых входов.")
    verified = {}
    for node in nodes:
        if node.get("stage") != "active":
            continue
        inbound_id, port = node.get("inbound_id"), node.get("inbound_port")
        require(type(inbound_id) is int and inbound_id > 0 and inbound_id not in verified
                and type(port) is int and 1024 <= port <= 65535 and isinstance(node.get("label"), str),
                "Повреждён реестр новых входов BH22.")
        matching = [row for row in rows if row.get("id") == inbound_id]
        require(len(matching) == 1, "В 3X-UI отсутствует один из входов нового реестра.")
        row = matching[0]
        stream = row.get("streamSettings")
        if isinstance(stream, str):
            stream = read_json(stream)
        xhttp = stream.get("xhttpSettings") if isinstance(stream, dict) else None
        path = url_path(node.get("path"))
        require(row.get("enable") is True and row.get("protocol") == "vless" and row.get("port") == port
                and row.get("listen") == "127.0.0.1" and isinstance(xhttp, dict)
                and stream.get("network") == "xhttp" and stream.get("security") == "none"
                and url_path(xhttp.get("path")) == path and xhttp.get("host") in (None, "", domain),
                "Один из новых входов не совпадает с активным локальным VLESS/XHTTP реестром.")
        verified[inbound_id] = {**node, "path": path}
    require(verified, "Сначала подключите и проверьте новые зарубежные ноды.")
    return verified


def map_profiles(profiles, targets, override):
    manual = {}
    for key, value in (override or {}).items():
        require(type(key) is int or isinstance(key, str) and key.isascii() and key.isdecimal() and len(key) <= 19,
                "В ручном сопоставлении неверный ID исходного входа.")
        old = int(key)
        require(old in profiles and old not in manual, "Неизвестный вход в ручном сопоставлении.")
        candidates = [node for inlet, node in targets.items() if (type(value) is int and inlet == value)
                      or (isinstance(value, str) and node.get("id") == value)]
        require(len(candidates) == 1, "Ручное сопоставление требует один активный новый вход.")
        manual[old] = candidates[0]["inbound_id"]
    mapping = dict(manual)
    used = set(manual.values())
    require(len(used) == len(manual), "Несколько старых входов указывают на один новый вход.")
    for old, profile in profiles.items():
        if old in mapping:
            continue
        label, hint = normal_label(profile["remark"]), country_hint(profile)
        candidates = [target for target, node in targets.items() if normal_label(node["label"]) == label]
        if not candidates and hint:
            candidates = [target for target, node in targets.items() if node.get("country") == hint]
        require(len(candidates) == 1 and candidates[0] not in used,
                "Сопоставление входов неоднозначно. Укажите явное соответствие старого и нового входов.")
        mapping[old] = candidates[0]
        used.add(candidates[0])
    return mapping


def validate_host(profile, group, domain, inbound):
    require(isinstance(group, dict) and isinstance(group.get("hosts"), list) and 0 < len(group["hosts"]) <= 32,
            "В архиве отсутствуют точные публичные адреса XHTTP.")
    snis = group.get("snis") or []
    require(group.get("security") == "tls" and group.get("hostHeader") in (None, "", domain)
            and group.get("sni") in (None, "", domain) and isinstance(snis, list) and all(sni == domain for sni in snis)
            and not group.get("pinnedPeerCertSha256") and not group.get("echConfigList"),
            "Старый HostGroup требует отдельной проверки TLS и публичного имени.")
    ports = set()
    for host in group["hosts"]:
        require(isinstance(host, str) and host in (domain, f"{domain}:443", f"{domain}:9443"),
                "Старый профиль использует другой публичный домен или порт.")
        configured = group.get("port")
        port = int(host.rsplit(":", 1)[1]) if ":" in host else configured
        require(type(port) is int and port in (443, 9443) and configured in (None, 0, port),
                "Не удалось определить точный старый порт XHTTP.")
        ports.add(port)
    require(len(ports) == 1, "Один HostGroup задаёт несколько разных публичных портов.")
    port = ports.pop()
    path = url_path(group.get("path") or profile["path"])
    fields = {key: group[key] for key in HOST_FIELDS if key in group}
    for key, value in fields.items():
        if key in HOST_LIST_FIELDS:
            require(value is None or isinstance(value, list) and len(value) <= 64 and all(
                isinstance(item, str) and len(item) <= 256 for item in value), "Повреждён список в старом HostGroup.")
        elif key in HOST_BOOLEAN_FIELDS:
            require(type(value) is bool, "Повреждён переключатель в старом HostGroup.")
        else:
            require(isinstance(value, str) and len(value) <= (64 if key == "serverDescription" else 256),
                    "Повреждено строковое поле в старом HostGroup.")
    fields.update(inboundIds=[inbound], hosts=[domain], port=port, security="tls", path=path)
    if snis or group.get("sni"):
        fields.update(sni=domain, snis=[domain])
    if "sniSharedRandom" in fields:
        fields["sniSharedRandom"] = False  # A single validated DNS name cannot be randomized.
    if not fields.get("remark"):
        fields["remark"] = profile["remark"]
    return fields


def nginx_locations(domain, targets, routes, subscription):
    per_port = {}
    port, prefix = subscription
    if (port, prefix) != (443, BACKEND_PREFIX):
        per_port.setdefault(port, {})[prefix] = f"""location ^~ {prefix} {{
    access_log off;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-Port $server_port;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_pass http://127.0.0.1:29096{BACKEND_PREFIX};
}}
"""
    native = {node["path"]: inbound for inbound, node in targets.items()}
    for (port, path), inbound in routes.items():
        node = targets[inbound]
        if port == 443 and path == node["path"]:
            continue
        if port == 443:
            require(not any(path.startswith(other) or other.startswith(path) for other in (*native, BACKEND_PREFIX))
                    and not path.startswith(("/panel/", "/.well-known/")),
                    "Старый маршрут пересекается с действующим маршрутом nginx.")
        require((subscription[0] != port or not (path.startswith(subscription[1]) or subscription[1].startswith(path))),
                "Старые XHTTP и подписки используют пересекающиеся префиксы.")
        rewrite = "" if path == node["path"] else f"    rewrite ^{re.escape(path)}(.*)$ {node['path']}$1 break;\n"
        per_port.setdefault(port, {})[path] = f"""location ^~ {path} {{
    access_log off;
    client_max_body_size 0;
    grpc_read_timeout 300s;
    grpc_send_timeout 300s;
    grpc_set_header Host $host;
{rewrite}    grpc_pass grpc://127.0.0.1:{node['inbound_port']};
}}
"""
    files = {}
    header = "# Managed by BH22 subscription restore\n"
    if per_port.get(443):
        files[LEGACY_443] = header + "\n".join(per_port[443].values())
    if per_port.get(9443):
        pem = f"/etc/letsencrypt/live/{domain}"
        locations = "\n".join(per_port[9443].values())
        files[LEGACY_TLS] = header + f"""server {{
    listen 9443 ssl http2;
    listen [::]:9443 ssl http2;
    server_name {domain};
    ssl_certificate {pem}/fullchain.pem;
    ssl_certificate_key {pem}/privkey.pem;
    access_log off;
{locations}    location / {{ return 404; }}
}}
"""
    return files


def host_matches(existing, desired, domain):
    # The API may serialize the port in each host instead of the group's port.
    hosts = existing.get("hosts") or []
    port = desired["port"]
    if not hosts or not all(host == f"{domain}:{port}" or host == domain and existing.get("port") == port for host in hosts):
        return False
    if existing.get("path", "").rstrip("/") != desired["path"].rstrip("/") or existing.get("security") != "tls":
        return False
    for field in HOST_FIELDS:
        if field not in desired:
            continue
        old, new = existing.get(field), desired[field]
        if field in HOST_LIST_FIELDS:
            old, new = old or [], new or []
            if field == "snis" and existing.get("sni") == domain and not old:
                old = [domain]
        if old != new:
            return False
    return True


def plan_hosts(panel, profiles, targets, mapping, domain, subscription):
    routes, additions = {}, []
    for old, profile in profiles.items():
        inbound = mapping[old]
        current = panel.api(f"hosts/byInbound/{inbound}") or []
        require(isinstance(current, list) and all(isinstance(group, dict) for group in current),
                "3X-UI не вернула публичные адреса новых входов.")
        for group in profile["host_groups"]:
            desired = validate_host(profile, group, domain, inbound)
            route = desired["port"], desired["path"]
            require(route not in routes or routes[route] == inbound,
                    "Один старый публичный XHTTP-маршрут указывает на разные выходы.")
            routes[route] = inbound
            if not any(host_matches(item, desired, domain) for item in current):
                additions.append(desired)
                current = [*current, desired]
    return additions, nginx_locations(domain, targets, routes, subscription)


def integer(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX_I64


def identity_keys(client):
    client_id, email, sub_id = client.get("id"), client.get("email"), client.get("subId")
    require(isinstance(email, str) and 0 < len(email) <= 256 and email == email.strip() and email.isprintable()
            and isinstance(sub_id, str) and SUB_ID.fullmatch(sub_id), "В архиве повреждена идентичность клиента.")
    try:
        canonical = str(uuid.UUID(client_id))
    except (AttributeError, ValueError, TypeError):
        raise RestoreError("В архиве отсутствует корректный UUID клиента VLESS.") from None
    require(client_id.lower() == canonical, "В архиве неканонический UUID клиента VLESS.")
    return email, canonical, sub_id


def restore_clients(rows, mapping):
    require(isinstance(rows, list) and len(rows) <= MAX_ROWS, "В архиве повреждён экспорт клиентов.")
    normalized, used = [], (set(), set(), set())
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("client"), dict), "В архиве повреждён клиент.")
        client = row["client"]
        require(type(client.get("enable")) is bool and integer(client.get("totalGB"))
                and integer(client.get("expiryTime"), -MAX_I64) and not client.get("clientHostRuleIds")
                and not client.get("allowedIPsByInbound"),
                "В архиве повреждены лимиты, статус или есть специальные привязки клиента.")
        for value, index in zip(identity_keys(client), used):
            require(value not in index, "В архиве повторяется имя, UUID или Sub ID клиента.")
            index.add(value)
        inbound_ids = row.get("inboundIds") or []
        require(isinstance(inbound_ids, list) and len(inbound_ids) <= MAX_PROFILES
                and all(type(inlet) is int and inlet in mapping for inlet in inbound_ids)
                and len(set(inbound_ids)) == len(inbound_ids), "В архиве неизвестные привязки клиента.")
        traffic = row.get("traffic")
        require(traffic is None or isinstance(traffic, dict) and all(integer(traffic.get(field, 0)) for field in TRAFFIC_FIELDS),
                "В архиве повреждены счётчики трафика.")
        restored = copy.deepcopy(row)
        restored["inboundIds"] = [mapping[inlet] for inlet in inbound_ids]
        normalized.append(restored)
    return normalized


def reconcile_clients(panel, wanted):
    rows = panel.api("clients/export")
    require(isinstance(rows, list), "3X-UI не вернула существующих клиентов.")
    current, uuids, subs = {}, {}, {}
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get("client"), dict), "Экспорт 3X-UI повреждён.")
        client = row["client"]
        email = client.get("email")
        require(isinstance(email, str) and email not in current, "Нельзя однозначно сверить существующих клиентов.")
        current[email] = row
        if isinstance(client.get("id"), str):
            uuids.setdefault(client["id"].lower(), set()).add(email)
        if isinstance(client.get("subId"), str):
            subs.setdefault(client["subId"], set()).add(email)
    pending = []
    for row in wanted:
        client = row["client"]
        email, client_id, sub_id = identity_keys(client)
        require(not uuids.get(client_id, set()) - {email} and not subs.get(sub_id, set()) - {email},
                "UUID или Sub ID из архива уже принадлежит другому клиенту.")
        existing = current.get(email)
        if existing is None:
            pending.append(row)
            continue
        existing_client = existing["client"]
        require(identity_keys(existing_client) == (email, client_id, sub_id)
                and set(existing.get("inboundIds") or []) == set(row["inboundIds"])
                and all(existing_client.get(field) == client[field] for field in CLIENT_FIELDS if field in client),
                "Клиент с таким именем уже существует и отличается от архива. Он сохранён.")
        if row.get("traffic") is not None:
            existing_traffic = existing.get("traffic")
            require(isinstance(existing_traffic, dict) and all(
                integer(existing_traffic.get(field, 0)) and existing_traffic.get(field, 0) >= row["traffic"].get(field, 0)
                for field in TRAFFIC_FIELDS), "Счётчики существующего клиента ниже архива. Клиент не перезаписан.")
    return pending


def request_local_subscription(domain, port, path):
    context = ssl.create_default_context()

    class LocalHTTPS(http.client.HTTPSConnection):
        def connect(self):
            sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
            try:
                self.sock = context.wrap_socket(sock, server_hostname=self.host)
            except BaseException:
                sock.close()
                raise

    with closing(LocalHTTPS(domain, port, timeout=10)) as connection:
        connection.request("GET", path, headers={"User-Agent": "BH22 Restore Verification"})
        reply = connection.getresponse()
        return reply.status == 200 and bool(reply.read(1))


def check_subscription_http(domain, subscription, wanted):
    now = int(time.time() * 1000)
    for row in wanted:
        client, traffic = row["client"], row.get("traffic") or {}
        if not row["inboundIds"] or not client["enable"] or 0 < client["expiryTime"] <= now:
            continue
        if 0 < client["totalGB"] <= traffic.get("up", 0) + traffic.get("down", 0):
            continue
        pin = client["subId"]
        port, prefix = subscription
        try:
            require(request_local_subscription(domain, 443, BACKEND_PREFIX + pin)
                    and request_local_subscription(domain, port, prefix + pin),
                    "Локальная HTTPS-проверка старой или новой подписки не прошла.")
        except (OSError, http.client.HTTPException):
            raise RestoreError("Локальная HTTPS-проверка старой или новой подписки не прошла.") from None
        return True
    return False


def restore(archive, identity, config, nodes, *, inbound_map=None, apply=False, preflight=None,
            panel=None, scratch_dir=None, verify_public=False):
    """Return a private-data-free plan, optionally applying it through the local panel.

    ``preflight(plan)`` must install and verify any planned nginx snippets before
    panel writes. Call with the main configuration lock held and bot writes paused.
    ``verify_public`` opts into local HTTPS reads with the original hostname/SNI.
    """
    try:
        manifest, clients, has_bot = open_backup(archive, identity, scratch_dir)
        profiles = validate_profiles(manifest)
        domain = config.get("domain")
        require(isinstance(domain, str) and len(domain) <= 253 and DOMAIN.fullmatch(domain),
                "Новый BH22 должен быть установлен для исходного публичного домена.")
        base = manifest.get("subscription_base")
        subscription = source_url(base, domain)
        if panel is None:
            panel = Panel(config)
            panel.login()
        targets = target_nodes(nodes, panel, domain)
        mapping = map_profiles(profiles, targets, inbound_map)
        wanted = restore_clients(clients, mapping)
        host_additions, nginx_files = plan_hosts(panel, profiles, targets, mapping, domain, subscription)
        pending = reconcile_clients(panel, wanted)
        plan = {"subscription_base": base, "clients": len(wanted), "clients_to_import": len(pending),
                "already_present": len(wanted) - len(pending), "host_groups_to_add": len(host_additions),
                "bot_snapshot_present": has_bot, "inbound_map": mapping, "nginx_files": nginx_files,
                "applied": False, "imported": 0, "subscription_http_verified": False}
        if not apply:
            return plan
        require(not nginx_files or preflight is not None, "Сначала примените и проверьте совместимые маршруты nginx.")
        if preflight is not None:
            preflight(plan)
        for host in host_additions:
            panel.api("hosts/add", "POST", host)
        # A failed import may have inserted some clients. Never replay existing rows over live state.
        for offset in range(0, len(pending), 100):
            batch = reconcile_clients(panel, pending[offset:offset + 100])
            if not batch:
                continue
            result = panel.api("clients/import", "POST", {"data": json.dumps(batch, separators=(",", ":"))})
            require(isinstance(result, dict) and result.get("created") == len(batch) and not result.get("skipped"),
                    "3X-UI применила импорт частично. Проверьте результат и повторите восстановление.")
            plan["imported"] += len(batch)
        require(not reconcile_clients(panel, wanted), "После импорта не все клиенты подтверждены в 3X-UI.")
        require(not plan_hosts(panel, profiles, targets, mapping, domain, subscription)[0],
                "После импорта не все старые публичные профили подтверждены в 3X-UI.")
        plan["applied"] = True
        if verify_public:
            plan["subscription_http_verified"] = check_subscription_http(domain, subscription, wanted)
        return plan
    except (PanelError, OSError, TypeError, KeyError, ValueError):
        raise RestoreError("Не удалось завершить восстановление BH22. Проверьте архив и состояние 3X-UI.") from None
