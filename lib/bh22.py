"""BH22 setup and administration on the main server."""

import argparse
import base64
import contextlib
import copy
import fcntl
import getpass
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import sqlite3
import subprocess
import sys
import tarfile
import time
import urllib.parse
import uuid

from panel import Panel, PanelError


ETC = Path("/etc/bh22")
STATE = Path("/var/lib/bh22")
CODE = Path("/opt/bh22")
UNITS = Path("/etc/systemd/system")
NODES = ETC / "nodes.json"
SELECTOR = "bh22-selector.service"
PROXY = "bh22-telegram-proxy.service"
BOT = "bh22-telegram-bot.service"
BACKUP_TIMER = "bh22-backup.timer"
BACKUP_SETTINGS = ETC / "daily-backup.json"
BACKUP_ARCHIVES = STATE / "backups"
RECOVERY_IDENTITY = Path("/root/bh22-recovery.agekey")
AGE_RECIPIENT = re.compile(r"age1[a-z0-9]{58}")
TAILCAT = str(CODE / "bin/tailcat")
XRAY = str(CODE / "bin/xray")
RELAY = re.compile(r"(?:[a-z0-9-]+\.(?:tailscale\.com|tailcat\.dev)|tc303a\.ipn\.dev)")
ADDRESS = re.compile(r"tc[A-Za-z0-9_-]{40,4096}")
TOKEN = re.compile(r"[0-9]+:[A-Za-z0-9_-]{15,120}")
SSH_PUB = re.compile(r"ssh-ed25519 [A-Za-z0-9+/=]{50,100}")
CONFIG_LOCK = ETC / ".configuration.lock"


class Failure(RuntimeError):
    pass


def read_json(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if default is not None:
            return default
        raise


def save(path, content, mode=0o600):
    data = content.encode() if isinstance(content, str) else content
    pending = path.with_name(path.name + ".pending")
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as file:
        os.fchmod(file.fileno(), mode)
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    pending.replace(path)


def save_json(path, content):
    save(path, json.dumps(content, ensure_ascii=False, indent=2) + "\n")


def run(argv, timeout=50, payload=None, required=True):
    try:
        result = subprocess.run(argv, input=payload, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Failure(f"Операция {Path(argv[0]).name} недоступна или превысила время ожидания.") from None
    if required and result.returncode:
        raise Failure(f"Операция {Path(argv[0]).name} завершилась с ошибкой {result.returncode}.")
    return result


def systemctl(*args, required=True):
    return run(["/usr/bin/systemctl", *args], required=required)


def active(unit):
    return systemctl("is-active", "--quiet", unit, required=False).returncode == 0


def config():
    cfg = read_json(ETC / "main.json")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,250}[a-z0-9]", cfg["domain"]):
        raise Failure("Некорректное доменное имя в настройках.")
    return cfg


def nodes():
    return read_json(NODES, [])


def new_ssh_key(name):
    private = ETC / name
    if not private.exists():
        run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private)])
    value = " ".join(private.with_suffix(".pub").read_text(encoding="ascii").split()[:2])
    if not SSH_PUB.fullmatch(value):
        raise Failure("Некорректный служебный SSH-ключ.")
    return value


def write_unit(name, description, executable, extra="", dependencies="network-online.target"):
    body = (
        "[Unit]\n"
        f"Description={description}\nWants=network-online.target\nAfter={dependencies}\n\n"
        "[Service]\nType=exec\nUMask=0077\n"
        f"ExecStart={executable}\n"
        "Restart=on-failure\nRestartSec=4s\n"
        f"{extra}\n[Install]\nWantedBy=multi-user.target\n"
    )
    path = UNITS / name
    if not path.exists() or path.read_text(encoding="utf-8") != body:
        save(path, body, 0o644)


def init():
    config()
    for folder in (ETC, STATE):
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in ("agent-key", "jump-key"):
        new_ssh_key(name)
    if not (ETC / "known_hosts").exists():
        save(ETC / "known_hosts", "")
    if not NODES.exists():
        save_json(NODES, [])
    write_unit(SELECTOR, "BH22 per-region DERP selector",
               f"/usr/bin/python3 {CODE}/derp-failover/route_manager.py --config {ETC}/controller.json --state {STATE}/failover",
               "NoNewPrivileges=true\n")
    write_unit(PROXY, "BH22 private Telegram CONNECT proxy",
               f"{XRAY} run -c {ETC}/telegram-proxy.json",
               "NoNewPrivileges=true\nStandardOutput=null\n")
    python = CODE / "venv/bin/python"
    if not python.exists():
        python = Path("/usr/bin/python3")
    credentials = "\n".join(f"LoadCredential={name}:{ETC}/{name}" for name in (
        "telegram-token", "bot-settings", "panel-access", "proxy-auth", "inbound-ports"
    ))
    write_unit(BOT, "BH22 private Telegram subscription bot", f"{python} {CODE}/telegram-bot/bot.py",
               "DynamicUser=yes\nStateDirectory=bh22-bot\nNoNewPrivileges=true\n" + credentials + "\n",
               "network-online.target bh22-panel.service bh22-telegram-proxy.service")
    install_backup_schedule()


def decode_code(value):
    if not value.startswith("BH22.") or len(value) > 16384:
        raise Failure("Ожидается одноразовый код с префиксом BH22.")
    try:
        encoded = value[5:]
        if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded):
            raise ValueError
        data = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
        identity = str(uuid.UUID(data["vless_id"]))
        country = data["country"]
        label = data["label"].strip()
        allowed = (
            data["v"] == 1 and re.fullmatch(r"[A-Z]{2}", country)
            and 1 <= len(label) <= 48 and not any(ord(c) < 32 for c in label)
            and ADDRESS.fullmatch(data["address"]) and re.fullmatch(r"[A-Za-z0-9_-]{24,192}", data["token"])
            and RELAY.fullmatch(data["relay"]) and data["bootstrap_port"] == 10423 and data["egress_port"] == 29822
        )
        if not allowed:
            raise ValueError
        if data.get("host") and not ipaddress.IPv4Address(data["host"]).is_global:
            raise ValueError
        return {**data, "label": label, "vless_id": identity}
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
        raise Failure("Код ноды повреждён или передан не полностью.") from None


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_tcp(port, process=None):
    for _ in range(50):
        if process is not None and process.poll() is not None:
            break
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.15)
    raise Failure("Локальный туннель не открыл порт.")


def node_key(node):
    directory = ETC / "keys" / node["id"]
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = directory / "tailcat/keys/client.private.json"
    public = directory / "public-key"
    if not public.exists():
        result = run(["/usr/bin/env", f"XDG_CONFIG_HOME={directory}", TAILCAT,
                      "genkey", "--client", "--force", "--key", "client"])
        found = re.search(rb"nodekey:[a-f0-9]{64}", result.stdout)
        if not found or not key.is_file():
            raise Failure("Не удалось создать ключ Tailcat для главного сервера.")
        save(public, found[0])
    return key, public.read_text(encoding="ascii").strip()


def pair(node, data, client_public):
    if type(data.get("expires_at")) is not int or data["expires_at"] < time.time():
        raise Failure("Срок действия кода истёк. Получите новый код на ноде.")
    port = free_port()
    with subprocess.Popen(
        [TAILCAT, "forward", "--key=new", "--bind", "127.0.0.1", data["address"], f"{port}:10423"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as tunnel:
        try:
            wait_tcp(port, tunnel)
            payload = {
                "token": data["token"], "client_key": client_public,
                "agent_key": new_ssh_key("agent-key"), "jump_key": new_ssh_key("jump-key"),
            }
            for attempt in range(3):
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
                try:
                    connection.request("POST", "/pair", json.dumps(payload).encode(),
                                       {"Content-Type": "application/json"})
                    response = connection.getresponse()
                    answer = json.loads(response.read(8192))
                    if response.status != 200 or not isinstance(answer, dict) or answer.get("ok") is not True:
                        raise Failure("Нода не приняла код. Получите новый код на ноде.")
                    break
                except (OSError, http.client.HTTPException, ValueError):
                    if attempt == 2:
                        raise Failure("Нода не ответила через DERP. Проверьте её мастер подключения.") from None
                    time.sleep(2)
                finally:
                    connection.close()
        finally:
            tunnel.terminate()
    if (answer.get("region") != data["relay"] or str(answer.get("vless_id")) != node["id_vless"]
            or answer.get("egress_port") != 29822
            or not ADDRESS.fullmatch(answer.get("address", ""))
            or not SSH_PUB.fullmatch(answer.get("ssh_host_key", ""))):
        raise Failure("Нода вернула неполные данные для постоянного туннеля.")
    return {"address": answer["address"], "ssh_host_key": answer["ssh_host_key"]}


def registry(data, known):
    found = next((node for node in known if node["id_vless"] == data["vless_id"]), None)
    if found:
        return found
    serial = 1 + max((d["serial"] for d in known), default=0)
    if serial > 60:
        raise Failure("Достигнут предел в 60 локальных выходов.")
    base = data["country"].lower()
    name = base if all(n["id"] != base for n in known) else f"{base}-{serial}"
    return {
        "id": name, "serial": serial, "country": data["country"], "label": data["label"],
        "id_vless": data["vless_id"], "relay": data["relay"], "ssh_host": data.get("host", ""),
        "path": f"/xhttp/{name}/", "inbound_port": 31000 + serial, "selector_port": 32000 + serial,
        "primary_port": 33000 + serial, "control_port": 34000 + serial, "stage": "new",
    }


def known_hosts(items):
    lines = [f"{n['id']} {n['ssh_host_key']}" for n in items if n.get("ssh_host_key")]
    save(ETC / "known_hosts", "\n".join(lines) + "\n")


def primary_service(node):
    unit = f"bh22-primary-{node['id']}.service"
    write_unit(unit, f"BH22 primary Tailcat {node['id']}",
               f"/usr/bin/python3 {CODE}/lib/bh22.py run-primary {node['id']}",
               "NoNewPrivileges=true\nStandardOutput=null\nStandardError=null\n")
    systemctl("daemon-reload")
    systemctl("enable", "--now", unit)


def primary_exec(node_id):
    node = next(n for n in nodes() if n["id"] == node_id)
    private, _ = node_key(node)
    args = [TAILCAT, "forward", "--key", str(private), "--bind", "127.0.0.1",
            node["address"], f"{node['primary_port']}:29822", f"{node['control_port']}:10422"]
    os.execve(TAILCAT, args, {**os.environ, "TS_DEBUG_ALWAYS_USE_DERP": "true"})


def outbound(node):
    return {
        "protocol": "vless", "tag": "bh22-" + node["id"],
        "settings": {"vnext": [{"address": "127.0.0.1", "port": node["selector_port"],
                               "users": [{"id": node["id_vless"], "encryption": "none"}]}]},
        "streamSettings": {"network": "raw", "security": "none"},
    }


def region_name(relay):
    if relay == "tc303a.ipn.dev":
        return "fra"
    match = re.fullmatch(r"derp([0-9]+)[a-z]*\.tailscale\.com", relay)
    regions = {4: "fra", 7: "lon", 14: "ams", 18: "par", 19: "mad", 22: "waw", 28: "hel"}
    return regions.get(int(match[1]), relay) if match else relay


def selector_config(items):
    entries = [
        {"id": n["id"], "country": n["country"], "primary_region": region_name(n["relay"]),
         "primary_relay": n["relay"], "primary_port": n["primary_port"], "primary_control_port": n["control_port"],
         "egress_port": 29822, "listen": n["selector_port"], "outbound": outbound(n),
         "ssh_host": n["ssh_host"]}
        for n in items if n.get("address")
    ]
    save_json(ETC / "controller.json", {
        "tailcat": TAILCAT, "xray": XRAY, "routes": entries,
        "ssh": {"agent_key": str(ETC / "agent-key"), "jump_key": str(ETC / "jump-key"),
                "known_hosts": str(ETC / "known_hosts")},
    })
    systemctl("enable", "--now", SELECTOR)


def sync_jump_targets(items):
    eligible = [n for n in items if n.get("address")]
    for node in eligible:
        targets = [n["ssh_host"] + ":22" for n in eligible if n is not node and n.get("ssh_host")]
        request = json.dumps({"action": "set_jump_targets", "targets": targets}).encode()
        result = run([
            "/usr/bin/ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR",
            "-o", f"HostKeyAlias={node['id']}", "-o", f"UserKnownHostsFile={ETC}/known_hosts",
            "-i", str(ETC / "agent-key"), "-p", str(node["control_port"]), "root@127.0.0.1",
        ], timeout=15, payload=request, required=False)
        if result.returncode:
            print(f"Для {node['label']} пока доступно только управление по собственным туннелям.", file=sys.stderr)


def wait_pool(node):
    health = STATE / "failover" / node["id"] / "health.json"
    print("Жду, пока нода подтвердит страну выхода и три канала DERP…", flush=True)
    for _ in range(55):
        status = read_json(health, {})
        if status.get("active_ok") and len(status.get("ready", [])) >= 3 and time.time() - status.get("checked", 0) <= 120:
            return
        time.sleep(5)
    raise Failure("Пул ещё формируется. Нода сохранена. Повторите команду bh22 resume, когда появятся три рабочих пути.")


def put_nginx(node):
    path = ETC / "nginx-routes" / (node["id"] + ".conf")
    text = f"""location ^~ {node['path']} {{
    access_log off;
    client_max_body_size 0;
    grpc_read_timeout 300s;
    grpc_send_timeout 300s;
    grpc_set_header Host $host;
    grpc_pass grpc://127.0.0.1:{node['inbound_port']};
}}
"""
    previous = path.read_bytes() if path.exists() else None
    save(path, text, 0o644)
    if run(["/usr/sbin/nginx", "-t"], required=False).returncode:
        if previous is None:
            path.unlink(missing_ok=True)
        else:
            save(path, previous, 0o644)
        raise Failure("Nginx не принял новый вход. Конфигурация восстановлена.")
    systemctl("reload", "nginx")


def add_outbound(panel, node, inbound):
    template, url = panel.template()
    updated = copy.deepcopy(template)
    tag = "bh22-" + node["id"]
    updated["outbounds"] = [out for out in updated["outbounds"] if out.get("tag") != tag] + [outbound(node)]
    routing = updated.setdefault("routing", {})
    routing["rules"] = [{"type": "field", "inboundTag": [inbound["tag"]], "outboundTag": tag}] + [
        rule for rule in routing.get("rules", []) if rule.get("outboundTag") != tag
    ]
    if template != updated:
        panel.write_template(updated, url)


def verify_bot_token(token, proxy):
    authorization = base64.b64encode(f"{proxy['user']}:{proxy['password']}".encode()).decode("ascii")
    for attempt in range(3):
        connection = http.client.HTTPSConnection("127.0.0.1", 29631, timeout=12, context=ssl.create_default_context())
        connection.set_tunnel("api.telegram.org", 443, headers={"Host": "api.telegram.org:443",
                                                               "Proxy-Authorization": "Basic " + authorization})
        try:
            connection.request("POST", f"/bot{token}/getMe", "{}",
                               {"Host": "api.telegram.org", "Content-Type": "application/json"})
            response = connection.getresponse()
            payload = json.loads(response.read(8192))
            if isinstance(payload, dict) and payload.get("ok") is True:
                return
            if response.status in (401, 404):
                raise Failure("Telegram отклонил токен. Проверьте его через BotFather.")
        except (OSError, ValueError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        if attempt < 2:
            time.sleep(1)
    raise Failure("Не удалось подтвердить Telegram через региональный выход.")


def configure_bot(items, config):
    enabled = [n for n in items if n.get("stage") == "active"]
    if not enabled:
        return
    proxy_file = ETC / "proxy-auth"
    proxy = read_json(proxy_file, {})
    if not proxy:
        proxy = {"user": "bh22-bot", "password": secrets.token_urlsafe(24)}
        save_json(proxy_file, proxy)
    chosen = enabled[0]
    xray = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"listen": "127.0.0.1", "port": 29631, "tag": "telegram", "protocol": "http",
             "settings": {"accounts": [proxy], "allowTransparent": False}},
        ],
        "outbounds": [{"protocol": "blackhole", "tag": "deny"}, outbound(chosen)],
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "inboundTag": ["telegram"], "domain": ["full:api.telegram.org"], "port": "443",
             "outboundTag": "bh22-" + chosen["id"]},
        ]},
    }
    path = ETC / "telegram-proxy.json"
    was = read_json(path, {})
    if was != xray:
        save_json(path, xray)
        run([XRAY, "run", "-test", "-c", str(path)])
        systemctl("enable", PROXY)
        systemctl("restart", PROXY)
    elif not active(PROXY):
        systemctl("enable", "--now", PROXY)
    verify_bot_token((ETC / "telegram-token").read_text(encoding="ascii").strip(), proxy)
    parsed = urllib.parse.urlsplit(config["panel_url"])
    save_json(ETC / "panel-access", {"path": parsed.path, "username": config["panel_username"],
                                     "password": config["panel_password"]})
    save_json(ETC / "bot-settings", {"first_admin": config["admin_id"], "subscription_base": config["subscription_url"]})
    save_json(ETC / "inbound-ports", [n["inbound_port"] for n in enabled])
    systemctl("enable", BOT)
    systemctl("restart", BOT)


def backup_settings():
    current = config()
    settings = read_json(BACKUP_SETTINGS, {})
    recipient = settings.get("recipient")
    if not recipient:
        entered = ""
        if sys.stdin.isatty():
            entered = input("Публичный ключ age для бэкапов [Enter — создать ключ восстановления]: ").strip()
        if entered:
            recipient = entered
        else:
            if not RECOVERY_IDENTITY.exists():
                run(["/usr/bin/age-keygen", "-o", str(RECOVERY_IDENTITY)])
            recipient = run(["/usr/bin/age-keygen", "-y", str(RECOVERY_IDENTITY)]).stdout.decode("ascii").strip()
            print(f"Ключ восстановления: {RECOVERY_IDENTITY}. Скопируйте его через SSH и храните отдельно.")
    if not AGE_RECIPIENT.fullmatch(recipient):
        raise Failure("Нужен публичный ключ age, начинающийся с age1.")
    return {
        **settings, "recipient": recipient, "db_path": str(STATE / "panel/x-ui.db"),
        "archive_dir": str(BACKUP_ARCHIVES), "chat_id": current["admin_id"],
        "telegram_token_path": str(ETC / "telegram-token"),
        "proxy_auth_path": str(ETC / "proxy-auth"), "proxy_port": 29631,
        "subscription_base": current["subscription_url"], "panel_config_path": str(ETC / "main.json"),
        "bot_db_path": "/var/lib/bh22-bot/bot.sqlite3",
    }


def install_backup_schedule():
    BACKUP_ARCHIVES.mkdir(mode=0o700, parents=True, exist_ok=True)
    save_json(BACKUP_SETTINGS, backup_settings())
    save(UNITS / "bh22-backup.service", f"""[Unit]
Description=Encrypted BH22 database backup to Telegram
Wants=network-online.target
After=network-online.target bh22-panel.service bh22-telegram-proxy.service
ConditionPathExists={ETC}/proxy-auth

[Service]
Type=oneshot
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
TimeoutStartSec=5min
ExecStart=/usr/bin/python3 {CODE}/lib/daily_backup.py --config {BACKUP_SETTINGS} send
Restart=on-failure
RestartSec=5min
""", 0o644)
    save(UNITS / BACKUP_TIMER, """[Unit]
Description=BH22 daily backup at 01:00 Moscow time

[Timer]
OnCalendar=*-*-* 01:00:00 Europe/Moscow
AccuracySec=1s
Persistent=true
Unit=bh22-backup.service

[Install]
WantedBy=timers.target
""", 0o644)
    systemctl("daemon-reload")
    systemctl("enable", "--now", BACKUP_TIMER)


def backup():
    if not BACKUP_SETTINGS.exists():
        raise Failure("Сначала подготовьте сервер командой bh22 init.")
    result = run(["/usr/bin/python3", str(CODE / "lib/daily_backup.py"), "--config", str(BACKUP_SETTINGS), "create"],
                 timeout=180, required=False)
    if result.returncode:
        raise Failure("Не удалось создать зашифрованную копию. Проверьте панель и параметры backup.")
    path = result.stdout.decode("utf-8", errors="replace").strip().splitlines()
    if path:
        print(f"Зашифрованный ZIP: {path[-1]}")


def backup_status():
    print(f"Ежедневная копия в Telegram, 01:00 МСК: {'включена' if active(BACKUP_TIMER) else 'требует внимания'}.")
    last = sorted(BACKUP_ARCHIVES.glob("*.zip"))
    if last:
        print(f"Последний локальный архив: {last[-1]}")
    if RECOVERY_IDENTITY.is_file():
        print(f"Ключ восстановления: {RECOVERY_IDENTITY}. Храните отдельную копию вне этого сервера.")


def backup_before_node_change():
    import tempfile
    from daily_backup import open_database, snapshot

    BACKUP_ARCHIVES.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = f"bh22-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{secrets.token_hex(2)}.tar.gz"
    with tempfile.TemporaryDirectory(prefix=".rollback-", dir=BACKUP_ARCHIVES) as scratch:
        staged = Path(scratch) / name
        with tarfile.open(staged, "w:gz") as archive:
            for folder in (ETC, STATE / "failover"):
                if folder.exists():
                    archive.add(folder, arcname=str(folder).lstrip("/"),
                                filter=lambda entry: None if entry.name.endswith((".pending", ".new", ".log")) else entry)
            for source in (STATE / "panel/x-ui.db", Path("/var/lib/bh22-bot/bot.sqlite3")):
                if source.is_file():
                    copy = Path(scratch) / source.name
                    with contextlib.closing(open_database(source)) as original:
                        snapshot(original, copy)
                    archive.add(copy, arcname=str(source).lstrip("/"))
        staged.chmod(0o600)
        staged.replace(BACKUP_ARCHIVES / name)


def apply_restore_nginx(plan):
    allowed = {
        Path("/etc/bh22/nginx-routes/00-restore-legacy.conf"),
        Path("/etc/nginx/conf.d/bh22-restore-legacy.conf"),
    }
    saved = {}
    try:
        for name, text in plan.get("nginx_files", {}).items():
            path = Path(name)
            if path not in allowed or not isinstance(text, str) or path.is_symlink():
                raise Failure("Небезопасный путь конфигурации при восстановлении.")
            saved[path] = path.read_bytes() if path.exists() else None
            save(path, text, 0o644)
        if saved:
            run(["/usr/sbin/nginx", "-t"])
            systemctl("reload", "nginx")
    except BaseException:
        for path, previous in saved.items():
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                save(path, previous, 0o644)
        if saved:
            systemctl("reload", "nginx", required=False)
        raise


def restore_panel_subscription_base(base):
    panel_db = (STATE / "panel/x-ui.db").as_uri() + "?mode=rw"
    with contextlib.closing(sqlite3.connect(panel_db, uri=True, timeout=10)) as db, db:
        updated = db.execute("UPDATE settings SET value = ? WHERE key = 'subURI'", (base,))
        if not updated.rowcount:
            db.execute("INSERT INTO settings (key, value) VALUES ('subURI', ?)", (base,))


def restore_backup(archive=None, identity=None):
    from restore_backup import RestoreError, restore

    archive = Path(archive or input("Путь к зашифрованному ZIP-архиву: ").strip()).expanduser()
    default = str(RECOVERY_IDENTITY) if RECOVERY_IDENTITY.is_file() else ""
    identity = Path(identity or input(f"Путь к ключу age [{default or 'укажите файл'}]: ").strip() or default).expanduser()
    try:
        with configuration_lock():
            current = config()
            inventory = nodes()
            plan = restore(archive, identity, current, inventory, apply=False)
            print(f"В архиве клиентов: {plan['clients']}. Будет добавлено: {plan['clients_to_import']}.")
            if input("Введите ВОССТАНОВИТЬ для применения: ").strip() != "ВОССТАНОВИТЬ":
                print("Восстановление отменено.")
                return
            backup()
            was_running = active(BOT)
            if was_running:
                systemctl("stop", BOT)
            try:
                outcome = restore(archive, identity, current, inventory, apply=True,
                                  preflight=apply_restore_nginx, verify_public=True)
                current["subscription_url"] = outcome["subscription_base"]
                restore_panel_subscription_base(current["subscription_url"])
                save_json(ETC / "main.json", current)
                install_backup_schedule()
                configure_bot(inventory, current)
            except BaseException:
                if was_running:
                    systemctl("start", BOT, required=False)
                raise
    except sqlite3.Error:
        raise Failure("Не удалось сохранить исходный адрес подписки в 3X-UI. Повторите восстановление.") from None
    except RestoreError as error:
        raise Failure(str(error)) from None
    print(f"Восстановлено клиентов: {outcome['clients']}. Исходный адрес подписки сохранён.")
    if outcome["subscription_http_verified"]:
        print("Проверены исходный и новый HTTPS-маршруты подписки.")


def backup_menu():
    while True:
        print("\nBH22 · Резервное копирование\n"
              "  1  Состояние ежедневной копии\n"
              "  2  Создать защищённый ZIP\n"
              "  3  Восстановить из ZIP\n"
              "  0  Назад")
        choice = input("> ").strip()
        if choice in ("0", "q"):
            return
        commands = {"1": backup_status, "2": backup, "3": restore_backup}
        if choice in commands:
            try:
                commands[choice]()
            except Failure as error:
                print(error, file=sys.stderr)


@contextlib.contextmanager
def configuration_lock():
    with CONFIG_LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def publish(node, items):
    if node.get("stage") == "active":
        configure_bot(items, config())
        print(f"Нода «{node['label']}» уже подключена.")
        return
    if not node.get("address"):
        raise Failure("Сначала нужен код ноды. Откройте bh22 add-node.")
    known_hosts(items)
    primary_service(node)
    wait_tcp(node["control_port"])
    selector_config(items)
    sync_jump_targets(items)
    wait_pool(node)
    cfg = config()
    backup_before_node_change()
    panel = Panel(cfg)
    panel.login()
    inbound = panel.inbound(node, cfg["domain"])
    node["inbound_id"] = inbound["id"]
    save_json(NODES, items)
    put_nginx(node)
    add_outbound(panel, node, inbound)
    panel.host(node, cfg["domain"])
    was_running = active(BOT)
    if was_running:
        systemctl("stop", BOT)
    try:
        linked = panel.attach_existing(node["inbound_id"])
        panel.enable(node["inbound_id"])
        node["stage"] = "active"
        save_json(NODES, items)
        configure_bot(items, cfg)
    except BaseException:
        if was_running:
            systemctl("start", BOT, required=False)
        raise
    print(f"Нода «{node['label']}» добавлена. Обновлено подписок: {linked}. Адреса ссылок сохранены.")


def add_node():
    raw = getpass.getpass("Вставьте одноразовый код BH22 и нажмите Enter: ").strip()
    data = decode_code(raw)
    with configuration_lock():
        items = nodes()
        node = registry(data, items)
        if node not in items:
            items.append(node)
            save_json(NODES, items)
        if not node.get("address"):
            _, public = node_key(node)
            node.update(pair(node, data, public))
            node["stage"] = "paired"
            save_json(NODES, items)
        publish(node, items)


def resume():
    with configuration_lock():
        items = nodes()
        pending = [node for node in items if node.get("stage") == "paired"]
        if not pending:
            print("Нет незавершённых подключений. Для новой ноды используйте bh22 add-node.")
        for node in pending:
            publish(node, items)


def show_https_status():
    domain = config()["domain"]
    tls = ssl.create_default_context()
    tls.set_alpn_protocols(["h2"])
    try:
        with socket.create_connection(("127.0.0.1", 443), timeout=4) as connection:
            with tls.wrap_socket(connection, server_hostname=domain) as https:
                certificate = https.getpeercert()
                expiry = ssl.cert_time_to_seconds(certificate["notAfter"])
                display = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(expiry))
                protocol = "HTTP/2" if https.selected_alpn_protocol() == "h2" else "HTTP/2 недоступен"
        print(f"HTTPS: сертификат действует до {display} · {protocol}")
    except (OSError, KeyError, ValueError):
        print("HTTPS: не удалось подтвердить сертификат на локальном порту 443.")
    timer_enabled = systemctl("is-enabled", "--quiet", "certbot.timer", required=False).returncode == 0
    renewal = "включено" if timer_enabled and active("certbot.timer") else "требует внимания"
    print(f"Автопродление Let’s Encrypt: {renewal} (certbot.timer)")


def status():
    show_https_status()
    records = nodes()
    if not records:
        print("Ноды ещё не подключены. На зарубежном сервере запустите install-node.sh, затем выберите «Добавить ноду».")
    for n in records:
        data = read_json(STATE / "failover" / n["id"] / "health.json", {})
        available = len(data.get("ready", []))
        health = "работает" if data.get("active_ok") and time.time() - data.get("checked", 0) <= 120 else "ожидает проверки"
        if n["stage"] != "active":
            health = "подключается"
        print(f"{n['label']:<20} {n['country']}   DERP: {available}/5   {health}")
    print(f"Telegram-бот: {'запущен' if active(BOT) else 'ожидает запуска'}")
    if active(BOT):
        print("Для выдачи подписки откройте бота в Telegram и отправьте /start.")


def bot_token():
    token = getpass.getpass("Новый токен Telegram-бота: ").strip()
    if not TOKEN.fullmatch(token):
        raise Failure("Telegram-токен имеет неверный формат.")
    with configuration_lock():
        current = nodes()
        if active(PROXY):
            verify_bot_token(token, read_json(ETC / "proxy-auth"))
        token_file = ETC / "telegram-token"
        previous = token_file.read_bytes()
        was_running = active(BOT)
        save(token_file, token + "\n")
        try:
            configure_bot(current, config())
        except BaseException:
            save(token_file, previous)
            if was_running:
                systemctl("restart", BOT, required=False)
            raise
    print("Токен сохранён. Если выход уже подключён, бот перезапущен.")


def menu():
    while True:
        title = "\033[1;36mBH22 · Управление сетью\033[0m" if sys.stdout.isatty() else "BH22 · Управление сетью"
        print(f"\n{title}\n"
              "  1  Состояние выходов и HTTPS\n  2  Добавить ноду\n  3  Продолжить подключение\n"
              "  4  Сменить токен Telegram-бота\n  5  Резервное копирование\n  0  Выход")
        choice = input("> ").strip()
        operations = {"1": status, "2": add_node, "3": resume, "4": bot_token, "5": backup_menu}
        if choice in ("0", "q"):
            return
        if choice in operations:
            try:
                operations[choice]()
            except (Failure, PanelError) as error:
                print(error, file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(prog="bh22", description="Управление выходами и подписками BH22")
    parser.add_argument("command", nargs="?", default="menu",
                        choices=["menu", "init", "status", "add-node", "resume", "bot-token", "backup", "backups", "restore", "run-primary"])
    parser.add_argument("node", nargs="?")
    parser.add_argument("identity", nargs="?")
    args = parser.parse_args()
    try:
        if os.geteuid():
            raise Failure("Запустите команду через sudo.")
        os.umask(0o077)
        if args.command == "run-primary":
            primary_exec(args.node)
        elif args.command == "restore":
            restore_backup(args.node, args.identity)
        else:
            jobs = {"init": init, "menu": menu, "status": status, "add-node": add_node, "resume": resume,
                    "bot-token": bot_token, "backup": backup, "backups": backup_menu}
            jobs[args.command]()
        return 0
    except (Failure, PanelError) as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, RuntimeError, EOFError) as error:
        print(f"Операция прервана ({type(error).__name__}). Настройки можно проверить через bh22 status.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
