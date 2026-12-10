"""Bootstrap and enroll a BH22 egress node over a private Tailcat tunnel."""

import base64
import contextlib
import concurrent.futures
import fcntl
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen
import uuid


STATE = Path("/var/lib/bh22")
CONFIG = Path("/etc/bh22")
TAILCAT = "/opt/bh22/bin/tailcat"
AGENT = "/opt/ru-edge-failover/relay_agent.py"
PYTHON = "/usr/bin/python3"
HELPER = "/opt/bh22/lib/node_pair.py"
SYSTEMCTL = "/usr/bin/systemctl"
SSHD = "/usr/sbin/sshd"
NODE = STATE / "node.json"
BOOTSTRAP = STATE / "bootstrap"
CLAIM = STATE / "claimed.json"
RESULT = STATE / "paired.json"
JUMP_TARGETS = STATE / "jump-targets.json"
AUTHORIZED_KEYS = CONFIG / "management.authorized_keys"
SSH_CONFIG = Path("/etc/ssh/sshd_config")
EGRESS_PORT = 29822
HTTP_PORT = 29823
BOOTSTRAP_PORT = 10423
PAIR_TTL = 1800
MAX_REQUEST = 4096
FRA_HOST = "tc303a.ipn.dev"
EUROPE = {"ams", "fra", "hel", "lhr", "mad", "nue", "par", "waw"}
MAPS = ("https://tailcat.dev/derpmap.json", "https://controlplane.tailscale.com/derpmap/default")
BLOCKED_DESTINATIONS = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0:0/96",
    "64:ff9b::/96", "64:ff9b:1::/48", "fc00::/7", "fe80::/10", "ff00::/8",
]
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DNS_NAME = re.compile(rf"{DNS_LABEL}(?:\.{DNS_LABEL})+")
NODE_KEY = re.compile(r"nodekey:[0-9a-f]{64}")
TC_ADDRESS = re.compile(r"tc[A-Za-z0-9_-]{20,2048}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
SSH_BEGIN = "# BEGIN BH22 management (loopback only)"
SSH_END = "# END BH22 management"


class PairError(Exception):
    """A failure safe to return to a caller."""


def atomic_write(path, data, mode=0o600):
    fd, temporary = tempfile.mkstemp(prefix=".bh22-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def save_json(path, data):
    atomic_write(path, json.dumps(data, separators=(",", ":")).encode() + b"\n")


def load_json(path):
    with path.open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise PairError("private state exceeds size limit")
    return json.loads(raw)


@contextlib.contextmanager
def state_lock():
    fd = os.open(STATE / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        yield


def command(arguments, *, payload=None, output=False, timeout=25, env=None):
    source = {"stdin": subprocess.DEVNULL} if payload is None else {"input": payload}
    try:
        result = subprocess.run(
            arguments, check=True, timeout=timeout, env=env, **source,
            stdout=subprocess.PIPE if output else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        raise PairError("required local command failed") from None
    return result.stdout


def systemctl(*arguments):
    command([SYSTEMCTL, *arguments])


def tailcat_env(home):
    return {"PATH": "/usr/bin:/bin", "XDG_CONFIG_HOME": str(home), "TS_DEBUG_ALWAYS_USE_DERP": "true"}


def allowed_relay(host):
    return isinstance(host, str) and len(host) <= 253 and DNS_NAME.fullmatch(host) and (
        host == FRA_HOST or host.endswith((".tailscale.com", ".tailcat.dev"))
    )


def relay_candidates():
    for url in MAPS:
        try:
            with urlopen(url, timeout=6) as response:
                raw = response.read(1_048_577)
                if response.geturl() != url or len(raw) > 1_048_576:
                    continue
            regions = json.loads(raw)["Regions"].values()
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
        for region in regions:
            if not region or region.get("RegionCode") not in EUROPE:
                continue
            for node in region.get("Nodes", []):
                host = (node or {}).get("HostName", "")
                if allowed_relay(host) and not node.get("STUNOnly") and (node.get("DERPPort") or 443) == 443:
                    yield region["RegionCode"], host


def relay_available(host):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=3) as connection:
            with context.wrap_socket(connection, server_hostname=host) as tls:
                tls.sendall(f"GET /derp HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n".encode("ascii"))
                with tls.makefile("rb") as stream:
                    first = stream.readline(512).split()
                    if len(first) < 2 or first[1] != b"101":
                        return False
                    for _ in range(25):
                        header = stream.readline(2048)
                        if not header:
                            return False
                        if header == b"\r\n":
                            frame = stream.read(5)
                            return len(frame) == 5 and frame[0] == 1
        return False
    except OSError:
        return False


def resolve_relay(requested):
    name = requested.strip().lower().rstrip(".")
    if name in {"fra", FRA_HOST}:
        return FRA_HOST
    if name == "auto":
        # The default is the Tailcat European relay. Try the official catalog
        # only if this node cannot establish a valid DERP connection to it.
        if relay_available(FRA_HOST):
            return FRA_HOST
        one_per_region = {}
        for region, host in relay_candidates():
            if host != FRA_HOST:
                one_per_region.setdefault(region, host)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as workers:
            hosts = list(one_per_region.values())
            for host, usable in zip(hosts, workers.map(relay_available, hosts)):
                if usable:
                    return host
        raise PairError("Европейский DERP недоступен с этой ноды. Проверьте исходящий HTTPS.")
    if name not in EUROPE and not allowed_relay(name):
        raise PairError("Укажите европейский регион или официальный адрес DERP.")
    for region, host in relay_candidates():
        if name in (region, host):
            return host
    raise PairError("DERP не найден в официальной карте европейских серверов.")



def public_ipv4(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise PairError("management target must be a public IPv4 address") from None
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise PairError("management target must be a public IPv4 address")
    return str(address)


def resolve_management_host(value):
    if not value:
        return None
    if not re.search(r"[a-zA-Z-]", value):
        return public_ipv4(value)
    name = value.strip().lower().rstrip(".")
    if len(name) > 253 or not DNS_NAME.fullmatch(name):
        raise PairError("invalid management hostname")
    try:
        records = socket.getaddrinfo(name, 22, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        raise PairError("management hostname does not resolve") from None
    addresses = {public_ipv4(record[4][0]) for record in records}
    if len(addresses) != 1:
        raise PairError("management hostname must resolve to one public IPv4 address")
    return addresses.pop()


def parse_ssh_key(value):
    if not isinstance(value, str) or len(value) > 512 or "\n" in value or "\r" in value:
        raise PairError("invalid SSH public key")
    fields = value.split(maxsplit=2)
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise PairError("expected an Ed25519 SSH public key")
    try:
        key = base64.b64decode(fields[1], validate=True)
    except ValueError:
        raise PairError("invalid SSH public key encoding") from None
    if len(key) != 51 or not key.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"):
        raise PairError("invalid Ed25519 SSH public key data")
    return f"ssh-ed25519 {base64.b64encode(key).decode('ascii')}"


def configure_ssh():
    Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
    if not AUTHORIZED_KEYS.exists():
        atomic_write(AUTHORIZED_KEYS, b"")
    policy = f"""{SSH_BEGIN}
Match User root Address 127.0.0.1,::1
    AuthorizedKeysFile {AUTHORIZED_KEYS}
    PermitRootLogin forced-commands-only
    PubkeyAuthentication yes
    AllowTcpForwarding local
    AllowStreamLocalForwarding no
    PermitListen none
{SSH_END}
"""
    old = SSH_CONFIG.read_bytes()
    mode = stat.S_IMODE(SSH_CONFIG.stat().st_mode)
    if SSH_BEGIN.encode() in old and policy.encode() not in old:
        raise PairError("existing BH22 SSH policy differs")
    changed = policy.encode() not in old
    if changed:
        atomic_write(SSH_CONFIG, old.rstrip(b"\n") + b"\n\n" + policy.encode(), mode)
    try:
        command([SSHD, "-t"])
        expected = {
            f"authorizedkeysfile {AUTHORIZED_KEYS}", "permitrootlogin forced-commands-only",
            "pubkeyauthentication yes", "allowtcpforwarding local",
            "allowstreamlocalforwarding no", "permitlisten none",
        }
        for address in ("127.0.0.1", "::1"):
            effective = command(
                [SSHD, "-T", "-C", f"user=root,addr={address},laddr={address},lport=22,host=localhost"],
                output=True,
            )
            if not expected.issubset(effective.decode().splitlines()):
                raise PairError("existing SSH rules override the BH22 loopback policy")
        if changed:
            systemctl("reload-or-restart", "ssh.service")
    except PairError:
        if changed:
            atomic_write(SSH_CONFIG, old, mode)
        raise


def service(name, body):
    path = Path("/etc/systemd/system") / f"{name}.service"
    content = ("# Managed by BH22 node installer\n" + body).encode()
    if path.exists() and path.read_bytes() == content:
        return
    if path.exists() and not path.read_bytes().startswith(b"# Managed by BH22 node installer\n"):
        raise PairError("a service with the same name is already installed")
    atomic_write(path, content, mode=0o644)


def configure(country, label, relay, host):
    relay = relay.strip().lower().rstrip(".")
    if not re.fullmatch(r"[A-Z]{2}", country):
        raise PairError("invalid country code")
    if not label.strip() or len(label.encode()) > 120 or not label.isprintable():
        raise PairError("invalid node name")
    identity = {"country": country, "label": label}
    public_host = resolve_management_host(host)
    if public_host is not None:
        identity["host"] = public_host
    with state_lock():
        existing = load_json(NODE) if NODE.exists() else None
        identity["relay"] = existing["relay"] if existing and relay == "auto" else resolve_relay(relay)
        if existing:
            if {key: value for key, value in existing.items() if key not in ("relay", "vless_id")} != {
                key: value for key, value in identity.items() if key != "relay"
            }:
                raise PairError("На сервере уже установлена нода с другими параметрами.")
            if existing["relay"] != identity["relay"] and (CLAIM.exists() or RESULT.exists()):
                raise PairError("Нода уже приняла запрос подключения и использует закреплённый DERP.")
            identity["vless_id"] = existing["vless_id"]
        else:
            identity["vless_id"] = str(uuid.uuid4())
        save_json(NODE, identity)
        save_json(Path("/etc/ru-edge-failover/agent.json"), {"tailcat": TAILCAT, "egress_port": EGRESS_PORT})
        save_json(CONFIG / "xray.json", {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": EGRESS_PORT, "protocol": "vless",
                          "settings": {"clients": [{"id": identity["vless_id"]}], "decryption": "none"},
                          "streamSettings": {"network": "raw", "security": "none"}}],
            "outbounds": [
                {"protocol": "freedom", "tag": "egress",
                 "settings": {"finalRules": [{"action": "block", "ip": BLOCKED_DESTINATIONS}]}},
                {"protocol": "blackhole", "tag": "blocked"},
            ],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
                {"type": "field", "ip": BLOCKED_DESTINATIONS, "outboundTag": "blocked"},
            ]},
        })
        command(["/opt/bh22/bin/xray", "run", "-test", "-config", str(CONFIG / "xray.json")])
        configure_ssh()
        service("bh22-node-egress", """[Unit]
Description=BH22 local Xray egress
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
ExecStart=/opt/bh22/bin/xray run -config /etc/bh22/xray.json
Restart=on-failure
RestartSec=5s
NoNewPrivileges=yes
UMask=0077
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
""")
        service("bh22-node-pairing", f"""[Unit]
Description=BH22 time-limited node pairing
After=network-online.target bh22-node-egress.service

[Service]
Type=exec
ExecStart={PYTHON} {HELPER} serve
Restart=on-failure
RestartSec=5s
UMask=0077
StandardOutput=null
StandardError=null
""")
        systemctl("daemon-reload")
        systemctl("enable", "--now", "bh22-node-egress.service")


def issue():
    with state_lock():
        if RESULT.exists():
            raise PairError("node is already paired")
        node = load_json(NODE)
        record = load_json(BOOTSTRAP / "issue.json") if BOOTSTRAP.exists() else None
        if not record or record["expires_at"] <= time.time() or record.get("relay") != node["relay"]:
            if CLAIM.exists():
                raise PairError("an expired pairing is already claimed; recover the original enrollment")
            with tempfile.TemporaryDirectory(prefix="bootstrap-", dir=STATE) as staging:
                new = Path(staging) / "identity"
                new.mkdir(mode=0o700)
                address = command(
                    [TAILCAT, "genkey", "--key=bootstrap", f"--region={node['relay']}"],
                    output=True, env=tailcat_env(new),
                ).decode("ascii").strip()
                if not TC_ADDRESS.fullmatch(address):
                    raise PairError("Tailcat did not return a bootstrap address")
                record = {"v": 1, **node, "address": address, "token": secrets.token_urlsafe(32),
                          "bootstrap_port": BOOTSTRAP_PORT, "egress_port": EGRESS_PORT,
                          "expires_at": int(time.time()) + PAIR_TTL}
                save_json(new / "issue.json", record)
                if BOOTSTRAP.exists():
                    shutil.rmtree(BOOTSTRAP)
                new.rename(BOOTSTRAP)
    systemctl("restart", "bh22-node-pairing.service")
    code = base64.urlsafe_b64encode(json.dumps(record, separators=(",", ":")).encode()).decode().rstrip("=")
    print("BH22." + code)


def write_authorized_keys(claim, targets):
    origin = 'from="127.0.0.1,::1"'
    lines = [f'restrict,{origin},command="{PYTHON} {AGENT}" {claim["agent_key"]} bh22-agent']
    if targets:
        permit = ",".join(f'permitopen="{target}"' for target in targets)
        lines.append(f'restrict,port-forwarding,{origin},command="/bin/false",{permit} {claim["jump_key"]} bh22-jump')
    data = ("\n".join(lines) + "\n").encode()
    if not AUTHORIZED_KEYS.exists() or AUTHORIZED_KEYS.read_bytes() != data:
        atomic_write(AUTHORIZED_KEYS, data)


def set_jump_targets(arguments):
    if len(arguments) > 64:
        raise PairError("too many SSH jump targets")
    targets = set()
    for target in arguments:
        host, separator, port = target.rpartition(":")
        if not separator or port != "22":
            raise PairError("SSH jump targets must be public IPv4:22")
        targets.add(f"{public_ipv4(host)}:22")
    with state_lock():
        if not RESULT.exists():
            raise PairError("node has not been paired")
        targets = sorted(targets)
        configure_ssh()
        write_authorized_keys(load_json(CLAIM), targets)
        save_json(JUMP_TARGETS, targets)


def pair(request, issue_record):
    if not isinstance(request, dict) or request.keys() != {"token", "client_key", "agent_key", "jump_key"}:
        raise PairError("invalid pairing request")
    token, client_key = request["token"], request["client_key"]
    if not isinstance(token, str) or not TOKEN.fullmatch(token) or not hmac.compare_digest(token, issue_record["token"]):
        return 403, {"ok": False, "error": "invalid pairing token"}
    if not isinstance(client_key, str) or not NODE_KEY.fullmatch(client_key):
        raise PairError("invalid Tailcat client key")
    claim = {"client_key": client_key, "agent_key": parse_ssh_key(request["agent_key"]),
             "jump_key": parse_ssh_key(request["jump_key"])}
    if claim["agent_key"] == claim["jump_key"]:
        raise PairError("agent and jump keys must be distinct")
    with state_lock():
        if issue_record["expires_at"] <= time.time():
            return 410, {"ok": False, "error": "pairing expired"}
        if CLAIM.exists():
            if load_json(CLAIM) != claim:
                return 409, {"ok": False, "error": "pairing token already claimed"}
        else:
            save_json(CLAIM, claim)
        if RESULT.exists():
            return 200, load_json(RESULT)
        identity = issue_record["vless_id"] + client_key + issue_record["relay"]
        peer_id = hashlib.sha256(identity.encode()).hexdigest()[:12]
        prepared = command(
            [PYTHON, AGENT], output=True, timeout=100,
            payload=json.dumps({"action": "prepare", "id": peer_id, "relay": issue_record["relay"],
                                "client_key": client_key}).encode(),
        )
        result = json.loads(prepared)
        address = result.get("address", "")
        if not result.get("ok") or not isinstance(address, str) or not TC_ADDRESS.fullmatch(address):
            raise PairError("could not prepare persistent Tailcat peer")
        host_key = parse_ssh_key(Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().strip())
        write_authorized_keys(claim, [])
        response = {"ok": True, "address": address, "ssh_host_key": host_key,
                    "region": issue_record["relay"], "vless_id": issue_record["vless_id"],
                    "egress_port": EGRESS_PORT, "peer_id": peer_id, "jump_enabled": False}
        save_json(RESULT, response)
        return 200, response


class PairHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, _format, *_args):
        pass

    def do_POST(self):
        status, result = self.handle_pair()
        body = json.dumps(result, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def handle_pair(self):
        if self.path != "/pair":
            return 404, {"ok": False, "error": "unknown endpoint"}
        size = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[0-9]{1,4}", size) or not 0 < int(size) <= MAX_REQUEST:
            return 400, {"ok": False, "error": "invalid request length"}
        try:
            request = json.loads(self.rfile.read(int(size)))
        except (ValueError, RecursionError, OSError):
            return 400, {"ok": False, "error": "invalid JSON"}
        try:
            return pair(request, self.server.issue_record)
        except PairError as error:
            return 400, {"ok": False, "error": str(error)}
        except (OSError, ValueError, TypeError, KeyError):
            return 500, {"ok": False, "error": "pairing state error"}


def serve():
    issue_record = load_json(BOOTSTRAP / "issue.json")
    if issue_record["expires_at"] <= time.time():
        return

    def stop(_signal, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    with HTTPServer(("127.0.0.1", HTTP_PORT), PairHandler) as server:
        server.issue_record = issue_record
        server.timeout = 1
        with subprocess.Popen(
            [TAILCAT, "serve", "--key=bootstrap", f"{BOOTSTRAP_PORT}:{HTTP_PORT}"],
            env=tailcat_env(BOOTSTRAP), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as listener:
            try:
                while time.time() < issue_record["expires_at"]:
                    if listener.poll() is not None:
                        raise PairError("Tailcat bootstrap listener stopped")
                    server.handle_request()
            finally:
                if listener.poll() is None:
                    listener.terminate()
                    try:
                        listener.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        listener.kill()


def main(arguments):
    os.umask(0o077)
    try:
        if arguments[:1] == ["configure"] and len(arguments) == 5:
            configure(*arguments[1:])
        elif arguments == ["issue"]:
            issue()
        elif arguments == ["serve"]:
            serve()
        elif arguments[:1] == ["set-jump-targets"]:
            set_jump_targets(arguments[1:])
        else:
            raise PairError("invalid invocation")
        return 0
    except PairError as error:
        print(f"BH22: {error}", file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError):
        print("BH22: could not access local node state", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
