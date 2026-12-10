"""Provision one pinned Tailcat listener per authorized relay candidate."""

import contextlib
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile


CONFIG = Path("/etc/ru-edge-failover/agent.json")
PEERS = Path("/var/lib/ru-edge-failover/peers")
UNITS = Path("/etc/systemd/system")
AGENT = "/opt/ru-edge-failover/relay_agent.py"
SYSTEMCTL = "/usr/bin/systemctl"
MAX_REQUEST = 4096
PEER_ID = re.compile(r"[0-9a-f]{12}")
NODE_KEY = re.compile(r"nodekey:[0-9a-f]{64}")
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
RELAY = re.compile(rf"(?:(?:{DNS_LABEL}\.)+(?:tailscale\.com|tailcat\.dev)|tc303a\.ipn\.dev)")
ADDRESS = re.compile(rb"\btc[A-Za-z0-9_-]{20,}")
MANAGEMENT_PORT = 10422
UNIT_MARKER = "# Managed by ru-edge-failover relay agent\n"


class AgentError(Exception):
    """An error safe to return over the forced-command connection."""


def read_object(stream):
    raw = stream.read(MAX_REQUEST + 1)
    if len(raw) > MAX_REQUEST:
        raise AgentError("JSON object exceeds limit")
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise AgentError("invalid JSON object") from None
    if not isinstance(value, dict):
        raise AgentError("expected a JSON object")
    return value


def load_object(path):
    with path.open("rb") as stream:
        return read_object(stream)


def valid_id(value):
    return isinstance(value, str) and PEER_ID.fullmatch(value) is not None


def read_request():
    request = read_object(sys.stdin.buffer)
    if request.get("action") == "set_jump_targets" and request.keys() == {"action", "targets"}:
        targets = request["targets"]
        if not isinstance(targets, list) or len(targets) > 64:
            raise AgentError("invalid jump target list")
        for host in targets:
            try:
                if not isinstance(host, str) or not host.endswith(":22") or not ipaddress.IPv4Address(host[:-3]).is_global:
                    raise ValueError("invalid address")
            except ValueError:
                raise AgentError("jump targets must be public IPv4 on port 22") from None
        return request
    if not valid_id(request.get("id")):
        raise AgentError("invalid peer id")
    action = request.get("action")
    if action == "drop" and request.keys() == {"action", "id"}:
        return request
    if action != "prepare" or request.keys() != {"action", "id", "relay", "client_key"}:
        raise AgentError("invalid action or fields")
    relay = request["relay"]
    key = request["client_key"]
    if not isinstance(relay, str) or len(relay) > 253 or not RELAY.fullmatch(relay):
        raise AgentError("relay is not an approved hostname")
    if not isinstance(key, str) or not NODE_KEY.fullmatch(key):
        raise AgentError("invalid client key")
    return request


def load_config():
    settings = load_object(CONFIG)
    binary = settings.get("tailcat")
    port = settings.get("egress_port")
    if not isinstance(binary, str) or not binary.startswith("/") or "\0" in binary:
        raise AgentError("invalid Tailcat binary in agent configuration")
    if not Path(binary).is_file() or not os.access(binary, os.X_OK):
        raise AgentError("Tailcat binary is unavailable")
    if type(port) is not int or not 1 <= port <= 65535 or port == MANAGEMENT_PORT:
        raise AgentError("invalid egress port in agent configuration")
    return {"tailcat": binary, "egress_port": port}


def ensure_directory(path, *, private=True):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    unsafe_mode = 0o077 if private else 0o022
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & unsafe_mode:
        raise AgentError("unsafe peer state directory")


def atomic_write(path, data, mode=0o600):
    fd, filename = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(filename, path)
    finally:
        Path(filename).unlink(missing_ok=True)


@contextlib.contextmanager
def peer_lock(peer_id):
    ensure_directory(PEERS.parent, private=False)
    ensure_directory(PEERS)
    fd = os.open(PEERS / f".{peer_id}.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        yield


def run_systemctl(*arguments):
    try:
        subprocess.run(
            [SYSTEMCTL, *arguments], check=True, timeout=30,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        raise AgentError(f"systemd {arguments[0]} failed") from None


def tailcat_environment(config_home):
    return {
        "PATH": "/usr/bin:/bin",
        "XDG_CONFIG_HOME": str(config_home),
        "TS_DEBUG_ALWAYS_USE_DERP": "true",
    }


def ensure_identity(peer, settings):
    identity = peer / "identity"
    if not identity.exists():
        for abandoned in peer.glob("identity-*"):
            if abandoned.is_dir() and not abandoned.is_symlink():
                shutil.rmtree(abandoned)
        # Publish the private key and its address together, after genkey succeeds.
        with tempfile.TemporaryDirectory(prefix="identity-", dir=peer) as staging:
            pending = Path(staging) / "generated"
            ensure_directory(pending)
            try:
                result = subprocess.run(
                    [settings["tailcat"], "genkey", "--key=server", f"--region={settings['relay']}"],
                    env=tailcat_environment(pending), check=True, timeout=20,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                )
            except (OSError, subprocess.SubprocessError):
                raise AgentError("Tailcat key generation failed") from None
            address = result.stdout.strip()
            key = pending / "tailcat/keys/server.private.json"
            if not ADDRESS.fullmatch(address) or len(address) > MAX_REQUEST or not key.is_file():
                raise AgentError("Tailcat did not produce a valid identity")
            with key.open("rb+") as stream:
                os.fchmod(stream.fileno(), 0o600)
                os.fsync(stream.fileno())
            atomic_write(pending / "address", address + b"\n")
            pending.rename(identity)
    ensure_directory(identity)
    if not (identity / "tailcat/keys/server.private.json").is_file():
        raise AgentError("saved Tailcat identity is incomplete")
    with (identity / "address").open("rb") as stream:
        address = stream.read(MAX_REQUEST + 1).strip()
    if len(address) > MAX_REQUEST or not ADDRESS.fullmatch(address):
        raise AgentError("invalid saved Tailcat identity")
    return address.decode("ascii")


def unit_path(peer_id):
    return UNITS / f"ru-edge-failover-peer-{peer_id}.service"


def read_managed_unit(unit):
    try:
        info = unit.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise AgentError("systemd unit is not owned by this agent")
    with unit.open("rb") as stream:
        contents = stream.read(MAX_REQUEST + 1)
    if not contents.startswith(UNIT_MARKER.encode()) or len(contents) > MAX_REQUEST:
        raise AgentError("systemd unit is not owned by this agent")
    return contents


def unit_contents(peer_id, peer):
    return (UNIT_MARKER + f"""[Unit]
Description=Tailcat failover peer {peer_id}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=exec
UMask=0077
ExecStart=/usr/bin/python3 {AGENT} --run-peer {peer_id}
Restart=always
RestartSec=5s
StandardOutput=null
StandardError=append:{peer / 'stderr.log'}

[Install]
WantedBy=multi-user.target
""").encode()


def prepare(request, peer, unit):
    existing_unit = read_managed_unit(unit)
    ensure_directory(peer)
    settings = load_config()
    settings.update(relay=request["relay"], client_key=request["client_key"])
    manifest = peer / "peer.json"
    if manifest.exists():
        if load_object(manifest) != settings:
            raise AgentError("peer id is already bound to different settings")
    else:
        if existing_unit is not None or (peer / "identity").exists():
            raise AgentError("peer settings are missing")
        atomic_write(manifest, json.dumps(settings).encode())

    address = ensure_identity(peer, settings)
    contents = unit_contents(request["id"], peer)
    if existing_unit is not None and existing_unit != contents:
        raise AgentError("managed systemd unit differs from expected settings")
    log = os.open(peer / "stderr.log", os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(log, 0o600)
    finally:
        os.close(log)
    if existing_unit is None:
        atomic_write(unit, contents, mode=0o644)
    run_systemctl("daemon-reload")
    run_systemctl("enable", "--now", unit.name)
    return {"ok": True, "address": address}


def drop(peer, unit):
    existing_unit = read_managed_unit(unit)
    if peer.exists() or peer.is_symlink():
        ensure_directory(peer)
    if existing_unit is not None:
        run_systemctl("disable", "--now", unit.name)
        unit.unlink()
    if existing_unit is not None or peer.exists():
        run_systemctl("daemon-reload")
    if peer.exists():
        shutil.rmtree(peer)
    return {"ok": True}


def serve_peer(peer_id):
    peer = PEERS / peer_id
    settings = load_object(peer / "peer.json")
    command = [
        settings["tailcat"], "serve", "--key=server", f"--allow={settings['client_key']}",
        str(settings["egress_port"]), f"{MANAGEMENT_PORT}:22",
    ]
    with subprocess.Popen(
        command, env=tailcat_environment(peer / "identity"), stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    ) as child:
        for line in child.stderr:
            # Stock Tailcat announces its PSK-bearing address on stderr.
            if b"Server listening" not in line:
                sys.stderr.buffer.write(ADDRESS.sub(b"[address withheld]", line))
                sys.stderr.buffer.flush()
        return child.wait()


def main():
    os.umask(0o077)
    if len(sys.argv) == 3 and sys.argv[1] == "--run-peer" and valid_id(sys.argv[2]):
        try:
            return serve_peer(sys.argv[2])
        except (AgentError, OSError, KeyError, TypeError):
            print("failed to run Tailcat peer", file=sys.stderr)
            return 1
    try:
        if len(sys.argv) != 1:
            raise AgentError("invalid invocation")
        request = read_request()
        if request["action"] == "set_jump_targets":
            result = subprocess.run(
                ["/usr/bin/python3", "/opt/bh22/lib/node_pair.py", "set-jump-targets", *request["targets"]],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=12,
            )
            response = {"ok": result.returncode == 0}
        else:
            peer_id = request["id"]
            peer, unit = PEERS / peer_id, unit_path(peer_id)
            with peer_lock(peer_id):
                response = prepare(request, peer, unit) if request["action"] == "prepare" else drop(peer, unit)
    except AgentError as error:
        response = {"ok": False, "error": str(error)}
    except (OSError, subprocess.SubprocessError):
        response = {"ok": False, "error": "peer state operation failed"}
    print(json.dumps(response, separators=(",", ":")))
    return 0 if response["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
