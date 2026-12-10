"""Select a working Tailcat peer for each existing Xray outbound."""

import argparse
import asyncio
import copy
import hashlib
import json
import logging
import os
import re
import shlex
import socket
import time
import urllib.parse
import urllib.request
from pathlib import Path


CATALOG = "https://controlplane.tailscale.com/derpmap/default"
EU_REGIONS = (
    "fra", "waw", "ams", "par", "hel", "lon", "mad", "sto", "vie",
    "zrh", "mil", "ber", "prg", "dub", "osl", "bud", "lhr", "bru", "bcn",
)
RELAY = re.compile(r"[a-z0-9-]+\.(?:tailscale\.com|tailcat\.dev)")
TRACE = "https://speed.cloudflare.com/cdn-cgi/trace"
POOL_SIZE = 5
CHECK_INTERVAL = 60
AUDIT_INTERVAL = 7 * 86400
LOG = logging.getLogger("derp-failover")


def read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def write_json(path, value):
    pending = path.with_suffix(".new")
    pending.write_text(json.dumps(value), encoding="utf-8")
    os.replace(pending, path)


def unused_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


async def terminate(process):
    if process.returncode is None:
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 2)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()


async def call(args, payload=None, timeout=15):
    child = await asyncio.create_subprocess_exec(
        *args, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        data, _ = await asyncio.wait_for(child.communicate(payload), timeout)
        return data if child.returncode == 0 else None
    except asyncio.TimeoutError:
        await terminate(child)
        return None
    except asyncio.CancelledError:
        await terminate(child)
        raise


async def probe(xray, outbound, port, country):
    socks = unused_port()
    target = copy.deepcopy(outbound)
    target["settings"]["vnext"][0]["port"] = port
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": socks}],
        "outbounds": [target],
    }
    process = await asyncio.create_subprocess_exec(
        xray, "run", "-c", "stdin:", "-format", "json",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        process.stdin.write(json.dumps(config).encode())
        await process.stdin.drain()
        process.stdin.close()
        for _ in range(20):
            if process.returncode is not None:
                return False
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", socks)
                writer.close()
                break
            except OSError:
                await asyncio.sleep(0.1)
        data = await call([
            "/usr/bin/curl", "-qfsS", "--noproxy", "", "--proxy",
            f"socks5h://127.0.0.1:{socks}", "--connect-timeout", "5",
            "--max-time", "9", TRACE,
        ], timeout=11)
        return bool(data and ("loc=" + country).encode() in data.splitlines())
    except OSError:
        return False
    finally:
        await terminate(process)


def fetch_catalog():
    with urllib.request.urlopen(CATALOG, timeout=8) as response:
        if urllib.parse.urlparse(response.url).hostname != "controlplane.tailscale.com":
            raise ValueError("unexpected DERP catalog origin")
        return json.loads(response.read(1_000_000))


class Peer:
    def __init__(self, metadata, folder=None):
        self.info = metadata
        self.folder = folder
        self.port = metadata.get("port")
        self.control = metadata.get("control_port")
        self.process = None
        self.connections = 0
        self.retiring = False
        self.start_lock = asyncio.Lock()

    async def start(self, tailcat, backend):
        if self.folder is None:
            return
        async with self.start_lock:
            if self.retiring or (self.process and self.process.returncode is None):
                return
            self.port = unused_port()
            self.control = unused_port()
            while self.control == self.port:
                self.control = unused_port()
            address = (self.folder / "address").read_text(encoding="ascii").strip()
            if not re.fullmatch(r"tc[A-Za-z0-9_-]{40,}", address):
                raise ValueError("invalid Tailcat address")
            self.process = await asyncio.create_subprocess_exec(
                tailcat, "forward", "--key", str(self.folder / "config/tailcat/keys/client.private.json"),
                "--bind", "127.0.0.1", address,
                f"{self.port}:{backend}", f"{self.control}:10422",
                env={**os.environ, "TS_DEBUG_ALWAYS_USE_DERP": "true"},
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.sleep(0.4)


class Route:
    def __init__(self, config, root, router):
        self.config = config
        self.router = router
        self.name = config["id"]
        self.country = config["country"]
        self.folder = root / self.name
        self.folder.mkdir(mode=0o700, exist_ok=True)
        self.saved = self.folder / "state.json"
        data = read_json(self.saved, {})
        self.base = Peer({"id": "base", "region": config["primary_region"], "relay": config.get("primary_relay"),
                          "port": config["primary_port"], "control_port": config.get("primary_control_port")})
        self.peers = {"base": self.base}
        for folder in self.folder.iterdir():
            if folder.is_dir() and (folder / "address").is_file():
                info = read_json(folder / "peer.json", {})
                if info.get("id") == folder.name:
                    self.peers[folder.name] = Peer(info, folder)
        self.active = self.peers.get(data.get("active"), self.base)
        self.audit_due = 0
        self.failed = {}
        self.dead = set()
        self.verified = set()

    def persist(self):
        write_json(self.saved, {"active": self.active.info["id"], "audit_due": self.audit_due})

    def report(self):
        write_json(self.folder / "health.json", {
            "checked": time.time(),
            "active_region": self.active.info["region"],
            "active_ok": self.active.info["id"] in self.verified,
            "ready": sorted(self.peers[key].info["region"] for key in self.verified if key in self.peers),
        })

    async def check(self, peer):
        if peer.retiring:
            return False
        key = peer.info["id"]
        try:
            await peer.start(self.router.tailcat, self.config["egress_port"])
            healthy = not peer.retiring and peer.port and await probe(
                self.router.xray, self.config["outbound"], peer.port, self.country,
            )
        except (OSError, ValueError):
            healthy = False
        if healthy and not peer.retiring:
            self.dead.discard(key)
            self.verified.add(key)
        else:
            self.dead.add(key)
            self.verified.discard(key)
        return bool(healthy and not peer.retiring)

    async def retire(self, peer):
        if peer is self.base or peer is self.active or peer.connections or peer.retiring:
            return False
        key = peer.info["id"]
        peer.retiring = True
        try:
            reply = await self.router.remote(self, {"action": "drop", "id": key})
            if not reply:
                return False
            if peer.process:
                await terminate(peer.process)
            (peer.folder / "address").unlink(missing_ok=True)
            self.peers.pop(key, None)
            self.dead.discard(key)
            self.verified.discard(key)
            self.failed[peer.info["relay"]] = time.monotonic() + 600
            return True
        finally:
            peer.retiring = False

    async def add_peer(self, region, relay):
        key = hashlib.sha256(f"{self.name}/{relay}".encode()).hexdigest()[:12]
        folder = self.folder / key
        folder.mkdir(mode=0o700, exist_ok=True)
        info_path = folder / "peer.json"
        info = read_json(info_path, {})
        if not info:
            output = await call([
                "/usr/bin/env", f"XDG_CONFIG_HOME={folder / 'config'}",
                self.router.tailcat, "genkey", "--client", "--force", "--key", "client",
            ])
            key_match = re.search(rb"nodekey:[a-f0-9]{64}", output or b"")
            if not key_match:
                return None
            info = {"id": key, "relay": relay, "region": region, "client_key": key_match[0].decode()}
            write_json(info_path, info)
        reply = await self.router.remote(self, {
            "action": "prepare", "id": key, "relay": relay, "client_key": info["client_key"],
        })
        address = (reply or {}).get("address", "")
        if not re.fullmatch(r"tc[A-Za-z0-9_-]{40,}", address):
            return None
        (folder / "address").write_text(address, encoding="ascii")
        peer = Peer(info, folder)
        self.peers[key] = peer
        if await self.check(peer):
            LOG.info("%s: verified reserve %s", self.country, region)
            return peer
        await self.retire(peer)
        return None

    async def replenish(self):
        for key in list(self.dead):
            peer = self.peers.get(key)
            if peer:
                await self.retire(peer)
        candidate_regions = {peer.info["region"] for peer in self.peers.values()}
        used = {peer.info.get("relay") for peer in self.peers.values()}
        other_regions = {route.active.info["region"] for route in self.router.routes if route is not self}
        options = [
            item for item in await self.router.catalog()
            if item[1] not in used and self.failed.get(item[1], 0) <= time.monotonic()
        ]
        for _ in range(POOL_SIZE):
            if not options or len(self.verified) >= POOL_SIZE or len(self.peers) >= POOL_SIZE + 1:
                break
            item = min(options, key=lambda item: (
                item[0] in other_regions, item[0] in candidate_regions, EU_REGIONS.index(item[0]),
            ))
            options.remove(item)
            region, relay = item
            result = await self.add_peer(region, relay)
            if result:
                candidate_regions.add(region)
            else:
                self.failed[relay] = time.monotonic() + 600
            await asyncio.sleep(0.1)

    async def switch(self):
        candidates = [peer for peer in self.peers.values() if peer is not self.active and not peer.retiring]
        other_regions = {route.active.info["region"] for route in self.router.routes if route is not self}
        for same_region in (False, True):
            async def reachable(peer):
                return peer if await self.check(peer) else None
            tasks = [
                asyncio.create_task(reachable(peer)) for peer in candidates
                if (peer.info["region"] in other_regions) == same_region
            ]
            try:
                for completed in asyncio.as_completed(tasks):
                    peer = await completed
                    if peer and not peer.retiring:
                        self.active = peer
                        self.persist()
                        LOG.warning("%s: switched to %s", self.country, peer.info["region"])
                        return
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

    async def health(self):
        while True:
            beginning = time.monotonic()
            if not await self.check(self.active) and not await self.check(self.active):
                await self.switch()
            self.report()
            await asyncio.sleep(max(1, CHECK_INTERVAL - (time.monotonic() - beginning)))

    async def maintenance(self):
        while True:
            try:
                due = time.time() >= self.audit_due
                if due or len(self.verified) < POOL_SIZE or self.dead - {"base"}:
                    if due:
                        for peer in list(self.peers.values()):
                            if peer is not self.active:
                                await self.check(peer)
                        self.audit_due = time.time() + AUDIT_INTERVAL
                        self.persist()
                    await self.replenish()
                    self.report()
            except (OSError, ValueError):
                LOG.warning("%s: maintenance will retry", self.country)
            await asyncio.sleep(CHECK_INTERVAL)

    async def relay(self, reader, writer):
        peer = self.active
        peer.connections += 1
        upstream = None
        try:
            source, upstream = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", peer.port), 4,
            )
            async def transfer(origin, destination):
                while data := await origin.read(65536):
                    destination.write(data)
                    await destination.drain()
                if destination.can_write_eof():
                    destination.write_eof()
            flows = [asyncio.create_task(transfer(reader, upstream)), asyncio.create_task(transfer(source, writer))]
            try:
                done, _ = await asyncio.wait(flows, return_when=asyncio.FIRST_EXCEPTION)
                for flow in done:
                    flow.result()
            finally:
                for flow in flows:
                    if not flow.done():
                        flow.cancel()
                await asyncio.gather(*flows, return_exceptions=True)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            peer.connections -= 1
            if upstream:
                upstream.close()
            writer.close()


class Router:
    def __init__(self, config, root):
        self.root = root
        self.tailcat = config["tailcat"]
        self.xray = config["xray"]
        self.ssh = config["ssh"]
        self.catalog_cache = root / "catalog.json"
        self.catalog_lock = asyncio.Lock()
        self.catalog_next_fetch = 0
        self.routes = []
        self.listeners = []
        self.workers = []

    async def catalog(self):
        async with self.catalog_lock:
            cache = read_json(self.catalog_cache, {})
            if time.time() - cache.get("time", 0) > 3600 and time.monotonic() >= self.catalog_next_fetch:
                self.catalog_next_fetch = time.monotonic() + CHECK_INTERVAL
                try:
                    live = await asyncio.to_thread(fetch_catalog)
                    cache = {"time": time.time(), "regions": live["Regions"]}
                    write_json(self.catalog_cache, cache)
                except (OSError, ValueError, KeyError):
                    LOG.warning("DERP catalog refresh failed")
            return [
                (region["RegionCode"], node["HostName"])
                for region in cache.get("regions", {}).values()
                if region.get("RegionCode") in EU_REGIONS
                for node in region.get("Nodes", [])
                if not node.get("STUNOnly") and node.get("DERPPort", 443) in (0, 443)
                and RELAY.fullmatch(node.get("HostName", ""))
            ]

    def ssh_args(self, key, host_alias):
        return [
            "/usr/bin/ssh", "-F", "/dev/null", "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=4", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "LogLevel=ERROR",
            "-o", f"UserKnownHostsFile={self.ssh['known_hosts']}",
            "-o", f"HostKeyAlias={host_alias}", "-i", key,
        ]

    async def remote(self, target, payload):
        others = [route for route in self.routes if route is not target]
        order = [target] + others if target.active.info["id"] in target.verified else others + [target]
        for route in order:
            peers = sorted(route.peers.values(), key=lambda candidate: candidate.info["id"] in route.dead)
            for peer in peers:
                if not peer.control or peer.retiring or (peer.process and peer.process.returncode is not None):
                    continue
                if route is target and payload["action"] == "drop" and peer.info["id"] == payload["id"]:
                    continue
                args = self.ssh_args(self.ssh["agent_key"], target.name)
                if route is target:
                    args.extend(["-p", str(peer.control), "-T", "root@127.0.0.1"])
                else:
                    if not target.config.get("ssh_host"):
                        continue
                    jump = self.ssh_args(self.ssh["jump_key"], route.name)
                    jump.extend(["-W", f"{target.config['ssh_host']}:22", "-p", str(peer.control), "root@127.0.0.1"])
                    args.extend(["-o", "ProxyCommand=" + shlex.join(jump), "-T", "root@" + target.config["ssh_host"]])
                response = await call(args, json.dumps(payload).encode(), timeout=16)
                if response:
                    try:
                        result = json.loads(response)
                    except ValueError:
                        continue
                    if result.get("ok") is True:
                        return result
        return None

    async def add_routes(self, configs):
        configured = {route.name for route in self.routes}
        for config in configs:
            name = config["id"]
            if name in configured:
                continue
            if not re.fullmatch(r"[a-z][a-z0-9-]{1,23}", name):
                raise ValueError("invalid route identifier")
            route = Route(config, self.root, self)
            for peer in route.peers.values():
                await peer.start(self.tailcat, route.config["egress_port"])
            listener = await asyncio.start_server(route.relay, "127.0.0.1", route.config["listen"])
            self.listeners.append(listener)
            self.routes.append(route)
            configured.add(name)
            self.workers.extend((asyncio.create_task(route.health()), asyncio.create_task(route.maintenance())))

    async def run(self, config_path):
        try:
            await self.add_routes(read_json(config_path, {})["routes"])
            if not self.workers:
                raise ValueError("no configured routes")
            while True:
                stopped, _ = await asyncio.wait(
                    self.workers, timeout=CHECK_INTERVAL, return_when=asyncio.FIRST_COMPLETED,
                )
                for task in stopped:
                    task.result()
                    raise RuntimeError("DERP worker exited unexpectedly")
                try:
                    await self.add_routes(read_json(config_path, {})["routes"])
                except (KeyError, OSError, ValueError):
                    LOG.warning("Could not load a newly configured route")
        finally:
            for listener in self.listeners:
                listener.close()
            for task in self.workers:
                task.cancel()
            await asyncio.gather(*self.workers, return_exceptions=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path("/etc/ru-edge-failover/controller.json"))
    parser.add_argument("--state", type=Path, default=Path("/var/lib/ru-edge-failover/routes"))
    args = parser.parse_args()
    os.umask(0o077)
    args.state.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    asyncio.run(Router(read_json(args.config, {}), args.state).run(args.config))


if __name__ == "__main__":
    main()
