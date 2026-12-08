import asyncio
import ipaddress
import time
import uuid
from collections import deque

from . import config
from .core import FlowTable
from .report import build_report
from .taxonomy import pretty_app, registrable


class Session:
    def __init__(self, client_ip, mode, duration):
        self.id = uuid.uuid4().hex[:12]
        self.client_ip = client_ip
        self.mode = mode
        self.duration = duration
        self.started_at = time.time()
        self.last_activity = time.time()
        self.last_view = time.time()
        self.state = "running"
        self.flows = FlowTable(client_ip, config.MAX_FLOWS)
        self.counters = {}
        self.events = deque(maxlen=5000)
        self.report = None
        self.task = None

    def touch(self):
        self.last_view = time.time()

    def handle_packet(self, ts, size, pkt, host):
        flow = self.flows.add(ts, size, pkt)
        if host and not flow.host:
            flow.host = host
        sec = int(ts)
        row = self.counters.get(sec)
        if row is None:
            row = [0, 0]
            self.counters[sec] = row
            if len(self.counters) > 300:
                self.counters.pop(min(self.counters))
        row[0] += size
        row[1] += 1
        if host:
            peer = pkt.dst if pkt.src == self.client_ip else pkt.src
            self.events.append((ts, host, peer))
        self.last_activity = ts

    def snapshot(self, taxonomy):
        now = time.time()
        cutoff = now - config.LIVE_WINDOW_SEC
        counts = {}
        for ts, host, _peer in self.events:
            if ts < cutoff:
                continue
            app = pretty_app(taxonomy.app_for_domain(host) or registrable(host))
            counts[app] = counts.get(app, 0) + 1
        apps = [{"name": name, "conns": count} for name, count in
                sorted(counts.items(), key=lambda kv: -kv[1])[:8]]
        window = [row for sec, row in self.counters.items() if sec >= int(now) - 5]
        bps = round(sum(row[0] for row in window) / 5.0 * 8, 0)
        pps = round(sum(row[1] for row in window) / 5.0, 1)
        return {
            "id": self.id,
            "client": self.client_ip,
            "mode": self.mode,
            "state": self.state,
            "elapsed": int(now - self.started_at),
            "remaining": max(0, int(self.started_at + self.duration - now)),
            "apps": apps,
            "bps": bps,
            "pps": pps,
            "packets": sum(row[1] for row in self.counters.values()),
        }


class Manager:
    def __init__(self, ingest, router, taxonomy):
        self.ingest = ingest
        self.router = router
        self.taxonomy = taxonomy
        self.sessions = {}
        self.sniffer_cache = {}
        self.sniffer_cache_ts = 0.0
        self._ppp_cache = []
        self._ppp_ts = 0.0

    def _validate_client(self, client_ip):
        net = ipaddress.ip_network(config.CLIENT_POOL)
        try:
            addr = ipaddress.ip_address(client_ip)
        except ValueError:
            raise ValueError("IP client tidak valid")
        if addr not in net:
            raise ValueError("IP client di luar pool %s" % config.CLIENT_POOL)

    def active(self):
        return [s for s in self.sessions.values() if s.state == "running"]

    async def active_ppp(self):
        now = time.time()
        if self._ppp_cache and now - self._ppp_ts < 30:
            return self._ppp_cache
        rows = await self.router.active_ppp()
        self._ppp_cache = rows
        self._ppp_ts = now
        return rows

    def touch(self, sid):
        session = self.sessions.get(sid)
        if session is not None:
            session.touch()

    async def create(self, client_ip, mode, duration):
        self._validate_client(client_ip)
        if mode not in ("live", "capture"):
            raise ValueError("mode tidak dikenal")
        duration = max(config.MIN_SESSION_SEC, min(int(duration), config.MAX_SESSION_SEC))
        if self.active():
            raise ValueError("Masih ada sesi berjalan. Stop dulu sesi itu.")
        await self.router.start_sniffer(client_ip)
        self.sniffer_cache = {"running": True, "streaming-enabled": True}
        self.sniffer_cache_ts = time.time()
        session = Session(client_ip, mode, duration)
        self.sessions[session.id] = session
        self.ingest.attach(session)
        session.task = asyncio.create_task(self._run(session))
        return session

    async def _run(self, session):
        try:
            await asyncio.sleep(session.duration)
        finally:
            if session.state == "running":
                await self.stop(session.id)

    async def watchdog(self):
        """Stop sessions nobody watches; kill sniffer orphans left by crashes."""
        tick = 0
        while True:
            await asyncio.sleep(config.WATCHDOG_SEC)
            tick += 1
            now = time.time()
            for session in list(self.active()):
                if now - session.last_view > config.VIEW_IDLE_SEC:
                    await self.stop(session.id)
            if tick % config.RECONCILE_EVERY == 0:
                try:
                    await self.reconcile_sniffer()
                except Exception:  # noqa: BLE001 - watchdog must never die
                    pass

    async def reconcile_sniffer(self):
        """If the router still streams to us with no active session, stop it."""
        status = await self.router.sniffer_status()
        self.sniffer_cache = status
        self.sniffer_cache_ts = time.time()
        if not status.get("running"):
            return False
        server = str(status.get("streaming-server") or "")
        if config.SENSOR_IP not in server:
            return False
        if self.active():
            return False
        await self.router.stop_sniffer()
        return True

    async def stop(self, sid):
        session = self.sessions.get(sid)
        if session is None or session.state != "running":
            return session
        session.state = "stopping"
        self.ingest.detach(session)
        await self.router.stop_sniffer()
        self.sniffer_cache = {"running": False, "streaming-enabled": False}
        self.sniffer_cache_ts = time.time()
        if session.mode == "capture":
            session.report = build_report(session, self.taxonomy)
        session.state = "done"
        asyncio.create_task(self._purge_later(sid, config.REPORT_TTL_SEC))
        return session

    async def _purge_later(self, sid, delay):
        await asyncio.sleep(delay)
        self.purge(sid)

    async def purge(self, sid):
        session = self.sessions.get(sid)
        if session is not None and session.state == "running":
            await self.stop(sid)
        if session is not None:
            self.ingest.detach(session)
        self.sessions.pop(sid, None)

    def retained(self):
        return [s for s in self.sessions.values() if s.state != "running"]
