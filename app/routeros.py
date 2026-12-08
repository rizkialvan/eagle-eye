import asyncio

from librouteros import connect

from . import config


class Router:
    """RouterOS binary API wrapper.

    One short-lived connection per call: RouterOS shows a login for every open
    socket, so keeping a pooled connection would leave an "active api user"
    forever. Connect, run, logout.
    """

    def __init__(self):
        self._lock = asyncio.Lock()

    def _call(self, path, **kwargs):
        api = connect(
            username=config.ROUTER_USER,
            password=config.ROUTER_PASS,
            host=config.ROUTER_HOST,
            port=config.ROUTER_PORT,
            timeout=10,
        )
        try:
            return list(api(path, **kwargs))
        finally:
            try:
                api.close()
            except Exception:  # noqa: BLE001
                pass

    async def call(self, path, **kwargs):
        async with self._lock:
            return await asyncio.to_thread(self._call, path, **kwargs)

    async def active_ppp(self):
        rows = await self.call("/ppp/active/print")
        result = []
        for row in rows:
            result.append({
                "name": row.get("name", ""),
                "address": row.get("address", ""),
                "uptime": row.get("uptime", ""),
            })
        return sorted(result, key=lambda item: item["name"].lower())

    async def start_sniffer(self, client_ip):
        await self.call(
            "/tool/sniffer/set",
            **{
                "filter-ip-address": client_ip,
                "filter-interface": "all",
                "filter-stream": "yes",
                "streaming-enabled": "yes",
                "streaming-server": "%s:%s" % (config.SENSOR_IP, config.TZSP_PORT),
            },
        )
        await self.call("/tool/sniffer/start")

    async def stop_sniffer(self):
        try:
            await self.call("/tool/sniffer/stop")
        except Exception:  # noqa: BLE001 - stopping must never break the app
            pass
        try:
            await self.call("/tool/sniffer/set", **{"streaming-enabled": "no"})
        except Exception:  # noqa: BLE001
            pass
        try:
            await self.call("/tool/sniffer/set", **{"filter-ip-address": ""})
        except Exception:  # noqa: BLE001
            pass

    async def sniffer_status(self):
        rows = await self.call("/tool/sniffer/print")
        return rows[0] if rows else {}
