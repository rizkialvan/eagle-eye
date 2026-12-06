import asyncio
import time

from . import config
from .core import parse_ipv4, parse_tzsp, dns_qname, tls_sni


class Ingest(asyncio.DatagramProtocol):
    """Single UDP listener for TZSP; dispatches packets to the active session."""

    def __init__(self):
        self.sessions = {}
        self.packets = 0
        self.last_packet_ts = 0.0
        self.transport = None
        self.bad_tzsp = 0
        self.bad_ip = 0
        self.first_bad = ""
        self.first_raw = ""

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if not self.first_raw:
            self.first_raw = data[:64].hex()
        frame = parse_tzsp(data)
        if not frame:
            self.bad_tzsp += 1
            if not self.first_bad:
                self.first_bad = data[:48].hex()
            return
        self.packets += 1
        self.last_packet_ts = time.time()
        pkt = parse_ipv4(frame)
        if pkt is None:
            self.bad_ip += 1
            if self.bad_tzsp + self.bad_ip < 3:
                self.first_bad = frame[:64].hex()
            return
        session = self.sessions.get(pkt.src) or self.sessions.get(pkt.dst)
        if session is None:
            return
        host = None
        if pkt.proto == 17 and pkt.dport == 53:
            host = dns_qname(pkt.payload)
        elif pkt.proto == 6 and pkt.dport == 443 and pkt.payload:
            host = tls_sni(pkt.payload)
        session.handle_packet(time.time(), len(frame), pkt, host)

    def attach(self, session):
        self.sessions[session.client_ip] = session

    def detach(self, session):
        if self.sessions.get(session.client_ip) is session:
            self.sessions.pop(session.client_ip, None)

    async def start(self, host="0.0.0.0", port=None):
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(
            lambda: self, local_addr=(host, port or config.TZSP_PORT)
        )
        return self

    def stats(self):
        return {
            "packets": self.packets,
            "last_packet_ts": self.last_packet_ts,
            "bad_tzsp": self.bad_tzsp,
            "bad_ip": self.bad_ip,
            "first_bad": self.first_bad,
            "first_raw": self.first_raw,
        }
