import struct
from dataclasses import dataclass
from collections import OrderedDict


@dataclass
class IPPacket:
    src: str
    dst: str
    proto: int
    sport: int
    dport: int
    payload: bytes


ETHER_TYPES = (b"\x08\x00", b"\x86\xdd", b"\x88\x64", b"\x81\x00")


def _looks_like_frame(payload):
    if len(payload) >= 14 and payload[12:14] in ETHER_TYPES:
        return True
    if len(payload) >= 20 and (payload[0] >> 4) in (4, 6):
        return True
    return False


def _scan_frame(data):
    """RouterOS variants put the Ethernet header at a few different offsets."""
    limit = min(len(data), 40)
    for idx in range(4, limit - 1):
        if data[idx:idx + 2] in ETHER_TYPES and idx >= 12:
            return idx - 12
    return None


def parse_tzsp(data):
    """TZSP datagram -> encapsulated frame bytes (or None)."""
    if len(data) < 5 or data[0] != 1 or data[1] != 0:
        return None
    idx = 4
    size = len(data)
    while idx < size:
        tag = data[idx]
        if tag == 0:
            idx += 1
            break
        if idx + 1 >= size:
            return None
        length = data[idx + 1]
        idx += 2 + length
        if idx > size:
            return None
    payload = data[idx:]
    if _looks_like_frame(payload):
        return payload
    start = _scan_frame(data)
    if start is not None:
        return data[start:]
    return payload


def _ipv4(value):
    return ".".join(str(b) for b in value)


def parse_ipv4(frame):
    """Best-effort IPv4 parse; returns IPPacket or None. ARP/other encap skipped."""
    data = frame
    if len(data) >= 14:
        ethertype = data[12:14]
        if ethertype == b"\x81\x00" and len(data) >= 18:
            data = data[18:]
        elif ethertype == b"\x88\x64" and len(data) >= 22:  # PPPoE session
            data = data[22:]
        elif ethertype in (b"\x08\x00", b"\x86\xdd"):
            data = data[14:]
    if len(data) < 20 or (data[0] >> 4) != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None
    proto = data[9]
    src = _ipv4(data[12:16])
    dst = _ipv4(data[16:20])
    frag = struct.unpack(">H", data[6:8])[0]
    if frag & 0x1FFF:
        return IPPacket(src, dst, proto, 0, 0, b"")
    l4 = data[ihl:]
    sport = dport = 0
    payload = b""
    if proto == 6 and len(l4) >= 20:
        sport, dport = struct.unpack(">HH", l4[0:4])
        doff = (l4[12] >> 4) * 4
        payload = l4[doff:] if doff >= 20 else l4[20:]
    elif proto == 17 and len(l4) >= 8:
        sport, dport = struct.unpack(">HH", l4[0:4])
        payload = l4[8:]
    return IPPacket(src, dst, proto, sport, dport, payload)


def dns_qname(payload):
    if len(payload) < 13:
        return None
    qdcount = int.from_bytes(payload[4:6], "big")
    if qdcount < 1:
        return None
    idx = 12
    labels = []
    while idx < len(payload):
        length = payload[idx]
        if length == 0:
            break
        if length & 0xC0:
            return None
        label = payload[idx + 1:idx + 1 + length]
        if not label:
            return None
        labels.append(label.decode("ascii", "ignore"))
        idx += 1 + length
        if len(labels) > 20:
            return None
    name = ".".join(labels).lower().strip(".")
    return name or None


def tls_sni(payload):
    """Extract SNI from a TLS ClientHello record (best effort)."""
    try:
        if len(payload) < 6 or payload[0] != 0x16:
            return None
        rec_len = int.from_bytes(payload[3:5], "big")
        body = payload[5:5 + rec_len]
        if len(body) < 5 or body[0] != 1:
            return None
        hs_len = int.from_bytes(body[1:4], "big")
        hs = body[4:4 + hs_len]
        idx = 34
        if len(hs) < idx + 1:
            return None
        sid_len = hs[idx]
        idx += 1 + sid_len
        if len(hs) < idx + 2:
            return None
        cs_len = int.from_bytes(hs[idx:idx + 2], "big")
        idx += 2 + cs_len
        if len(hs) < idx + 1:
            return None
        comp_len = hs[idx]
        idx += 1 + comp_len
        if len(hs) < idx + 2:
            return None
        ext_len = int.from_bytes(hs[idx:idx + 2], "big")
        idx += 2
        end = min(len(hs), idx + ext_len)
        while idx + 4 <= end:
            etype = int.from_bytes(hs[idx:idx + 2], "big")
            elen = int.from_bytes(hs[idx + 2:idx + 4], "big")
            idx += 4
            if etype == 0 and elen >= 5 and idx + elen <= len(hs):
                name_len = int.from_bytes(hs[idx + 3:idx + 5], "big")
                name = hs[idx + 5:idx + 5 + name_len]
                return name.decode("ascii", "ignore").lower().strip(".")
            idx += elen
    except (IndexError, ValueError):
        return None
    return None


@dataclass
class Flow:
    client: str
    peer_ip: str
    peer_port: int
    proto: int
    first_ts: float
    last_ts: float
    bytes_out: int = 0
    bytes_in: int = 0
    pkts: int = 0
    host: str = None

    @property
    def total(self):
        return self.bytes_out + self.bytes_in


class FlowTable:
    def __init__(self, client_ip, max_flows=100000):
        self.client_ip = client_ip
        self.max_flows = max_flows
        self.flows = OrderedDict()

    def add(self, ts, size, pkt):
        if pkt.src == self.client_ip:
            peer_ip, peer_port, outgoing = pkt.dst, pkt.dport, True
        else:
            peer_ip, peer_port, outgoing = pkt.src, pkt.sport, False
        key = (peer_ip, peer_port, pkt.proto)
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= self.max_flows:
                self.flows.popitem(last=False)
            flow = Flow(self.client_ip, peer_ip, peer_port, pkt.proto, ts, ts)
            self.flows[key] = flow
        flow.last_ts = ts
        flow.pkts += 1
        if outgoing:
            flow.bytes_out += size
        else:
            flow.bytes_in += size
        return flow

    def values(self):
        return list(self.flows.values())
