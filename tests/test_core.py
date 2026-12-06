import struct
import socket

from app.core import parse_tzsp, parse_ipv4, dns_qname, tls_sni, FlowTable


def dns_query(name):
    header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    body = b""
    for label in name.split("."):
        body += bytes([len(label)]) + label.encode()
    return header + body + b"\x00\x00\x01\x00\x01"


def ipv4_udp(src, dst, sport, dport, payload):
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 17, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + udp


def tls_client_hello(sni):
    name = sni.encode()
    server_name = struct.pack(">HBH", len(name) + 3, 0, len(name)) + name
    ext = struct.pack(">HH", 0, len(server_name)) + server_name
    exts = struct.pack(">H", len(ext)) + ext
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack(">H", 2) + b"\x13\x01" + b"\x01\x00" + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def test_parse_tzsp_strips_header_and_tags():
    frame = b"ethernet-frame"
    datagram = bytes([1, 0, 0, 1]) + b"\x03\x01\x01" + b"\x00" + frame
    assert parse_tzsp(datagram) == frame
    assert parse_tzsp(b"nope") is None


def test_parse_ipv4_udp_dns():
    payload = dns_query("tiktok.com")
    packet = ipv4_udp("192.168.30.21", "192.168.30.1", 51000, 53, payload)
    eth = b"\x00" * 12 + b"\x08\x00" + packet
    parsed = parse_ipv4(eth)
    assert parsed is not None
    assert parsed.src == "192.168.30.21"
    assert parsed.dport == 53
    assert dns_qname(parsed.payload) == "tiktok.com"


def test_tls_sni_extracted():
    hello = tls_client_hello("www.youtube.com")
    assert tls_sni(hello) == "www.youtube.com"


def test_flow_table_counts_direction():
    packet = ipv4_udp("192.168.30.21", "1.1.1.1", 40000, 53, dns_query("x.com"))
    parsed = parse_ipv4(packet)
    table = FlowTable("192.168.30.21")
    flow = table.add(1000.0, 120, parsed)
    flow2 = table.add(1001.0, 80, parsed)
    assert flow is flow2
    assert flow.bytes_out == 200
    assert flow.bytes_in == 0
    assert flow.pkts == 2


def test_parse_tzsp_routeros_real_sample():
    raw = bytes.fromhex("01000001010000000000000000000000000800450205d4385d40003806d68611fd3d84c0a81e1501bbe99ce6d72bba186be03380100089593700000101080a33")
    frame = parse_tzsp(raw)
    assert frame is not None
    assert frame[12:14] == b"\x08\x00"
    pkt = parse_ipv4(frame)
    assert pkt is not None
    assert pkt.dst == "192.168.30.21"
