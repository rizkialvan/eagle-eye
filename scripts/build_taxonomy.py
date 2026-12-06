#!/usr/bin/env python3
"""Build taxonomy.sqlite from public sources (offline-friendly, run manually)."""
import argparse
import gzip
import io
import sqlite3
import sys
import urllib.request

import yaml

DLC_URL = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat_plain.yml"
IP2ASN_URL = "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz"

LOCAL = {
    "TikTok": ["tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com"],
    "YouTube": ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"],
    "WhatsApp": ["whatsapp.com", "whatsapp.net", "wa.me"],
    "Instagram": ["instagram.com", "cdninstagram.com"],
    "Facebook": ["facebook.com", "fbcdn.net"],
    "Netflix": ["netflix.com", "nflxvideo.net", "nflximg.net"],
    "Telegram": ["telegram.org", "t.me", "telegram.me"],
    "Spotify": ["spotify.com", "scdn.co"],
    "Shopee": ["shopee.co.id", "shopee.com"],
    "Tokopedia": ["tokopedia.com", "tokopedia.net"],
    "Gojek": ["gojek.com", "gojekapi.com"],
    "Grab": ["grab.com", "grab.com.sg"],
    "DANA": ["dana.id"],
    "OVO": ["ovo.id"],
    "Vidio": ["vidio.com"],
    "Lazada": ["lazada.co.id", "lazada.com"],
    "Traveloka": ["traveloka.com"],
    "CapCut": ["capcut.com"],
    "Mobile Legends": ["moonton.com", "mobilelegends.com"],
    "Garena (Free Fire)": ["garena.com", "garena.co.id", "freefiremobile.com", "ff.garena.com"],
}


def fetch(url, timeout=120):
    req = urllib.request.Request(url, headers={"User-Agent": "eagle-eye-build/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def parse_dlc(raw):
    data = yaml.safe_load(raw)
    result = []
    for item in data.get("lists", []):
        name = item.get("name") or ""
        if not name or name.startswith(("category-", "geolocation-")):
            continue
        for rule in item.get("rules") or []:
            rule = str(rule).strip()
            if rule.startswith("full:"):
                result.append((rule[5:].lower(), name, 1))
            elif rule.startswith("domain:"):
                result.append((rule[7:].lower(), name, 0))
    return result


def parse_asn(raw):
    rows = []
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        for line in gz:
            parts = line.decode("utf-8", "ignore").rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            try:
                start, end = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            rows.append((start, end, parts[2], parts[4][:60]))
    return rows


def build(out_path):
    conn = sqlite3.connect(out_path)
    conn.executescript("""
        DROP TABLE IF EXISTS apps;
        DROP TABLE IF EXISTS domain_map;
        DROP TABLE IF EXISTS ip_cidr_map;
        DROP TABLE IF EXISTS asn_range;
        CREATE TABLE apps (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE domain_map (suffix TEXT, app_id INTEGER, exact INTEGER);
        CREATE TABLE ip_cidr_map (cidr TEXT, app_id INTEGER);
        CREATE TABLE asn_range (start INTEGER, end INTEGER, asn TEXT, org TEXT);
    """)
    apps = {}
    next_id = 1

    def app_id(name):
        nonlocal next_id
        key = name.lower()
        if key not in apps:
            apps[key] = next_id
            conn.execute("INSERT INTO apps (id, name) VALUES (?, ?)", (next_id, name))
            next_id += 1
        return apps[key]

    dlc_count = 0
    try:
        raw = fetch(DLC_URL)
        rows = parse_dlc(raw)
        conn.executemany(
            "INSERT INTO domain_map (suffix, app_id, exact) VALUES (?, ?, ?)",
            [(suffix, app_id(name), exact) for suffix, name, exact in rows],
        )
        dlc_count = len(rows)
    except Exception as exc:  # noqa: BLE001
        print("WARN dlc:", exc, file=sys.stderr)

    local_count = 0
    for name, domains in LOCAL.items():
        conn.executemany(
            "INSERT INTO domain_map (suffix, app_id, exact) VALUES (?, ?, 0)",
            [(domain, app_id(name)) for domain in domains],
        )
        local_count += len(domains)

    asn_count = 0
    try:
        rows = parse_asn(fetch(IP2ASN_URL))
        conn.executemany("INSERT INTO asn_range (start, end, asn, org) VALUES (?, ?, ?, ?)", rows)
        asn_count = len(rows)
    except Exception as exc:  # noqa: BLE001
        print("WARN asn:", exc, file=sys.stderr)

    conn.execute("CREATE INDEX idx_domain ON domain_map(suffix)")
    conn.execute("CREATE INDEX idx_asn ON asn_range(start)")
    conn.commit()
    stats = {
        "apps": next_id - 1,
        "dlc_domains": dlc_count,
        "local_domains": local_count,
        "asn_ranges": asn_count,
    }
    conn.close()
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="data/taxonomy.sqlite")
    args = parser.parse_args()
    print(build(args.out))
