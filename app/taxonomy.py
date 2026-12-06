import ipaddress
import sqlite3
import threading


class Taxonomy:
    """Read-only view of taxonomy.sqlite built offline by scripts/build_taxonomy.py."""

    def __init__(self, conn):
        self._conn = conn
        self._lock = threading.Lock()
        self.apps = {row[0]: row[1] for row in conn.execute("SELECT id, name FROM apps")}
        self.exact = {}
        self.suffix = {}
        for suffix, app_id, exact in conn.execute("SELECT suffix, app_id, exact FROM domain_map"):
            target = self.exact if exact else self.suffix
            target[suffix.lower()] = app_id
        self.cidrs = []
        for cidr, app_id in conn.execute("SELECT cidr, app_id FROM ip_cidr_map"):
            try:
                self.cidrs.append((ipaddress.ip_network(cidr), app_id))
            except ValueError:
                continue
        self.cidrs.sort(key=lambda item: -item[0].prefixlen)

    @classmethod
    def open(cls, path):
        conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True, check_same_thread=False)
        return cls(conn)

    def app_name(self, app_id):
        return self.apps.get(app_id)

    def app_for_domain(self, fqdn):
        if not fqdn:
            return None
        name = fqdn.strip().lower().rstrip(".")
        if not name:
            return None
        app_id = self.exact.get(name)
        if app_id is not None:
            return self.app_name(app_id)
        parts = name.split(".")
        for idx in range(len(parts) - 1):
            app_id = self.suffix.get(".".join(parts[idx:]))
            if app_id is not None:
                return self.app_name(app_id)
        return None

    def app_for_ip(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, app_id in self.cidrs:
            if addr.version == net.version and addr in net:
                return self.app_name(app_id)
        return None

    def asn_for_ip(self, ip):
        try:
            value = int(ipaddress.ip_address(ip))
        except ValueError:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT start, end, asn, org FROM asn_range WHERE start <= ? ORDER BY start DESC LIMIT 1",
                (value,),
            ).fetchone()
        if row and value <= row[1]:
            return {"asn": row[2], "org": row[3]}
        return None


def registrable(domain):
    """Cheap eTLD+1 for display when no app label matches."""
    parts = (domain or "").lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    second = parts[-2]
    if second in {"co", "or", "ac", "go", "my", "sch", "net", "web", "gov", "id"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


BRANDS = {
    "tiktok": "TikTok", "youtube": "YouTube", "whatsapp": "WhatsApp",
    "instagram": "Instagram", "facebook": "Facebook", "netflix": "Netflix",
    "telegram": "Telegram", "spotify": "Spotify", "shopee": "Shopee",
    "tokopedia": "Tokopedia", "gojek": "Gojek", "grab": "Grab", "dana": "DANA",
    "ovo": "OVO", "vidio": "Vidio", "lazada": "Lazada", "traveloka": "Traveloka",
    "capcut": "CapCut", "apple": "Apple", "icloud": "iCloud", "google": "Google",
    "mobile legends": "Mobile Legends", "garena (free fire)": "Garena (Free Fire)",
}


def pretty_app(name):
    if not name:
        return name
    key = name.strip().lower()
    if key in BRANDS:
        return BRANDS[key]
    return name.strip()[:1].upper() + name.strip()[1:]
