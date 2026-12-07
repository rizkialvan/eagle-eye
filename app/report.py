import csv
import io
import time

from .taxonomy import pretty_app, registrable


CONF_DPI = "nDPI"
CONF_DOMAIN = "domain"
CONF_ASN = "ASN (kemungkinan)"
CONF_UNKNOWN = "dst-IP"


def build_report(session, taxonomy):
    """session.flows -> dict ready for template/export."""
    groups = {}
    for flow in session.flows.values():
        app, source, detail = classify_flow(flow, taxonomy)
        app = pretty_app(app)
        key = app.lower()
        group = groups.setdefault(key, {
            "name": app,
            "bytes": 0,
            "flows": 0,
            "source": source,
            "domains": {},
        })
        group["bytes"] += flow.total
        group["flows"] += 1
        if flow.host:
            group["domains"][flow.host] = group["domains"].get(flow.host, 0) + flow.total
        elif detail:
            group["domains"].setdefault(detail, 0)
        if source == CONF_ASN and group["source"] == CONF_DOMAIN:
            group["source"] = CONF_ASN
    total = sum(g["bytes"] for g in groups.values()) or 1
    apps = sorted(groups.values(), key=lambda g: -g["bytes"])
    for app in apps:
        app["pct"] = round(100.0 * app["bytes"] / total, 1)
        top = sorted(app["domains"].items(), key=lambda kv: -kv[1])[:3]
        app["top_domains"] = [name for name, _ in top]
    return {
        "client": session.client_ip,
        "mode": session.mode,
        "started": session.started_at,
        "started_str": time.strftime("%d %b %Y %H:%M:%S", time.localtime(session.started_at)),
        "finished": time.time(),
        "duration_sec": int(time.time() - session.started_at),
        "total_bytes": total,
        "apps": apps,
        "unknown_pct": round(100.0 * sum(a["bytes"] for a in apps if a["source"] == CONF_UNKNOWN) / total, 1),
    }


def classify_flow(flow, taxonomy):
    if flow.host:
        app = taxonomy.app_for_domain(flow.host)
        if app:
            return app, CONF_DOMAIN, None
        return registrable(flow.host), CONF_DOMAIN, None
    app = taxonomy.app_for_ip(flow.peer_ip)
    if app:
        return app, CONF_DPI, None
    asn = taxonomy.asn_for_ip(flow.peer_ip)
    if asn and asn.get("org"):
        return normalize_org(asn["org"], asn.get("asn")), CONF_ASN, flow.peer_ip
    return "Tidak Dikenal", CONF_UNKNOWN, flow.peer_ip


SUFFIXES = {"inc", "inc.", "ltd", "ltd.", "limited", "llc", "corp", "corp.",
            "corporation", "co", "co.", "gmbh", "b.v.", "s.a.", "pt", "tbk",
            "pte", "plc", "private", "group", "holdings", "sas", "sa"}


def normalize_org(org, asn=""):
    """'APPLE-ENGINEERING Apple Inc' -> 'Apple'; keep short, human labels."""
    parts = [part.strip("-.,") for part in str(org or "").replace(",", " ").split()]
    parts = [part for part in parts if part]
    keep = [part for part in parts if not (part.isupper() and (len(part) > 3 or "-" in part))]
    words = keep if keep else parts
    words = [word for word in words if word.lower() not in SUFFIXES]
    text = " ".join(words).strip(" .")
    if not text:
        return "AS%s" % asn if asn else "Tidak Dikenal"
    if text.isupper():
        text = text.title()
    seen = []
    for word in text.split():
        if word.lower() not in [item.lower() for item in seen]:
            seen.append(word)
    result = " ".join(seen[:2])
    return result[:40] or ("AS%s" % asn if asn else "Tidak Dikenal")


def _safe(value):
    text = str(value)
    if text and text[0] in "=+-@":
        return "'" + text
    return text


def to_csv(report):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["eagle-eye report"])
    writer.writerow(["client", report["client"]])
    writer.writerow(["mode", report["mode"]])
    writer.writerow(["started", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(report["started"]))])
    writer.writerow(["duration_sec", report["duration_sec"]])
    writer.writerow(["total_bytes", report["total_bytes"]])
    writer.writerow([])
    writer.writerow(["aplikasi", "bytes", "persen", "flows", "top_domain", "sumber_label"])
    for app in report["apps"]:
        writer.writerow([
            _safe(app["name"]),
            app["bytes"],
            app["pct"],
            app["flows"],
            _safe(", ".join(app["top_domains"])),
            app["source"],
        ])
    data = buf.getvalue()
    return ("\ufeff" + data).encode("utf-8")
