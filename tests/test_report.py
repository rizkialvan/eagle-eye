from types import SimpleNamespace

from app.report import build_report, to_csv, normalize_org
from app.core import Flow


class FakeTaxonomy:
    def app_for_domain(self, domain):
        if domain.endswith("tiktokcdn.com"):
            return "TikTok"
        return None

    def app_for_ip(self, ip):
        return None

    def asn_for_ip(self, ip):
        return {"asn": "58816", "org": "GARENA ONLINE PRIVATE LIMITED"}


def test_report_groups_and_headline():
    flows = {
        1: Flow("192.168.30.21", "1.1.1.1", 443, 6, 0, 0, bytes_out=300, host="v16.tiktokcdn.com"),
        2: Flow("192.168.30.21", "2.2.2.2", 443, 6, 0, 0, bytes_out=700, host="www.facebook.com"),
    }
    session = SimpleNamespace(client_ip="192.168.30.21", mode="capture", started_at=0,
                              flows=SimpleNamespace(values=lambda: list(flows.values())))
    report = build_report(session, FakeTaxonomy())
    names = [app["name"] for app in report["apps"]]
    assert "TikTok" in names
    assert report["total_bytes"] == 1000
    tiktok = next(app for app in report["apps"] if app["name"] == "TikTok")
    assert tiktok["pct"] == 30.0


def test_csv_escapes_formula_and_has_bom():
    report = {
        "client": "192.168.30.21", "mode": "capture", "started": 0, "duration_sec": 60,
        "total_bytes": 10,
        "apps": [{"name": "=evil", "bytes": 10, "pct": 100.0, "flows": 1,
                  "top_domains": ["+bad.com"], "source": "domain"}],
    }
    data = to_csv(report).decode("utf-8-sig")
    assert "'=evil" in data
    assert "'+bad.com" in data


def test_normalize_org():
    assert normalize_org("APPLE-AUSTIN Apple Inc", "6185") == "Apple"
    assert normalize_org("APPLE-ENGINEERING Apple .", "714") == "Apple"
    assert normalize_org("- Kaopu Cloud HK Limited", "1") == "Kaopu Cloud"
    assert normalize_org("GARENA ONLINE PRIVATE LIMITED", "58816") == "Garena Online"

def test_normalize_org_dedupes():
    assert normalize_org("OVH OVH SAS", "16276") == "Ovh"
