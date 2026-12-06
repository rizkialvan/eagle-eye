import sqlite3

from app.taxonomy import Taxonomy, registrable


def make_db(tmp_path):
    path = tmp_path / "taxonomy.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE apps (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE domain_map (suffix TEXT, app_id INTEGER, exact INTEGER);
        CREATE TABLE ip_cidr_map (cidr TEXT, app_id INTEGER);
        CREATE TABLE asn_range (start INTEGER, end INTEGER, asn TEXT, org TEXT);
    """)
    conn.execute("INSERT INTO apps VALUES (1, 'TikTok')")
    conn.execute("INSERT INTO apps VALUES (2, 'Garena (Free Fire)')")
    conn.execute("INSERT INTO domain_map VALUES ('tiktok.com', 1, 0)")
    conn.execute("INSERT INTO domain_map VALUES ('www.tiktok.com', 1, 1)")
    conn.execute("INSERT INTO ip_cidr_map VALUES ('202.181.80.0/21', 2)")
    conn.execute("INSERT INTO asn_range VALUES (0, 4294967295, '0', 'Test ISP')")
    conn.commit()
    conn.close()
    return str(path)


def test_domain_and_ip_lookup(tmp_path):
    tax = Taxonomy.open(make_db(tmp_path))
    assert tax.app_for_domain("cdn.tiktok.com") == "TikTok"
    assert tax.app_for_domain("www.tiktok.com") == "TikTok"
    assert tax.app_for_domain("unknown.example") is None
    assert tax.app_for_ip("202.181.80.5") == "Garena (Free Fire)"
    assert tax.asn_for_ip("1.1.1.1")["asn"] == "0"


def test_registrable():
    assert registrable("a.b.tokopedia.com") == "tokopedia.com"
    assert registrable("foo.co.id") == "foo.co.id"
