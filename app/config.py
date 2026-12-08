import os
from pathlib import Path


def _env(key, default=None):
    return os.environ.get(key, default)


CLIENT_POOL = _env("CLIENT_POOL", "192.168.30.0/24")
ROUTER_HOST = _env("ROUTER_HOST", "10.243.255.1")
ROUTER_USER = _env("ROUTER_USER", "hermes")
ROUTER_PASS = _env("ROUTER_PASS", "")
ROUTER_PORT = int(_env("ROUTER_PORT", "8728"))
SENSOR_IP = _env("SENSOR_IP", "10.243.255.250")
TZSP_PORT = int(_env("TZSP_PORT", "37008"))

DATA_DIR = Path(_env("DATA_DIR", "/opt/eagle-eye/data"))
SESSION_DIR = Path(_env("SESSION_DIR", "/dev/shm/eagle-eye"))
STATE_DIR = Path(_env("STATE_DIR", "/app/state"))
AUTH_FILE = Path(_env("AUTH_FILE", str(STATE_DIR / "auth.json")))
TAXONOMY_DB = Path(_env("TAXONOMY_DB", str(DATA_DIR / "taxonomy.sqlite")))

ADMIN_USER = _env("ADMIN_USER", "admin")
ADMIN_PASS = _env("ADMIN_PASS", "admin")
SECRET = _env("SECRET", "eagle-eye-dev-secret")

MAX_SESSION_SEC = int(_env("MAX_SESSION_SEC", "3600"))
MIN_SESSION_SEC = int(_env("MIN_SESSION_SEC", "60"))
VIEW_IDLE_SEC = int(_env("VIEW_IDLE_SEC", "60"))
WATCHDOG_SEC = int(_env("WATCHDOG_SEC", "15"))
RECONCILE_EVERY = int(_env("RECONCILE_EVERY", "20"))
LIVE_WINDOW_SEC = int(_env("LIVE_WINDOW_SEC", "90"))
REPORT_TTL_SEC = int(_env("REPORT_TTL_SEC", "600"))
MAX_FLOWS = int(_env("MAX_FLOWS", "100000"))
