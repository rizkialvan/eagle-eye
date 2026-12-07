import hashlib
import hmac
import json
import os
import secrets

from . import config

ITERATIONS = 200_000


def hash_password(password, salt=None, iterations=ITERATIONS):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iterations)
    return {"salt": salt, "hash": digest.hex(), "iterations": iterations}


def check_password(password, record):
    if not record:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), record["salt"].encode(), int(record.get("iterations", ITERATIONS))
    )
    return hmac.compare_digest(digest.hex(), record["hash"])


def load_users():
    try:
        with open(config.AUTH_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def save_users(users):
    config.STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = str(config.AUTH_FILE) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(users, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, config.AUTH_FILE)


def verify(username, password):
    users = load_users()
    record = users.get(username)
    if record:
        return check_password(password, record)
    # fallback ke env selama password belum pernah diubah
    return hmac.compare_digest(username, config.ADMIN_USER) and hmac.compare_digest(password, config.ADMIN_PASS)


def change_password(username, new_password):
    users = load_users()
    users[username] = hash_password(new_password)
    save_users(users)
