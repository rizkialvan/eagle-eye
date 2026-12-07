from app import auth, config


def test_password_hash_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "AUTH_FILE", tmp_path / "auth.json")
    monkeypatch.setattr(config, "STATE_DIR", tmp_path)
    record = auth.hash_password("rahasia123")
    assert auth.check_password("rahasia123", record)
    assert not auth.check_password("salah", record)


def test_change_password_persists(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "AUTH_FILE", tmp_path / "auth.json")
    monkeypatch.setattr(config, "STATE_DIR", tmp_path)
    auth.change_password("admin", "passwordBaru9")
    assert auth.verify("admin", "passwordBaru9")
    assert not auth.verify("admin", "passwordLama", )
