import os
import sys
import tempfile
import types

import pytest

if "serial" not in sys.modules:
    try:
        import serial  # noqa: F401
    except ImportError:
        stub = types.ModuleType("serial")
        stub.Serial = object
        sys.modules["serial"] = stub

from keyforge.attacks.known_keys import KNOWN_KEYS
from keyforge.core.models import CardIdentity, CardType
from keyforge.web import app as appmod


class _World:
    """Dos tarjetas simuladas y cuál está sobre el lector."""

    cards: dict = {}
    current: str | None = None


class _FakeReader(appmod.ACR122UDevice):
    def connect(self): ...
    def release_card(self): ...

    def poll(self):
        return (
            CardIdentity(uid=_World.current, card_type=CardType.MIFARE_CLASSIC_1K)
            if _World.current
            else None
        )

    def authenticate(self, sector, key, key_type="A"):
        return _World.current is not None and key == KNOWN_KEYS[0]

    def read_block(self, block):
        return _World.cards[_World.current].get(block, b"\x00" * 16)

    def write_block(self, block, data):
        _World.cards[_World.current][block] = bytes(data)


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("KEYFORGE_ACCESS_FILE", str(tmp_path / "access.json"))
    monkeypatch.setenv("KEYFORGE_DUMPS_DIR", str(tmp_path / "dumps"))
    monkeypatch.delenv("KEYFORGE_LOCK_PORT", raising=False)
    monkeypatch.setattr(appmod, "ACR122UDevice", _FakeReader)
    _World.cards = {
        "aaaa": {b: bytes([b]) * 16 if b % 4 != 3 else KNOWN_KEYS[0] + bytes.fromhex("FF078069") + b"\xff" * 6 for b in range(64)},
        "bbbb": {b: b"\x00" * 16 if b % 4 != 3 else KNOWN_KEYS[0] + bytes.fromhex("FF078069") + b"\xff" * 6 for b in range(64)},
    }
    _World.current = None
    return appmod.create_app().test_client()


def test_clone_two_steps_copies_source_into_target(client):
    _World.current = "aaaa"
    assert client.post("/api/clone/read").get_json()["ok"]
    assert client.get("/api/status").get_json()["clone"]["stage"] == "source_ready"

    _World.current = "bbbb"
    result = client.post("/api/clone/write").get_json()

    assert result["ok"] and result["written"] == 47
    assert _World.cards["bbbb"][5] == _World.cards["aaaa"][5]
    assert client.get("/api/status").get_json()["clone"]["stage"] == "idle"


def test_write_without_reading_source_is_rejected(client):
    _World.current = "bbbb"
    assert client.post("/api/clone/write").status_code == 400


def test_cannot_write_onto_the_source_card(client):
    _World.current = "aaaa"
    client.post("/api/clone/read")
    assert client.post("/api/clone/write").status_code == 400


def test_clone_then_cloned_card_is_authorized(client):
    _World.current = "aaaa"
    client.post("/api/assign", json={"check_uid": False})
    client.post("/api/clone/read")
    _World.current = "bbbb"
    client.post("/api/clone/write")

    from keyforge.access import AccessController
    ctl = AccessController(os.environ["KEYFORGE_ACCESS_FILE"])
    reader = _FakeReader()
    assert ctl.verify(reader, CardIdentity(uid="bbbb")).granted


def test_report_endpoint_generates_and_saves_markdown(client, tmp_path, monkeypatch):
    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path / "reports"))

    _World.current = None
    assert client.post("/api/report").status_code == 400

    _World.current = "aaaa"
    data = client.post("/api/report").get_json()
    assert data["ok"] and "# Informe KeyForge" in data["markdown"]
    assert (tmp_path / "reports" / "aaaa.md").exists()


def test_revoke_endpoint_invalidates_copy_made_before(client):
    _World.current = "aaaa"
    assert client.post("/api/assign", json={"check_uid": False}).get_json()["ok"]

    # copia del contenido actual en "bbbb"
    _World.cards["bbbb"] = dict(_World.cards["aaaa"])

    assert client.post("/api/revoke").get_json()["ok"]   # rota con la original puesta

    _World.current = "bbbb"
    assert client.post("/api/revoke").status_code == 400  # la copia vieja ya no es válida


def test_randomize_endpoint_rewrites_the_card(client):
    _World.current = None
    assert client.post("/api/randomize", json={}).status_code == 400

    _World.current = "aaaa"
    before = dict(_World.cards["aaaa"])
    data = client.post("/api/randomize", json={"new_uid": False}).get_json()
    assert data["ok"]
    assert _World.cards["aaaa"][5] != before[5]
    assert _World.cards["aaaa"][7] == before[7]  # trailer intacto


def test_report_with_ai_falls_back_when_not_configured(client, tmp_path, monkeypatch):
    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.delenv("KEYFORGE_LLM_API_KEY", raising=False)
    _World.current = "aaaa"
    data = client.post("/api/report", json={"ai": True}).get_json()
    assert data["ok"] and "Resumen con IA no disponible" in data["markdown"]
    assert client.get("/api/status").get_json()["ai_enabled"] is False


def test_fleet_audit_detects_reused_factory_key(client):
    _World.current = "aaaa"
    first = client.post("/api/fleet/add").get_json()
    assert first["ok"]
    status = client.get("/api/status").get_json()["fleet"]
    assert [c["uid"] for c in status["cards"]] == ["aaaa"]
    assert status["cards"][0]["recovered"] == 16
    assert status["reused"] == []  # con una sola tarjeta no hay nada que comparar

    _World.current = "bbbb"
    assert client.post("/api/fleet/add").get_json()["ok"]
    status = client.get("/api/status").get_json()["fleet"]
    assert len(status["cards"]) == 2
    assert status["reused"][0]["key"] == "ffffffffffff"
    assert status["reused"][0]["factory"] is True
    assert sorted(status["reused"][0]["uids"]) == ["aaaa", "bbbb"]


def test_fleet_rejects_duplicate_card_and_missing_card(client):
    assert client.post("/api/fleet/add").status_code == 400  # sin tarjeta
    _World.current = "aaaa"
    assert client.post("/api/fleet/add").get_json()["ok"]
    assert client.post("/api/fleet/add").status_code == 409  # misma tarjeta


def test_fleet_reset_empties_the_fleet(client):
    _World.current = "aaaa"
    client.post("/api/fleet/add")
    assert client.post("/api/fleet/reset").get_json()["ok"]
    assert client.get("/api/status").get_json()["fleet"]["cards"] == []
