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
    client.post("/api/assign", json={"check_uid": False, "holder": "Ana"})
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
    assert client.post("/api/assign", json={"check_uid": False, "holder": "Ana"}).get_json()["ok"]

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


def _present(client, uid):
    """Simula que una tarjeta entra en el campo: el hilo de sondeo la detecta
    y, en modo auditoría, la audita sola."""
    import time

    _World.current = uid
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        fleet = client.get("/api/status").get_json()["fleet"]
        if any(c["uid"] == uid for c in fleet["cards"]):
            break
        time.sleep(0.1)
    _World.current = None
    time.sleep(1.2)  # el lector "ve" que se retiró y vuelve a armarse


def test_fleet_mode_audits_cards_automatically_and_summarises(client):
    assert client.post("/api/fleet/start").get_json()["ok"]
    _present(client, "aaaa")
    _present(client, "bbbb")
    assert client.post("/api/fleet/stop").get_json()["ok"]

    fleet = client.get("/api/status").get_json()["fleet"]
    assert fleet["active"] is False
    assert [c["uid"] for c in fleet["cards"]] == ["aaaa", "bbbb"]
    assert fleet["cards"][0]["recovered"] == 16
    assert fleet["reused"][0]["key"] == "ffffffffffff"
    assert fleet["reused"][0]["factory"] is True
    assert sorted(fleet["reused"][0]["uids"]) == ["aaaa", "bbbb"]


def test_fleet_mode_ignores_repeated_card(client):
    client.post("/api/fleet/start")
    _World.current = "aaaa"
    import time

    time.sleep(1.5)
    _World.current = None
    time.sleep(1.2)
    _World.current = "aaaa"
    time.sleep(1.5)
    client.post("/api/fleet/stop")
    assert len(client.get("/api/status").get_json()["fleet"]["cards"]) == 1


def test_fleet_reset_empties_the_fleet(client):
    client.post("/api/fleet/start")
    _present(client, "aaaa")
    client.post("/api/fleet/stop")
    assert client.post("/api/fleet/reset").get_json()["ok"]
    assert client.get("/api/status").get_json()["fleet"]["cards"] == []


def test_fleet_start_counts_card_already_on_the_reader(client):
    import time

    _World.current = "aaaa"
    time.sleep(1.2)  # el sondeo ya la vio antes de empezar
    client.post("/api/fleet/start")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if client.get("/api/status").get_json()["fleet"]["cards"]:
            break
        time.sleep(0.1)
    client.post("/api/fleet/stop")
    assert [c["uid"] for c in client.get("/api/status").get_json()["fleet"]["cards"]] == ["aaaa"]


def test_fleet_plan_after_stop(client, tmp_path, monkeypatch):
    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path))
    assert client.post("/api/fleet/plan").status_code == 400  # flota vacía
    client.post("/api/fleet/start")
    _present(client, "aaaa")
    assert client.post("/api/fleet/plan").status_code == 409  # todavía en marcha
    _present(client, "bbbb")
    client.post("/api/fleet/stop")
    data = client.post("/api/fleet/plan", json={"ai": False}).get_json()
    assert data["ok"]
    assert "Claves reutilizadas en la flota" in data["markdown"]
    assert "Detalle por tarjeta" in data["markdown"]  # análisis local de cada tarjeta
    assert list(tmp_path.glob("plan-flota-*.md"))


def test_fleet_html_report(client, tmp_path, monkeypatch):
    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path))
    assert client.post("/api/fleet/report").status_code == 400  # flota vacía
    client.post("/api/fleet/start")
    _present(client, "aaaa")
    _present(client, "bbbb")
    client.post("/api/fleet/stop")
    data = client.post("/api/fleet/report").get_json()
    assert data["ok"] and data["url"].startswith("/reports/informe-")
    page = client.get(data["url"])
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "<!DOCTYPE html>" in text and "Auditoría de 2 tarjetas" in text
    assert "Claves reutilizadas en la flota" in text
    assert "<script" not in text  # autocontenido y sin código


def test_reports_route_only_serves_reports(client, tmp_path, monkeypatch):
    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path))
    (tmp_path / "plan-flota-1.md").write_text("secreto")
    assert client.get("/reports/plan-flota-1.md").status_code == 404
    assert client.get("/reports/..%2F.env").status_code == 404


def test_analyze_desfire_from_gui(client, tmp_path, monkeypatch):
    from keyforge.core.models import CardIdentity, CardType
    from tests.test_desfire import FakeDesfire
    from keyforge.web import app as appmod

    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path))
    reader = client.application.config["KEYFORGE_READER"]
    monkeypatch.setattr(reader, "poll", lambda: CardIdentity(uid="04112233445566", card_type=CardType.ISO14443_4))
    monkeypatch.setattr(reader, "transceive", FakeDesfire(), raising=False)
    data = client.post("/api/analyze").get_json()
    assert data["ok"] and "DESFire EV1" in data["message"]
    assert "Inventario DESFire" in data["markdown"]


def test_payment_card_is_not_analysed(client, tmp_path, monkeypatch):
    from keyforge.core.models import CardIdentity, CardType

    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path))
    reader = client.application.config["KEYFORGE_READER"]
    monkeypatch.setattr(reader, "poll", lambda: CardIdentity(uid="08aabbcc", card_type=CardType.ISO14443_4))
    monkeypatch.setattr(reader, "transceive", lambda apdu: (b"", 0x6E, 0x00), raising=False)
    data = client.post("/api/analyze").get_json()
    assert not data["ok"] and "tarjeta de pago" in data["message"]
    assert not list(tmp_path.glob("*.md"))  # no se guarda nada de una tarjeta de pago


def test_employees_permissions_and_log_from_gui(client):
    _World.current = "aaaa"
    assert client.post("/api/assign", json={"holder": ""}).status_code == 400  # falta el nombre
    assert client.post("/api/assign", json={"holder": "Ana", "allowed": False}).get_json()["ok"]
    status = client.get("/api/status").get_json()["access"]
    assert status["cards"] == [{"uid": "aaaa", "holder": "Ana", "allowed": False, "check_uid": True, "rolling": False, "uses": 0}]
    assert client.post("/api/cards/aaaa/allowed", json={"allowed": True}).get_json()["ok"]
    assert client.get("/api/status").get_json()["access"]["cards"][0]["allowed"] is True
    assert client.delete("/api/cards/aaaa").get_json()["ok"]
    assert client.delete("/api/cards/aaaa").status_code == 404
