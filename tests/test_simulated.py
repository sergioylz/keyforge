"""Modo demo: el lector simulado se comporta como uno real en lo que usa KeyForge."""

import pytest

from keyforge.attacks.orchestrator import attack_card
from keyforge.clone import dump_card, write_dump
from keyforge.core.analysis import analyze_card
from keyforge.core.desfire import DesfireError, inventory
from keyforge.core.models import CardType
from keyforge.devices.simulated import SimulatedDevice


def test_factory_card_is_fully_open_and_critical():
    dev = SimulatedDevice("fabrica")
    dump = dump_card(dev, dev.poll(), total_sectors=16)
    assert all(s.complete for s in dump.sectors)
    assert analyze_card(dump).level == "crítico"


def test_wallet_card_has_closed_sectors_and_insecure_wallet():
    dev = SimulatedDevice("monedero")
    dump = dump_card(dev, dev.poll(), total_sectors=16)
    assert sum(s.complete for s in dump.sectors) == 2
    an = analyze_card(dump)
    assert an.content.value_blocks == {4: 500}
    assert an.issue_counts()["monedero_inseguro"] == 1


def test_ndef_card_shows_url():
    dev = SimulatedDevice("ndef")
    an = analyze_card(dump_card(dev, dev.poll(), total_sectors=16))
    assert an.content.ndef == "URI: https://www.u-tad.com"


def test_clone_to_magic_changes_uid_and_normal_card_refuses_block0():
    dev = SimulatedDevice("fabrica")
    dump = dump_card(dev, dev.poll(), total_sectors=16)
    dev.place("cuid")
    report = write_dump(dev, dump, include_block0=True)
    assert report.ok and dev.poll().uid == "5a3c9e21"
    dev.place("monedero")
    report = write_dump(dev, dump, include_block0=True)
    assert not report.ok  # sectores con clave privada y bloque 0 no escribible


def test_desfire_and_payment_cards():
    dev = SimulatedDevice("desfire")
    info = inventory(dev.transceive, dev.poll().uid)
    assert info.generation == "DESFire EV1" and info.master_key_crypto == "DES/3DES"
    dev.place("pago")
    assert dev.poll().card_type is CardType.ISO14443_4
    with pytest.raises(DesfireError):
        inventory(dev.transceive, dev.poll().uid)


def test_no_card_and_unknown_card():
    dev = SimulatedDevice()
    assert dev.poll() is None
    with pytest.raises(KeyError):
        dev.place("no-existe")


def test_gui_demo_mode_places_cards_and_opens_simulated_lock(monkeypatch, tmp_path):
    monkeypatch.setenv("KEYFORGE_DEVICE", "sim")
    monkeypatch.setenv("KEYFORGE_ACCESS_FILE", str(tmp_path / "access.json"))
    monkeypatch.delenv("KEYFORGE_LOCK_PORT", raising=False)
    monkeypatch.delenv("KEYFORGE_SIM_CARD", raising=False)
    from keyforge.web.app import create_app

    client = create_app().test_client()
    status = client.get("/api/status").get_json()
    assert status["sim"]["current"] is None and status["lock"]["connected"]
    assert client.post("/api/sim/place", json={"name": "fabrica"}).get_json()["ok"]
    assert client.post("/api/assign", json={"holder": "Ana"}).get_json()["ok"]
    assert client.post("/api/open").get_json()["ok"]
    assert client.post("/api/sim/place", json={"name": "no-existe"}).status_code == 404
    assert client.post("/api/sim/place", json={}).get_json()["ok"]


def test_reader_connection_released_after_granted_access(monkeypatch, tmp_path):
    """Tras un acceso concedido (que autentica en la tarjeta) se cierra la
    conexión con ella; si no, el ACR122U real se quedaba enganchado."""
    import time

    monkeypatch.setenv("KEYFORGE_DEVICE", "sim")
    monkeypatch.setenv("KEYFORGE_ACCESS_FILE", str(tmp_path / "access.json"))
    monkeypatch.delenv("KEYFORGE_LOCK_PORT", raising=False)
    monkeypatch.delenv("KEYFORGE_SIM_CARD", raising=False)
    from keyforge.web.app import create_app

    app = create_app()
    client = app.test_client()
    reader = app.config["KEYFORGE_READER"]
    client.post("/api/sim/place", json={"name": "fabrica"})
    assert client.post("/api/assign", json={"holder": "Ana"}).get_json()["ok"]
    client.post("/api/sim/place", json={})
    time.sleep(1.2)

    calls = []
    original = reader.release_card
    monkeypatch.setattr(reader, "release_card", lambda: (calls.append(time.monotonic()), original())[1])
    client.post("/api/sim/place", json={"name": "fabrica"})
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        last = client.get("/api/status").get_json()["access"]["last"]
        if last and last.get("granted"):
            break
        time.sleep(0.1)
    assert last and last["granted"]
    time.sleep(0.3)
    assert len(calls) >= 2  # antes y DESPUÉS de verificar el acceso


def test_demo_switch_at_runtime(monkeypatch, tmp_path):
    """El interruptor de la GUI cambia entre el lector real y el simulado sin
    reiniciar, y los empleados de la demo van en un fichero aparte."""
    monkeypatch.delenv("KEYFORGE_DEVICE", raising=False)
    monkeypatch.setenv("KEYFORGE_ACCESS_FILE", str(tmp_path / "access.json"))
    monkeypatch.delenv("KEYFORGE_LOCK_PORT", raising=False)
    monkeypatch.delenv("KEYFORGE_SIM_CARD", raising=False)
    from keyforge.web.app import create_app

    client = create_app().test_client()
    assert client.get("/api/status").get_json()["demo"] is False
    assert client.post("/api/sim/place", json={"name": "fabrica"}).status_code == 400

    assert client.post("/api/demo", json={"on": True}).get_json()["demo"] is True
    status = client.get("/api/status").get_json()
    assert status["sim"] and status["lock"]["connected"]
    client.post("/api/sim/place", json={"name": "fabrica"})
    assert client.post("/api/assign", json={"holder": "Demo"}).get_json()["ok"]
    assert (tmp_path / "access-demo.json").exists() and not (tmp_path / "access.json").exists()

    assert client.post("/api/demo", json={"on": False}).get_json()["demo"] is False
    status = client.get("/api/status").get_json()
    assert status["sim"] is None and status["access"]["cards"] == []


def _demo_client(monkeypatch, tmp_path):
    monkeypatch.setenv("KEYFORGE_DEVICE", "sim")
    monkeypatch.setenv("KEYFORGE_ACCESS_FILE", str(tmp_path / "access.json"))
    monkeypatch.delenv("KEYFORGE_LOCK_PORT", raising=False)
    monkeypatch.delenv("KEYFORGE_SIM_CARD", raising=False)
    from keyforge.web.app import create_app

    return create_app().test_client()


def test_gui_clone_copies_uid_by_default_on_cuid(monkeypatch, tmp_path):
    client = _demo_client(monkeypatch, tmp_path)
    client.post("/api/sim/place", json={"name": "fabrica"})
    assert client.post("/api/clone/read").get_json()["ok"]
    client.post("/api/sim/place", json={"name": "cuid"})
    r = client.post("/api/clone/write", json={}).get_json()  # sin indicar nada: copia el UID
    assert r["ok"] and r["uid_copied"] and r["final_uid"] == "5a3c9e21" == r["source_uid"]


def test_gui_clone_to_normal_card_copies_data_and_explains_uid(monkeypatch, tmp_path):
    client = _demo_client(monkeypatch, tmp_path)
    client.post("/api/sim/place", json={"name": "fabrica"})
    client.post("/api/clone/read")
    client.post("/api/sim/place", json={"name": "ndef"})  # Classic normal: bloque 0 de solo lectura
    r = client.post("/api/clone/write", json={"include_block0": True}).get_json()
    assert r["ok"] and not r["uid_copied"] and "no es magic" in r["uid_note"]
    assert r["final_uid"] == r["target_uid"] and r["written"] > 0


def test_gui_clone_without_uid_says_so(monkeypatch, tmp_path):
    client = _demo_client(monkeypatch, tmp_path)
    client.post("/api/sim/place", json={"name": "fabrica"})
    client.post("/api/clone/read")
    client.post("/api/sim/place", json={"name": "cuid"})
    r = client.post("/api/clone/write", json={"include_block0": False}).get_json()
    assert r["ok"] and not r["uid_copied"] and "UID distinto" in r["uid_note"]
