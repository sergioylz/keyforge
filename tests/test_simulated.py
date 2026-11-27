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
