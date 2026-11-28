import pytest

from keyforge.access import AccessController
from keyforge.clone import dump_card
from keyforge.core.analysis import analyze_card, decode_access_bits
from keyforge.devices.simulated import SimulatedDevice
from keyforge.harden import (
    DATA_SECURE, DATA_VALUE, TRAILER_SECURE, HardenError, access_bytes, derive_keys,
    factory_trailer, harden_card, master_key_from_env, restore_card, secure_trailer,
)

MASTER = bytes(range(32))
FF = bytes.fromhex("ffffffffffff")


def _dev(name):
    d = SimulatedDevice(name)
    return d, d.poll()


def test_access_bytes_match_known_values():
    assert access_bytes((DATA_SECURE,) * 3, TRAILER_SECURE).hex() == "787788"
    assert access_bytes(((0, 0, 0),) * 3, (0, 0, 1)).hex() == "ff0780"


def test_secure_trailer_rules():
    acc = decode_access_bits(1, secure_trailer(b"A" * 6, b"B" * 6, 0x69))
    assert acc.valid and not acc.issues
    assert acc.trailer.write_access_bits == "B" and not acc.trailer.key_b_readable
    assert all(b.write == "B" and b.read == "A|B" for b in acc.data_blocks)


def test_value_block_config_allows_decrement():
    acc = decode_access_bits(1, secure_trailer(b"A" * 6, b"B" * 6, 0x69, {0}))
    assert acc.data_blocks[0].increment == "B" and acc.data_blocks[0].decrement == "A|B"


def test_derived_keys_are_per_card_and_sector():
    assert derive_keys(MASTER, "5a3c9e21", 1) != derive_keys(MASTER, "5a3c9e21", 2)
    assert derive_keys(MASTER, "5a3c9e21", 1) != derive_keys(MASTER, "9f01aa22", 1)
    a, b = derive_keys(MASTER, "5a3c9e21", 1)
    assert a != b and len(a) == len(b) == 6


def test_harden_factory_card_and_dictionary_stops_working():
    d, ident = _dev("fabrica")
    before = analyze_card(dump_card(d, ident)).score
    rep = harden_card(d, ident, MASTER)
    assert rep.ok and rep.count("securizado") == 16
    for s in range(16):
        assert not d.authenticate(s, FF, "A")
        a, b = derive_keys(MASTER, ident.uid, s)
        assert d.authenticate(s, a, "A")
    # Con la clave A nueva no se puede escribir: solo B.
    a, b = derive_keys(MASTER, ident.uid, 1)
    d.authenticate(1, a, "A")
    with pytest.raises(RuntimeError):
        d.write_block(4, bytes(16))
    d.authenticate(1, b, "B")
    d.write_block(4, bytes(16))
    after = analyze_card(dump_card(d, ident)).score
    assert after < before


def test_harden_is_idempotent_and_restorable():
    d, ident = _dev("fabrica")
    harden_card(d, ident, MASTER)
    assert harden_card(d, ident, MASTER).count("ya securizado") == 16
    rep = restore_card(d, ident, MASTER)
    assert rep.ok and rep.count("restaurado") == 16
    assert all(d.authenticate(s, FF, "A") for s in range(16))


def test_wrong_master_cannot_restore():
    d, ident = _dev("fabrica")
    harden_card(d, ident, MASTER)
    rep = restore_card(d, ident, bytes(32))
    assert rep.count("restaurado") == 0


def test_ndef_and_unknown_sectors_are_skipped():
    d, ident = _dev("ndef")
    rep = harden_card(d, ident, MASTER)
    assert rep.ok
    skipped = {s.sector for s in rep.sectors if s.status == "omitido"}
    assert {0, 1} <= skipped
    d2, ident2 = _dev("monedero")
    rep2 = harden_card(d2, ident2, MASTER)
    assert rep2.count("omitido") == 14  # sectores 2-15 con claves privadas
    wallet = next(s for s in rep2.sectors if s.sector == 1)
    assert wallet.status == "securizado" and "monedero" in wallet.detail


def test_master_key_env(monkeypatch):
    monkeypatch.delenv("KEYFORGE_MASTER_KEY", raising=False)
    with pytest.raises(HardenError):
        master_key_from_env()
    monkeypatch.setenv("KEYFORGE_MASTER_KEY", "zz")
    with pytest.raises(HardenError):
        master_key_from_env()
    monkeypatch.setenv("KEYFORGE_MASTER_KEY", MASTER.hex())
    assert master_key_from_env() == MASTER


def test_factory_trailer_valid():
    assert factory_trailer().hex() == "ffffffffffffff078069ffffffffffff"


def test_access_control_works_after_hardening(tmp_path, monkeypatch):
    monkeypatch.setenv("KEYFORGE_MASTER_KEY", MASTER.hex())
    d, ident = _dev("fabrica")
    acc = AccessController(tmp_path / "a.json")
    acc.assign(d, ident, holder="Ana", rolling=True)
    harden_card(d, ident, MASTER)
    a, b = derive_keys(MASTER, ident.uid, 1)
    assert acc.rekey(ident.uid, b, "B")
    assert acc.verify(d, ident).granted
    assert acc.verify(d, ident).granted  # el secreto rota con la clave B

    # Registrar una tarjeta ya securizada también funciona.
    acc2 = AccessController(tmp_path / "b.json")
    acc2.assign(d, ident, holder="Ana")
    assert acc2.verify(d, ident).granted


def test_gui_harden_and_restore(monkeypatch, tmp_path):
    monkeypatch.setenv("KEYFORGE_DEVICE", "sim")
    monkeypatch.setenv("KEYFORGE_ACCESS_FILE", str(tmp_path / "access.json"))
    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path))
    monkeypatch.delenv("KEYFORGE_LOCK_PORT", raising=False)
    monkeypatch.delenv("KEYFORGE_SIM_CARD", raising=False)
    from keyforge.web.app import create_app

    client = create_app().test_client()
    monkeypatch.delenv("KEYFORGE_MASTER_KEY", raising=False)
    assert client.get("/api/harden/available").get_json()["available"] is False
    client.post("/api/sim/place", json={"name": "fabrica"})
    assert client.post("/api/harden").status_code == 400  # sin clave maestra

    monkeypatch.setenv("KEYFORGE_MASTER_KEY", MASTER.hex())
    assert client.post("/api/assign", json={"holder": "Ana", "rolling": True}).get_json()["ok"]
    before = client.post("/api/analyze").get_json()["score"]
    data = client.post("/api/harden").get_json()
    assert data["ok"] and "16 securizado" in data["message"] and "control de acceso" in data["markdown"]
    after = client.post("/api/analyze").get_json()
    assert after["score"] < before and "no se abren con el diccionario" in after["markdown"]
    data = client.post("/api/harden", json={"restore": True}).get_json()
    assert data["ok"] and "16 restaurado" in data["message"]
