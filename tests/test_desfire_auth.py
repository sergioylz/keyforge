import pytest

from keyforge.core.desfire import inventory, render_markdown
from keyforge.core.desfire_auth import _aes, _des, check_default_master_key, rotl
from keyforge.devices.simulated import SimulatedDevice


def _dev(name, master=None):
    d = SimulatedDevice(name)
    if master:
        d.catalog[name].desfire_master = master
    return d, d.poll()


def test_crypto_matches_published_vectors():
    # DES y AES con clave y bloque a cero: valores de referencia publicados.
    assert _des(bytes(8), False, bytes(8)).hex() == "8ca64de9c1b123a7"
    assert _aes(bytes(16), False, bytes(16)).hex() == "66e94bd4ef8a2c3b884cfa59ca342b2e"
    assert rotl(b"\x01\x02\x03") == b"\x02\x03\x01"


@pytest.mark.parametrize("kind,key,crypto", [
    ("DES", bytes(8), "DES/3DES"),
    ("AES", bytes(16), "AES"),
    ("3K3DES", bytes(24), "3K3DES"),
])
def test_factory_key_accepted_for_each_type(kind, key, crypto):
    d, _ = _dev("desfire", (kind, key))
    r = check_default_master_key(d.transceive, crypto)
    assert r.is_default is True


@pytest.mark.parametrize("kind,key,crypto", [
    ("DES", bytes.fromhex("0123456789abcdef"), "DES/3DES"),
    ("AES", bytes(range(16)), "AES"),
])
def test_changed_key_rejected(kind, key, crypto):
    d, _ = _dev("desfire", (kind, key))
    r = check_default_master_key(d.transceive, crypto)
    assert r.is_default is False


def test_unknown_key_type_tries_all():
    d, _ = _dev("desfire", ("AES", bytes(16)))
    assert check_default_master_key(d.transceive, None).is_default is True


def test_inventory_only_checks_when_asked():
    d, ident = _dev("desfire")
    info = inventory(d.transceive, ident.uid)
    assert info.default_master_key is None
    assert "sin comprobar" in render_markdown(info, ident.uid)


def test_factory_key_raises_risk_and_explains_fix():
    d, ident = _dev("desfire")
    info = inventory(d.transceive, ident.uid, check_default_key=True)
    assert info.default_master_key is True
    assert dict(info.breakdown)["Clave maestra de fábrica"] == 30
    md = render_markdown(info, ident.uid)
    assert "Clave de fábrica: SÍ" in md and "diversificada" in md


def test_changed_key_in_use_card():
    d, ident = _dev("desfire-apps")
    info = inventory(d.transceive, ident.uid, check_default_key=True)
    assert info.default_master_key is False
    assert "Clave maestra de fábrica" not in dict(info.breakdown)
    # La exploración de aplicaciones sigue funcionando después de comprobar la clave.
    assert [a.aid for a in info.apps] == ["A1B2C3", "C0FFEE"]


def test_gui_check_key(monkeypatch, tmp_path):
    monkeypatch.setenv("KEYFORGE_DEVICE", "sim")
    monkeypatch.setenv("KEYFORGE_ACCESS_FILE", str(tmp_path / "access.json"))
    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path))
    monkeypatch.delenv("KEYFORGE_LOCK_PORT", raising=False)
    monkeypatch.delenv("KEYFORGE_SIM_CARD", raising=False)
    from keyforge.web.app import create_app

    client = create_app().test_client()
    client.post("/api/sim/place", json={"name": "desfire"})
    plain = client.post("/api/analyze").get_json()
    checked = client.post("/api/analyze", json={"check_key": True}).get_json()
    assert "sin comprobar" in plain["markdown"]
    assert "Clave de fábrica: SÍ" in checked["markdown"] and checked["score"] >= plain["score"]


def test_result_shown_even_if_key_settings_are_hidden():
    """Una DESFire bien configurada no deja leer GetKeySettings sin clave: el
    resultado de la comprobación tiene que verse igualmente."""
    d, ident = _dev("desfire")

    def hidden_settings(apdu):
        apdu = bytes(apdu)
        if apdu[1] == 0x45 and d._desfire_app is None:
            return b"", 0x91, 0xAE
        return d.transceive(apdu)

    info = inventory(hidden_settings, ident.uid, check_default_key=True)
    assert not info.key_settings_readable and info.default_master_key is True
    md = render_markdown(info, ident.uid)
    assert "Configuración no legible" in md and "Clave de fábrica: SÍ" in md


def test_gui_message_mentions_result(monkeypatch, tmp_path):
    monkeypatch.setenv("KEYFORGE_DEVICE", "sim")
    monkeypatch.setenv("KEYFORGE_ACCESS_FILE", str(tmp_path / "access.json"))
    monkeypatch.setenv("KEYFORGE_REPORTS_DIR", str(tmp_path))
    monkeypatch.delenv("KEYFORGE_LOCK_PORT", raising=False)
    monkeypatch.delenv("KEYFORGE_SIM_CARD", raising=False)
    from keyforge.web.app import create_app

    client = create_app().test_client()
    client.post("/api/sim/place", json={"name": "desfire-apps"})
    msg = client.post("/api/analyze", json={"check_key": True}).get_json()["message"]
    assert "no es la de fábrica" in msg
    assert "fábrica" not in client.post("/api/analyze").get_json()["message"]
