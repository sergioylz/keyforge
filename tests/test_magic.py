from keyforge.core.magic import check_magic
from keyforge.core.models import CardIdentity, CardType
from keyforge.devices.simulated import SimulatedDevice


def _check(name, hide_magic=True):
    d = SimulatedDevice(name)
    ident = d.poll()
    if hide_magic:  # el ACR122U no sabe de antemano si es magic
        ident = CardIdentity(uid=ident.uid, atr=ident.atr, card_type=ident.card_type)
    return d, check_magic(d, ident), None


def test_cuid_is_detected_and_card_unchanged():
    d, r, _ = _check("cuid")
    assert r.is_magic and r.label == "Gen 2 / CUID"
    assert d.poll().uid == "1c3c76a9"


def test_original_card_is_normal():
    _, r, _ = _check("fabrica")
    assert r.status == "normal" and "Gen 1a" in r.detail


def test_wallet_card_is_normal():
    _, r, _ = _check("monedero")
    assert r.status == "normal"


def test_non_classic_is_skipped():
    _, r, _ = _check("desfire")
    assert r.status == "desconocido"


def test_inconsistent_block0_is_never_written():
    d = SimulatedDevice("cuid")
    ident = d.poll()
    fake = CardIdentity(uid="deadbeef", card_type=CardType.MIFARE_CLASSIC_1K)
    r = check_magic(d, fake)
    assert r.status == "desconocido" and "no se escribe" in r.detail
    assert d.poll().uid == ident.uid


def test_gui_magic_button(monkeypatch, tmp_path):
    monkeypatch.setenv("KEYFORGE_DEVICE", "sim")
    monkeypatch.setenv("KEYFORGE_ACCESS_FILE", str(tmp_path / "access.json"))
    monkeypatch.delenv("KEYFORGE_LOCK_PORT", raising=False)
    monkeypatch.delenv("KEYFORGE_SIM_CARD", raising=False)
    from keyforge.web.app import create_app

    client = create_app().test_client()
    assert client.post("/api/magic").status_code == 400  # sin tarjeta
    client.post("/api/sim/place", json={"name": "fabrica"})
    data = client.post("/api/magic").get_json()
    assert data["ok"] and data["status"] == "normal"
    client.post("/api/sim/place", json={"name": "cuid"})
    data = client.post("/api/magic").get_json()
    assert data["status"] == "magic" and "Gen 2" in data["message"]
