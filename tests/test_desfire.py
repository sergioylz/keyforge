import pytest

from keyforge.core.desfire import DesfireError, inventory, render_markdown


class FakeDesfire:
    """DESFire simulada: responde a los comandos nativos envueltos en ISO 7816."""

    def __init__(self, major=0x01, key_settings=bytes([0x0F, 0x01]), apps=b"", list_status=0x00, hw_type=0x01):
        self.hw = bytes([0x04, hw_type, 0x01, 0x01, 0x00, 0x18, 0x05])
        self.sw = bytes([0x04, hw_type, 0x01, major, 0x04, 0x18, 0x05])
        self.tail = bytes.fromhex("04112233445566") + bytes.fromhex("BA7C0000") + bytes([0x00, 0x12, 0x21])
        self.key_settings, self.apps, self.list_status = key_settings, apps, list_status
        self.frames = []
        self.sent = []

    def __call__(self, apdu: bytes):
        self.sent.append(apdu)
        assert apdu[0] == 0x90
        ins = apdu[1]
        if ins == 0xAF:
            return self.frames.pop(0)
        if ins == 0x5A:
            return b"", 0x91, 0x00
        if ins == 0x60:
            self.frames = [(self.sw, 0x91, 0xAF), (self.tail[:14], 0x91, 0x00)]
            return self.hw, 0x91, 0xAF
        if ins == 0x45:
            return (self.key_settings, 0x91, 0x00) if self.key_settings else (b"", 0x91, 0xAE)
        if ins == 0x6A:
            return (self.apps, 0x91, self.list_status)
        if ins == 0x6E:
            return bytes([0x00, 0x1C, 0x00]), 0x91, 0x00
        return b"", 0x91, 0x1C


def test_factory_ev1_is_flagged():
    info = inventory(FakeDesfire(major=0x01), uid="04112233445566")
    assert info.generation == "DESFire EV1" and info.vendor == "NXP"
    assert info.storage_bytes == 4096 and info.free_memory == 7168
    assert info.free_create_delete and info.master_key_crypto == "DES/3DES"
    assert info.applications == []
    titles = " ".join(t for _, t in info.issues)
    assert "crear o borrar" in titles and "DES/3DES" in titles
    assert info.score >= 60


def test_hardened_ev3_scores_low():
    card = FakeDesfire(major=0x33, key_settings=b"", apps=b"", list_status=0xAE)
    info = inventory(card, uid="08a1b2c3")
    assert info.generation == "DESFire EV3"
    assert info.applications is None and info.applications_status == "requiere autenticación"
    assert info.random_uid and not info.key_settings_readable
    assert info.score <= 15
    assert "No se pueden listar" in render_markdown(info, "08a1b2c3")


def test_applications_are_listed():
    info = inventory(FakeDesfire(apps=bytes.fromhex("010000") + bytes.fromhex("563412")), uid="04112233445566")
    assert info.applications == ["000001", "123456"]


def test_not_a_desfire():
    with pytest.raises(DesfireError):
        inventory(lambda apdu: (b"", 0x6A, 0x82), uid="aa")
