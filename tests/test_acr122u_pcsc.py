"""Tests de los constructores de pseudo-APDU PC/SC del ACR122U.

No prueban autenticación real contra hardware (eso lo hace
scripts/test_auth_manual.py) — solo que los bytes que se construyen
siguen el formato documentado por ACS para Load Key / General
Authenticate / Read-Update Binary.
"""

from keyforge.devices.acr122u import (
    _first_block_of_sector,
    _general_authenticate_apdu,
    _load_key_apdu,
    _read_binary_apdu,
    _update_binary_apdu,
)

FACTORY_KEY = bytes.fromhex("FFFFFFFFFFFF")


def test_load_key_apdu_wraps_the_six_key_bytes():
    apdu = _load_key_apdu(FACTORY_KEY)
    assert apdu == [0xFF, 0x82, 0x00, 0x00, 0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]


def test_load_key_apdu_rejects_wrong_length():
    try:
        _load_key_apdu(b"\x00" * 5)
    except ValueError:
        return
    assert False, "se esperaba ValueError con una clave que no es de 6 bytes"


def test_general_authenticate_apdu_key_type_a_vs_b():
    apdu_a = _general_authenticate_apdu(block=4, key_type="A")
    apdu_b = _general_authenticate_apdu(block=4, key_type="B")

    assert apdu_a == [0xFF, 0x86, 0x00, 0x00, 0x05, 0x01, 0x00, 4, 0x60, 0x00]
    assert apdu_b == [0xFF, 0x86, 0x00, 0x00, 0x05, 0x01, 0x00, 4, 0x61, 0x00]


def test_general_authenticate_accepts_lowercase_key_type():
    assert _general_authenticate_apdu(block=0, key_type="a")[8] == 0x60


def test_read_binary_apdu_defaults_to_16_bytes():
    apdu = _read_binary_apdu(block=4)
    assert apdu == [0xFF, 0xB0, 0x00, 4, 16]


def test_update_binary_apdu_appends_the_payload():
    payload = bytes(range(16))
    apdu = _update_binary_apdu(block=4, data=payload)
    assert apdu == [0xFF, 0xD6, 0x00, 4, 16, *payload]


def test_first_block_of_sector_uses_four_blocks_per_sector():
    assert _first_block_of_sector(0) == 0
    assert _first_block_of_sector(1) == 4
    assert _first_block_of_sector(15) == 60
