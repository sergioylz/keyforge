from keyforge.core.models import CardType
from keyforge.devices.acr122u import detect_card_type, detect_card_type_from_atr


def test_detects_mifare_classic_1k_by_sak():
    assert detect_card_type(atqa="0004", sak="08") == CardType.MIFARE_CLASSIC_1K


def test_detects_mifare_classic_4k_by_sak():
    assert detect_card_type(atqa="0002", sak="18") == CardType.MIFARE_CLASSIC_4K


def test_unknown_sak_returns_unknown_type():
    assert detect_card_type(atqa="0004", sak="ff") == CardType.UNKNOWN


def test_accepts_0x_prefixed_sak():
    assert detect_card_type(atqa="0004", sak="0x08") == CardType.MIFARE_CLASSIC_1K


def test_case_insensitive_sak():
    assert detect_card_type(atqa="0004", sak="18".upper()) == CardType.MIFARE_CLASSIC_4K



_ATR_1K = bytes.fromhex("3B8F8001804F0CA000000306030001000000006A")
_ATR_4K = bytes.fromhex("3B8F8001804F0CA000000306030002000000006A")


def test_atr_1k_is_detected():
    assert detect_card_type_from_atr(_ATR_1K) == CardType.MIFARE_CLASSIC_1K


def test_atr_4k_is_detected():
    assert detect_card_type_from_atr(_ATR_4K) == CardType.MIFARE_CLASSIC_4K


def test_atr_with_other_card_name_is_unknown():
    # nombre 0x0017 (PicoPass): no soportado, no debe confundirse con otra cosa
    atr = bytes.fromhex("3B8F8001804F0CA0000003060300170000000068")
    assert detect_card_type_from_atr(atr) == CardType.UNKNOWN


def test_atr_ultralight_and_mini_are_detected():
    ul = bytes.fromhex("3B8F8001804F0CA0000003060300030000000068")
    mini = bytes.fromhex("3B8F8001804F0CA0000003060300260000000068")
    assert detect_card_type_from_atr(ul) == CardType.MIFARE_ULTRALIGHT
    assert detect_card_type_from_atr(mini) == CardType.MIFARE_MINI


def test_iso14443_4_style_atr_is_detected_generically():
    assert detect_card_type_from_atr(bytes.fromhex("3B8180018080")) == CardType.ISO14443_4


def test_only_classic_family_is_attackable():
    assert CardType.MIFARE_CLASSIC_1K.is_mifare_classic_family
    assert CardType.MIFARE_MINI.is_mifare_classic_family
    assert not CardType.MIFARE_ULTRALIGHT.is_mifare_classic_family
    assert not CardType.ISO14443_4.is_mifare_classic_family
    assert not CardType.UNKNOWN.is_mifare_classic_family


def test_atr_without_pcsc_rid_or_truncated_is_unknown():
    assert detect_card_type_from_atr(bytes.fromhex("3B8F8001")) == CardType.UNKNOWN
    assert detect_card_type_from_atr(bytes.fromhex("A000000306")) == CardType.UNKNOWN
