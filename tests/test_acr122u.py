from keyforge.core.models import CardType
from keyforge.devices.acr122u import detect_card_type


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
