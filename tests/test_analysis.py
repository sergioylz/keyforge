from keyforge.core.analysis import (
    analyze_card, decode_access_bits, decode_value_block, fleet_score, level_for, render_markdown,
)
from keyforge.core.models import CardDump, CardIdentity, CardType, SectorKeys

FF = bytes.fromhex("ffffffffffff")
FACTORY_TRAILER = bytes.fromhex("000000000000ff078069ffffffffffff")   # bits de fábrica
SECURE_TRAILER = bytes.fromhex("00000000000078778800ffffffffffff")    # A lee, B escribe y administra


def value_block(value: int, addr: int = 4) -> bytes:
    v = value.to_bytes(4, "little", signed=True)
    nv = bytes(x ^ 0xFF for x in v)
    return v + nv + v + bytes([addr, addr ^ 0xFF, addr, addr ^ 0xFF])


def test_factory_trailer_is_transport_configuration():
    a = decode_access_bits(1, FACTORY_TRAILER)
    assert a.valid
    assert a.trailer.write_key_a == "A" and a.trailer.key_b_readable
    assert all(b.write == "A|B" for b in a.data_blocks)
    texts = " ".join(t for _, t in a.issues)
    assert "transporte" in texts and "clave B se puede leer" in texts


def test_secure_trailer_has_no_issues():
    a = decode_access_bits(1, SECURE_TRAILER)
    assert a.valid and a.issues == ()
    assert a.trailer.write_key_a == "B" and not a.trailer.key_b_readable


def test_inconsistent_bits_are_flagged():
    a = decode_access_bits(2, bytes.fromhex("000000000000ff0000690000000000"+"00"))
    assert not a.valid and a.issues[0][0] == "alta"


def test_value_block_decoding():
    assert decode_value_block(value_block(1500)) == 1500
    assert decode_value_block(value_block(-3)) == -3
    assert decode_value_block(bytes(16)) is None


def test_mad_and_ndef_uri_are_detected():
    block1 = bytes([0x00, 0x01]) + bytes([0xE1, 0x03]) + bytes(12)   # sector 1 = NDEF
    trailer0 = bytes.fromhex("a0a1a2a3a4a5787788c1ffffffffffff")   # GPB con bit MAD
    ndef = bytes([0x03, 0x0F, 0xD1, 0x01, 0x0B, ord("U"), 0x04]) + b"utad.com/x" + bytes([0xFE])
    blocks = {0: bytes(16), 1: block1, 2: bytes(16), 3: trailer0,
              4: ndef[:16], 5: (ndef[16:] + bytes(16))[:16], 6: bytes(16), 7: SECURE_TRAILER}
    identity = CardIdentity(uid="aa", card_type=CardType.MIFARE_CLASSIC_1K)
    dump = CardDump(identity=identity, sectors=[SectorKeys(0, key_a=FF), SectorKeys(1, key_a=FF)], raw_blocks=blocks)
    an = analyze_card(dump)
    assert an.content.mad == {1: "NDEF (datos NFC estándar)"}
    assert an.content.ndef == "URI: https://utad.com/x"


def test_open_wallet_is_high_risk():
    blocks = {4: value_block(500), 5: bytes(16), 6: bytes(16), 7: FACTORY_TRAILER}
    identity = CardIdentity(uid="bb", card_type=CardType.MIFARE_CLASSIC_1K)
    dump = CardDump(identity=identity, sectors=[SectorKeys(1, key_a=FF)], raw_blocks=blocks)
    an = analyze_card(dump)
    assert an.content.value_blocks == {4: 500}
    assert an.issue_counts()["monedero_inseguro"] == 1
    assert an.score >= 80 and an.level == "crítico"
    md = render_markdown(an)
    assert "Monedero" in md and "Riesgo" in md


def test_secure_card_scores_lower_than_factory_card():
    identity = CardIdentity(uid="cc", card_type=CardType.MIFARE_CLASSIC_1K)
    secure = CardDump(identity=identity, sectors=[SectorKeys(1, key_a=bytes.fromhex("1234567890ab")), SectorKeys(2)],
                      raw_blocks={7: SECURE_TRAILER})
    factory = CardDump(identity=identity, sectors=[SectorKeys(1, key_a=FF), SectorKeys(2, key_a=FF)],
                       raw_blocks={7: FACTORY_TRAILER, 11: FACTORY_TRAILER})
    assert analyze_card(secure).score < analyze_card(factory).score
    assert fleet_score([analyze_card(secure), analyze_card(factory)], reused_keys=1) == min(100, analyze_card(factory).score + 10)
    assert level_for(10) == "bajo" and level_for(65) == "alto"
