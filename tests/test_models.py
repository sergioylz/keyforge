from keyforge.core.models import CardDump, CardIdentity, CardType, SectorKeys


def test_card_dump_key_set_deduplicates():
    identity = CardIdentity(uid="04A1B2C3", card_type=CardType.MIFARE_CLASSIC_1K)
    dump = CardDump(
        identity=identity,
        sectors=[
            SectorKeys(sector=0, key_a=b"\xff\xff\xff\xff\xff\xff"),
            SectorKeys(sector=1, key_a=b"\xff\xff\xff\xff\xff\xff"),  # misma clave
            SectorKeys(sector=2, key_a=b"\x00\x00\x00\x00\x00\x00"),
        ],
    )
    assert dump.key_set() == {
        b"\xff\xff\xff\xff\xff\xff",
        b"\x00\x00\x00\x00\x00\x00",
    }


def test_sector_keys_complete():
    assert SectorKeys(sector=0, key_a=b"\xff" * 6).complete
    assert not SectorKeys(sector=0).complete
