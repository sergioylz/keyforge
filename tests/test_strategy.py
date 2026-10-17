from keyforge.core.models import CardDump, CardIdentity, SectorKeys
from keyforge.core.strategy import next_sector_to_attack


def _dump(sectors: list[int]) -> CardDump:
    return CardDump(
        identity=CardIdentity(uid="UID1"),
        sectors=[SectorKeys(sector=s) for s in sectors],
    )


def test_picks_first_unattacked_sector_in_order():
    dump = _dump(sectors=[0, 1])
    assert next_sector_to_attack(dump, total_sectors=4) == 2


def test_skips_already_attacked_sectors_out_of_order():
    dump = _dump(sectors=[1])
    # el 0 no se ha intentado todavía, aunque el 1 (posterior) sí
    assert next_sector_to_attack(dump, total_sectors=4) == 0


def test_returns_none_when_all_sectors_attacked():
    dump = _dump(sectors=[0, 1, 2, 3])
    assert next_sector_to_attack(dump, total_sectors=4) is None


def test_empty_dump_starts_at_sector_zero():
    dump = _dump(sectors=[])
    assert next_sector_to_attack(dump, total_sectors=16) == 0
