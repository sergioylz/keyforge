from keyforge.core.models import CardDump, CardIdentity, SectorKeys
from keyforge.fleet.audit import audit_fleet

SHARED_KEY = b"\xff\xff\xff\xff\xff\xff"
UNIQUE_KEY_1 = b"\x11\x11\x11\x11\x11\x11"
UNIQUE_KEY_2 = b"\x22\x22\x22\x22\x22\x22"


def _dump(uid: str, keys: list[bytes]) -> CardDump:
    return CardDump(
        identity=CardIdentity(uid=uid),
        sectors=[SectorKeys(sector=i, key_a=k) for i, k in enumerate(keys)],
    )


def test_detects_reused_key_across_cards():
    dumps = [
        _dump("UID1", [SHARED_KEY, UNIQUE_KEY_1]),
        _dump("UID2", [SHARED_KEY, UNIQUE_KEY_2]),
    ]
    result = audit_fleet(dumps)

    assert result.has_reuse
    assert set(result.reused_keys[SHARED_KEY]) == {"UID1", "UID2"}
    assert UNIQUE_KEY_1 not in result.reused_keys


def test_no_reuse_when_all_keys_unique():
    dumps = [
        _dump("UID1", [UNIQUE_KEY_1]),
        _dump("UID2", [UNIQUE_KEY_2]),
    ]
    result = audit_fleet(dumps)

    assert not result.has_reuse
