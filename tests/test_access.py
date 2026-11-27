import pytest

from keyforge.access import (
    SECRET_BLOCK,
    AccessController,
    AlreadyAssignedError,
    AssignmentError,
)
from keyforge.attacks.known_keys import KNOWN_KEYS
from keyforge.core.models import CardIdentity
from keyforge.devices.base import NFCDevice

FACTORY = KNOWN_KEYS[0]


class _FakeCard(NFCDevice):
    """Tarjeta simulada: un diccionario de bloques y una clave de sector."""

    def __init__(self, uid="aabbccdd", key=FACTORY, blocks=None):
        self.uid = uid
        self.key = key
        self.blocks = dict(blocks or {})
        self._authed = False

    def identity(self):
        return CardIdentity(uid=self.uid)

    def connect(self): ...
    def disconnect(self): ...
    def poll(self): return self.identity()

    def authenticate(self, sector, key, key_type="A"):
        self._authed = key == self.key
        return self._authed

    def read_block(self, block):
        assert self._authed
        return self.blocks.get(block, b"\x00" * 16)

    def write_block(self, block, data):
        assert self._authed
        self.blocks[block] = bytes(data)


@pytest.fixture
def access(tmp_path):
    return AccessController(tmp_path / "access.json")


def test_assign_then_verify_same_card_is_granted(access):
    card = _FakeCard()
    access.assign(card, card.identity())

    assert access.is_assigned and access.assigned_uid == "aabbccdd"
    assert access.verify(card, card.identity()).granted


def test_several_employees_but_not_the_same_card_twice(access):
    card = _FakeCard()
    access.assign(card, card.identity(), holder="Ana")
    other = _FakeCard(uid="11223344")
    access.assign(other, other.identity(), holder="Luis")
    assert {c["holder"] for c in access.cards()} == {"Ana", "Luis"}
    with pytest.raises(AlreadyAssignedError):
        access.assign(card, card.identity(), holder="Otra vez")
    assert access.verify(other, other.identity()).holder == "Luis"


def test_card_without_permission_is_denied_and_logged(access):
    card = _FakeCard()
    access.assign(card, card.identity(), holder="Ana", allowed=False)
    decision = access.verify(card, card.identity())
    assert not decision.granted and "Ana no tiene permiso" in decision.reason
    access.set_allowed(card.uid, True)
    assert access.verify(card, card.identity()).granted
    log = access.log()
    assert [e["granted"] for e in log] == [True, False]  # más reciente primero
    assert log[0]["holder"] == "Ana"


def test_uid_clone_without_secret_is_flagged_as_suspicious(access):
    card = _FakeCard()
    access.assign(card, card.identity(), holder="Ana")
    uid_only = _FakeCard(uid=card.uid)
    decision = access.verify(uid_only, uid_only.identity())
    assert not decision.granted and decision.suspicious
    assert access.log()[0]["suspicious"]


def test_remove_one_card_keeps_the_others(access):
    a, b = _FakeCard(), _FakeCard(uid="11223344")
    access.assign(a, a.identity(), holder="Ana")
    access.assign(b, b.identity(), holder="Luis")
    access.remove(a.uid)
    assert [c["holder"] for c in access.cards()] == ["Luis"]
    assert not access.verify(a, a.identity()).granted


def test_old_single_card_file_is_still_read(tmp_path):
    import json

    path = tmp_path / "access.json"
    path.write_text(json.dumps({"uid": "aabbccdd", "check_uid": True, "sector": 1, "block": 4,
                                "key": "ffffffffffff", "key_type": "A", "secret_sha256": "00"}))
    ctl = AccessController(path)
    assert ctl.is_assigned and ctl.cards()[0]["holder"] == "Sin nombre"


def test_clear_allows_assigning_again(access):
    card = _FakeCard()
    access.assign(card, card.identity())
    access.clear()

    other = _FakeCard(uid="11223344")
    access.assign(other, other.identity())
    assert access.assigned_uid == "11223344"


def test_card_with_different_uid_is_denied(access):
    card = _FakeCard()
    access.assign(card, card.identity())

    # clon que copia el contenido pero no el UID
    clone = _FakeCard(uid="11223344", blocks=card.blocks)
    decision = access.verify(clone, clone.identity())
    assert not decision.granted and "UID" in decision.reason


def test_same_uid_without_the_secret_is_denied(access):
    card = _FakeCard()
    access.assign(card, card.identity())

    # clon que copia el UID pero no el contenido de memoria
    uid_only = _FakeCard(uid="aabbccdd")
    decision = access.verify(uid_only, uid_only.identity())
    assert not decision.granted and "secreto" in decision.reason


def test_full_copy_with_same_uid_is_granted(access):
    card = _FakeCard()
    access.assign(card, card.identity())

    clone = _FakeCard(uid="aabbccdd", blocks=card.blocks)
    assert access.verify(clone, clone.identity()).granted


def test_card_with_unknown_keys_cannot_be_assigned(access):
    card = _FakeCard(key=bytes.fromhex("112233445566"))
    with pytest.raises(AssignmentError):
        access.assign(card, card.identity())
    assert not access.is_assigned


def test_verify_without_assignment_is_denied(access):
    card = _FakeCard()
    assert not access.verify(card, card.identity()).granted


def test_secret_is_written_to_the_expected_block(access):
    card = _FakeCard()
    access.assign(card, card.identity())
    assert len(card.blocks[SECRET_BLOCK]) == 16


def test_without_uid_check_a_full_copy_with_another_uid_is_granted(access):
    card = _FakeCard()
    access.assign(card, card.identity(), check_uid=False)

    clone = _FakeCard(uid="11223344", blocks=card.blocks)
    assert access.verify(clone, clone.identity()).granted
    assert not access.checks_uid


def test_without_uid_check_missing_secret_is_still_denied(access):
    card = _FakeCard()
    access.assign(card, card.identity(), check_uid=False)

    other = _FakeCard(uid="11223344")
    assert not access.verify(other, other.identity()).granted


def test_rotate_revokes_older_copies_but_keeps_the_rotated_card(access):
    card = _FakeCard()
    access.assign(card, card.identity(), check_uid=False)
    old_copy = _FakeCard(uid="11223344", blocks=card.blocks)  # copia con el secreto antiguo
    assert access.verify(old_copy, old_copy.identity()).granted

    access.rotate(card, card.identity())

    assert access.verify(card, card.identity()).granted
    decision = access.verify(old_copy, old_copy.identity())
    assert not decision.granted and "secreto" in decision.reason


def test_rotate_requires_an_authorized_card_present(access):
    card = _FakeCard()
    access.assign(card, card.identity())

    stranger = _FakeCard(uid="11223344")
    with pytest.raises(AssignmentError):
        access.rotate(stranger, stranger.identity())
    assert access.verify(card, card.identity()).granted  # nada cambió


def test_rotate_without_assignment_fails(access):
    card = _FakeCard()
    with pytest.raises(AssignmentError):
        access.rotate(card, card.identity())


def test_rolling_secret_changes_on_every_access(access):
    card = _FakeCard()
    access.assign(card, card.identity(), holder="Ana", rolling=True)
    first = card.blocks[4]
    assert access.verify(card, card.identity()).granted
    second = card.blocks[4]
    assert access.verify(card, card.identity()).granted
    assert first != second != card.blocks[4]
    assert access.cards()[0]["uses"] == 2 and access.cards()[0]["rolling"]


def test_rolling_secret_detects_a_clone_used_after_cloning(access):
    card = _FakeCard()
    access.assign(card, card.identity(), holder="Ana", rolling=True)
    clone = _FakeCard(uid=card.uid, blocks=card.blocks)  # copia exacta, UID incluido
    assert access.verify(clone, clone.identity()).granted   # el clon se usa primero...
    decision = access.verify(card, card.identity())         # ...y la original queda atrás
    assert not decision.granted and decision.suspicious
    assert "generación anterior" in decision.reason


def test_rolling_secret_original_first_blocks_the_clone(access):
    card = _FakeCard()
    access.assign(card, card.identity(), holder="Ana", rolling=True)
    clone = _FakeCard(uid=card.uid, blocks=card.blocks)
    assert access.verify(card, card.identity()).granted
    decision = access.verify(clone, clone.identity())
    assert not decision.granted and decision.suspicious


def test_failed_rotation_keeps_the_old_secret(access):
    card = _FakeCard()
    access.assign(card, card.identity(), holder="Ana", rolling=True)

    def broken_write(block, data):
        raise RuntimeError("tarjeta retirada")

    card.write_block = broken_write
    decision = access.verify(card, card.identity())
    assert decision.granted and "no se pudo renovar" in decision.reason
    del card.write_block
    assert access.verify(card, card.identity()).granted  # el secreto antiguo sigue valiendo
