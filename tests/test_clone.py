from keyforge.attacks.known_keys import KNOWN_KEYS
from keyforge.clone import dump_card, write_dump
from keyforge.core.models import CardIdentity
from keyforge.devices.base import NFCDevice

FACTORY = KNOWN_KEYS[0]
TRAILER = FACTORY + bytes.fromhex("FF078069") + b"\xff" * 6


class _Card(NFCDevice):
    def __init__(self, uid="aa", seed=0, block0_writable=False):
        self.uid = uid
        self.block0_writable = block0_writable
        self.blocks = {}
        for b in range(64):
            self.blocks[b] = TRAILER if b % 4 == 3 else bytes([(seed + b) % 256]) * 16
        self._ok = False

    def connect(self): ...
    def disconnect(self): ...
    def poll(self): return CardIdentity(uid=self.uid)

    def authenticate(self, sector, key, key_type="A"):
        self._ok = key == FACTORY
        return self._ok

    def read_block(self, block):
        assert self._ok
        return self.blocks[block]

    def write_block(self, block, data):
        assert self._ok
        if block == 0 and not self.block0_writable:
            raise RuntimeError("SW=6300")
        self.blocks[block] = bytes(data)


def test_dump_reads_all_blocks_of_open_sectors():
    src = _Card(seed=1)
    dump = dump_card(src, src.poll())
    assert len(dump.raw_blocks) == 64


def test_clone_copies_data_but_not_block0_by_default():
    src, dst = _Card(uid="aa", seed=1), _Card(uid="bb", seed=100)
    original_b0 = dst.blocks[0]
    report = write_dump(dst, dump_card(src, src.poll()))

    assert report.ok
    assert dst.blocks[1] == src.blocks[1] and dst.blocks[4] == src.blocks[4]
    assert dst.blocks[0] == original_b0
    assert any(b == 0 for b, _ in report.skipped)


def test_clone_with_block0_on_magic_target():
    src, dst = _Card(seed=1), _Card(seed=100, block0_writable=True)
    report = write_dump(dst, dump_card(src, src.poll()), include_block0=True)
    assert report.ok and dst.blocks[0] == src.blocks[0]


def test_block0_failure_on_normal_card_is_reported_not_raised():
    src, dst = _Card(seed=1), _Card(seed=100)
    report = write_dump(dst, dump_card(src, src.poll()), include_block0=True)
    assert not report.ok and report.failed[0][0] == 0


def test_trailers_are_not_rewritten_when_equivalent():
    src, dst = _Card(seed=1), _Card(seed=100)
    report = write_dump(dst, dump_card(src, src.poll()))
    assert not any(b % 4 == 3 for b in report.written)


class _SessionBreakingCard(_Card):
    """Tarjeta magic que, tras escribir el bloque 0, invalida la sesión
    hasta que se reconecta (release_card), como un cambio de UID real."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.broken = False

    def release_card(self):
        self.broken = False

    def authenticate(self, sector, key, key_type="A"):
        if self.broken:
            self._ok = False
            return False
        return super().authenticate(sector, key, key_type)

    def write_block(self, block, data):
        super().write_block(block, data)
        if block == 0:
            self.broken = True


def test_block0_is_written_last_so_a_session_reset_does_not_break_other_sectors():
    src = _Card(seed=1)
    dst = _SessionBreakingCard(seed=100, block0_writable=True)
    report = write_dump(dst, dump_card(src, src.poll()), include_block0=True)

    assert report.ok, report.failed
    assert dst.blocks[0] == src.blocks[0] and dst.blocks[63 - 1] == src.blocks[63 - 1]
    assert report.written[-1] == 0


def test_randomize_changes_data_blocks_but_not_trailers_or_block0_by_default():
    card = _Card(seed=1)
    before = dict(card.blocks)
    from keyforge.clone import randomize_card

    report = randomize_card(card)

    assert report.ok
    assert card.blocks[0] == before[0]
    assert all(card.blocks[b] == before[b] for b in range(3, 64, 4))
    assert all(card.blocks[b] != before[b] for b in range(1, 63) if b % 4 != 3)


def test_randomize_with_new_uid_writes_valid_uid_and_bcc_on_magic_card():
    card = _Card(seed=1, block0_writable=True)
    old = card.blocks[0]
    from keyforge.clone import randomize_card

    report = randomize_card(card, new_uid=True)

    assert report.ok
    b0 = card.blocks[0]
    assert b0[:4] != old[:4] and b0[4] == b0[0] ^ b0[1] ^ b0[2] ^ b0[3]
    assert b0[5:] == old[5:]
    assert b0[0] not in (0x00, 0x08, 0x88, 0xFF)


def test_randomize_uid_on_normal_card_reports_failure_and_leaves_block0():
    card = _Card(seed=1)
    old = card.blocks[0]
    from keyforge.clone import randomize_card

    report = randomize_card(card, new_uid=True)

    assert not report.ok and card.blocks[0] == old
