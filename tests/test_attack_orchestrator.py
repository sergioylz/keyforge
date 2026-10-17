from keyforge.attacks.known_keys import KNOWN_KEYS
from keyforge.attacks.orchestrator import attack_card
from keyforge.core.models import CardIdentity
from keyforge.devices.base import NFCDevice

# Sectores de este "sistema" simulado que siguen usando la clave de
# fábrica — los demás no tienen ninguna clave conocida configurada.
_SECTORS_WITH_FACTORY_KEY = {0, 2}


class _FakeDevice(NFCDevice):
    """Doble de NFCDevice para probar la orquestación sin hardware real.

    Solo los sectores en _SECTORS_WITH_FACTORY_KEY aceptan la clave de
    fábrica (KNOWN_KEYS[0]); el resto rechaza cualquier clave del
    diccionario, forzando a la orquestación a caer en el nested attack
    (que hoy sigue sin implementar — ver attacks/nested.py).
    """

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def poll(self) -> CardIdentity | None:
        return CardIdentity(uid="FAKE-UID")

    def authenticate(self, sector: int, key: bytes, key_type: str = "A") -> bool:
        return sector in _SECTORS_WITH_FACTORY_KEY and key == KNOWN_KEYS[0]

    def read_block(self, block: int) -> bytes:
        raise NotImplementedError

    def write_block(self, block: int, data: bytes) -> None:
        raise NotImplementedError


def test_recovers_sectors_that_share_the_known_key():
    device = _FakeDevice()
    identity = CardIdentity(uid="FAKE-UID")

    dump = attack_card(device, identity, total_sectors=4)

    recovered = {s.sector for s in dump.sectors if s.complete}
    assert recovered == _SECTORS_WITH_FACTORY_KEY


def test_leaves_sectors_without_a_key_pending_instead_of_failing():
    device = _FakeDevice()
    identity = CardIdentity(uid="FAKE-UID")

    # El ataque completo no debe lanzar ninguna excepción aunque el
    # nested attack (sectores 1 y 3) no esté implementado todavía.
    dump = attack_card(device, identity, total_sectors=4)

    pending = {s.sector for s in dump.sectors if not s.complete}
    assert pending == {1, 3}


def test_attacks_every_sector_exactly_once():
    device = _FakeDevice()
    identity = CardIdentity(uid="FAKE-UID")

    dump = attack_card(device, identity, total_sectors=4)

    assert sorted(s.sector for s in dump.sectors) == [0, 1, 2, 3]
