"""Implementación de NFCDevice sobre un lector ACS ACR122U (USB directo).

El ACR122U usa internamente la misma familia de chip NXP PN532/PN533 que
el módulo "desnudo" que se consideró al principio (ver docs/estado.md
para la justificación del cambio de hardware), pero expuesto como
lector de tarjeta inteligente USB/CCID estándar. `nfcpy` lo reconoce
como dispositivo soportado bajo la ruta de transporte "usb" sin
configuración adicional.

Esta fase (reconocimiento de tarjeta) solo necesita hacer polling y
leer UID/ATQA/SAK — eso es información pública que se intercambia antes
de cualquier autenticación, así que `connect()`/`poll()` ya son
funcionales. `authenticate()`/`read_block()`/`write_block()` siguen
como NotImplementedError: la autenticación real contra MIFARE Classic
(comandos propietarios Crypto1) no forma parte del contrato genérico
ISO14443-3 que nfcpy abstrae, y se implementará en el módulo de
ataque (ver attacks/known_keys.py, attacks/nested.py) sobre APDUs
específicas — es, de hecho, la pieza criptográfica central del
proyecto, no algo a resolver de pasada aquí.
"""

from __future__ import annotations

from keyforge.core.models import CardIdentity, CardType
from keyforge.devices.base import NFCDevice


class ACR122UDevice(NFCDevice):
    """Lector ACS ACR122U conectado por USB (CCID)."""

    def __init__(self, path: str = "usb"):
        # path="usb" deja que nfcpy autodetecte el único lector USB
        # conectado. Si hay varios lectores NFC a la vez, se puede
        # pasar algo más específico, p.ej. "usb:072f:2200" (vendor:
        # product id del ACR122U).
        self.path = path
        self._clf = None  # nfc.ContactlessFrontend una vez conectado

    def connect(self) -> None:
        import nfc  # import perezoso: nfcpy no debe ser obligatorio solo para importar el paquete

        self._clf = nfc.ContactlessFrontend(self.path)

    def disconnect(self) -> None:
        if self._clf is not None:
            self._clf.close()
        self._clf = None

    def poll(self) -> CardIdentity | None:
        """Busca una tarjeta MIFARE Classic (ISO14443-3 Type A, 106 kbps)
        en el campo del lector. No bloquea más allá de un único sense()."""
        import nfc

        self._ensure_connected()
        target = self._clf.sense(nfc.clf.RemoteTarget("106A"))
        if target is None:
            return None

        # Campos de la fase de anticolisión/selección ISO14443-3,
        # públicos por diseño (se intercambian antes de cualquier
        # autenticación):
        #   sdd_res  -> UID
        #   sens_res -> ATQA
        #   sel_res  -> SAK
        uid = target.sdd_res.hex()
        atqa = target.sens_res.hex()
        sak = target.sel_res.hex()

        return CardIdentity(
            uid=uid,
            atqa=atqa,
            sak=sak,
            card_type=detect_card_type(atqa, sak),
        )

    def authenticate(self, sector: int, key: bytes, key_type: str = "A") -> bool:
        # TODO: autenticación MIFARE Classic real (Crypto1) vía APDUs
        # específicas del ACR122U. Pieza central del módulo de ataque,
        # no de la capa de dispositivo — ver attacks/known_keys.py.
        raise NotImplementedError

    def read_block(self, block: int) -> bytes:
        raise NotImplementedError

    def write_block(self, block: int, data: bytes) -> None:
        raise NotImplementedError

    def _ensure_connected(self) -> None:
        if self._clf is None:
            raise RuntimeError(
                "ACR122UDevice.connect() debe llamarse antes de hacer poll()."
            )


def detect_card_type(atqa: str, sak: str) -> CardType:
    """Clasifica el tipo de tarjeta a partir de sus bytes ATQA/SAK.

    Referencia rápida MIFARE Classic:
      - SAK 0x08 -> MIFARE Classic 1K
      - SAK 0x18 -> MIFARE Classic 4K
    """
    sak_normalized = sak.lower().replace("0x", "")
    if sak_normalized == "08":
        return CardType.MIFARE_CLASSIC_1K
    if sak_normalized == "18":
        return CardType.MIFARE_CLASSIC_4K
    return CardType.UNKNOWN
