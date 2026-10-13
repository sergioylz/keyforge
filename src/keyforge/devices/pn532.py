"""Implementación de NFCDevice sobre un lector PN532.

Pendiente de implementar: integración real con nfcpy/pyserial. Por ahora
define la forma del código y deja marcados con TODO los puntos que se
rellenarán durante el desarrollo del MVP.
"""

from __future__ import annotations

from keyforge.core.models import CardIdentity, CardType
from keyforge.devices.base import NFCDevice


class PN532Device(NFCDevice):
    """Lector PN532 conectado por USB/serie."""

    def __init__(self, port: str):
        self.port = port
        self._clf = None  # handle de nfcpy una vez conectado

    def connect(self) -> None:
        # TODO: abrir conexión real con nfcpy, p.ej.:
        # import nfc
        # self._clf = nfc.ContactlessFrontend(self.port)
        raise NotImplementedError

    def disconnect(self) -> None:
        # TODO: cerrar self._clf si está abierto
        raise NotImplementedError

    def poll(self) -> CardIdentity | None:
        # TODO: hacer polling real y mapear ATQA/SAK a CardType
        raise NotImplementedError

    def authenticate(self, sector: int, key: bytes, key_type: str = "A") -> bool:
        # TODO: autenticación MIFARE Classic real contra el sector
        raise NotImplementedError

    def read_block(self, block: int) -> bytes:
        raise NotImplementedError

    def write_block(self, block: int, data: bytes) -> None:
        raise NotImplementedError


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
