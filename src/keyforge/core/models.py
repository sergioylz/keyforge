"""Modelos de datos centrales de KeyForge.

Estos modelos son el "vocabulario común" entre las capas devices/, attacks/
y fleet/ — así ninguna de ellas necesita saber qué lector físico generó
la información.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timezone


class CardType(str, Enum):
    """Tipos de tarjeta que el módulo de reconocimiento (fase 1) puede
    identificar. Se amplía según se añaden nuevos protocolos."""

    MIFARE_CLASSIC_1K = "mifare_classic_1k"
    MIFARE_CLASSIC_4K = "mifare_classic_4k"
    MIFARE_MINI = "mifare_mini"
    MIFARE_ULTRALIGHT = "mifare_ultralight"  # incluye familia NTAG/Ultralight C (mismo nombre PC/SC)
    ISO14443_4 = "iso14443_4"  # tarjeta con APDU ISO 7816 (p. ej. DESFire, tarjetas bancarias/ID)
    # Baja frecuencia (125 kHz): solo las ve la Proxmark3, no el ACR122U
    EM4100 = "em4100"
    T5577 = "t5577"
    HID_PROX = "hid_prox"
    LF_UNKNOWN = "lf_unknown"
    UNKNOWN = "unknown"

    @property
    def is_mifare_classic_family(self) -> bool:
        """Familia que usa Crypto1 y es objeto de la auditoría de KeyForge."""
        return self in (
            CardType.MIFARE_CLASSIC_1K,
            CardType.MIFARE_CLASSIC_4K,
            CardType.MIFARE_MINI,
        )

    @property
    def is_low_frequency(self) -> bool:
        return self in (CardType.EM4100, CardType.T5577, CardType.HID_PROX, CardType.LF_UNKNOWN)

    @property
    def label(self) -> str:
        return _CARD_TYPE_LABELS[self]


_CARD_TYPE_LABELS = {
    CardType.MIFARE_CLASSIC_1K: "MIFARE Classic 1K",
    CardType.MIFARE_CLASSIC_4K: "MIFARE Classic 4K",
    CardType.MIFARE_MINI: "MIFARE Mini",
    CardType.MIFARE_ULTRALIGHT: "MIFARE Ultralight / NTAG",
    CardType.ISO14443_4: "ISO 14443-4 (DESFire u otra tarjeta con APDU)",
    CardType.EM4100: "EM4100 / EM410x (125 kHz)",
    CardType.T5577: "T5577 (125 kHz, regrabable)",
    CardType.HID_PROX: "HID Prox (125 kHz)",
    CardType.LF_UNKNOWN: "Baja frecuencia no identificada (125 kHz)",
    CardType.UNKNOWN: "Desconocida",
}


@dataclass
class CardIdentity:
    """Lo que se conoce de una tarjeta tras la fase de reconocimiento,
    antes de intentar ningún ataque."""

    uid: str
    atqa: str | None = None
    sak: str | None = None
    atr: str | None = None  # ATR sintetizado por el lector PC/SC (hex)
    card_type: CardType = CardType.UNKNOWN
    magic: str | None = None  # p. ej. "Gen 1a" o "Gen 2 / CUID" (solo lo detecta la Proxmark3)


@dataclass
class SectorKeys:
    """Claves A/B recuperadas (o conocidas) para un sector concreto."""

    sector: int
    key_a: bytes | None = None
    key_b: bytes | None = None

    @property
    def complete(self) -> bool:
        return self.key_a is not None or self.key_b is not None


@dataclass
class CardDump:
    """Resultado completo de auditar una tarjeta: identidad + claves de
    cada sector recuperadas + (opcional) el contenido de memoria leído."""

    identity: CardIdentity
    sectors: list[SectorKeys] = field(default_factory=list)
    raw_blocks: dict[int, bytes] = field(default_factory=dict)
    recovered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def key_set(self) -> set[bytes]:
        """Todas las claves distintas recuperadas en esta tarjeta —
        usado por el módulo de auditoría de flota para comparar entre
        tarjetas."""
        keys: set[bytes] = set()
        for s in self.sectors:
            if s.key_a:
                keys.add(s.key_a)
            if s.key_b:
                keys.add(s.key_b)
        return keys
