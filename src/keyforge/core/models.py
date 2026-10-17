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
    UNKNOWN = "unknown"


@dataclass
class CardIdentity:
    """Lo que se conoce de una tarjeta tras la fase de reconocimiento,
    antes de intentar ningún ataque."""

    uid: str
    atqa: str | None = None
    sak: str | None = None
    atr: str | None = None  # ATR sintetizado por el lector PC/SC (hex)
    card_type: CardType = CardType.UNKNOWN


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
