"""Auditoría de flota: detecta reutilización de claves entre varias
tarjetas del mismo sistema.

Reutiliza el motor de ataque (known_keys + nested) sobre un lote de
tarjetas y compara las claves recuperadas entre sí.
"""

from __future__ import annotations

from dataclasses import dataclass

from keyforge.core.models import CardDump


@dataclass
class FleetAuditResult:
    dumps: list[CardDump]
    reused_keys: dict[bytes, list[str]]  # clave -> UIDs de tarjetas que la comparten

    @property
    def has_reuse(self) -> bool:
        return len(self.reused_keys) > 0


def audit_fleet(dumps: list[CardDump]) -> FleetAuditResult:
    """Dado un conjunto de dumps ya recuperados (uno por tarjeta),
    identifica qué claves aparecen en más de una tarjeta."""
    key_to_uids: dict[bytes, list[str]] = {}

    for dump in dumps:
        for key in dump.key_set():
            key_to_uids.setdefault(key, []).append(dump.identity.uid)

    reused = {key: uids for key, uids in key_to_uids.items() if len(uids) > 1}

    return FleetAuditResult(dumps=dumps, reused_keys=reused)
