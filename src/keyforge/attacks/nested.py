"""Nested attack sobre MIFARE Classic.

Pendiente de implementación — aquí vive la lógica de recuperación de
claves cuando el diccionario de claves conocidas (known_keys.py) no ha
funcionado. La capa de decisión de IA entra aquí: decide en qué orden
atacar los sectores restantes según lo que ya se ha recuperado.

Implementado a mano (no es un wrapper de ninguna herramienta externa),
siguiendo el criptoanálisis de Crypto1 documentado públicamente.
"""

from __future__ import annotations

from keyforge.core.models import CardDump, SectorKeys
from keyforge.devices.base import NFCDevice


def recover_sector_keys(device: NFCDevice, sector: int, known_key: bytes) -> SectorKeys:
    """Recupera las claves de un sector explotando la debilidad del
    generador de nonces de Crypto1, a partir de una clave ya conocida
    de otro sector (nested attack).

    TODO: implementar el criptoanálisis real (ver docs/notas-nested-attack.md
    para las referencias académicas usadas).
    """
    raise NotImplementedError


def run_nested_attack(device: NFCDevice, num_sectors: int, seed_key: bytes) -> CardDump:
    """Orquesta el ataque completo sobre una tarjeta: parte de una clave
    semilla conocida (normalmente del diccionario) y va recuperando el
    resto de sectores.

    El orden en que se atacan los sectores restantes es donde interviene
    la capa de IA (ver core/strategy.py), en vez de ir siempre de forma
    secuencial.
    """
    raise NotImplementedError
