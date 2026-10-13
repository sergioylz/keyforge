"""Primitivas de Crypto1, el cifrado propietario de MIFARE Classic.

Implementación propia (no wrapper de libnfc/mfoc/Proxmark) de las
funciones necesarias para el nested attack: el LFSR de 48 bits y el
filtro no lineal que genera el keystream.

Pendiente de implementación — ver docs/notas-nested-attack.md para las
referencias académicas que se están siguiendo (Garcia et al., Courtois,
Nohl & Plötz).
"""

from __future__ import annotations


def lfsr_step(state: int, feedback_bit: int) -> int:
    """Un paso del registro de desplazamiento de 48 bits de Crypto1."""
    raise NotImplementedError


def filter_function(state: int) -> int:
    """Función de filtrado no lineal que produce un bit de keystream
    a partir del estado interno del LFSR."""
    raise NotImplementedError
