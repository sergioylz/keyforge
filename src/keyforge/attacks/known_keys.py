"""Diccionario de claves conocidas/por defecto para MIFARE Classic.

Se prueba contra cada sector antes de recurrir al nested attack, que es
más lento. La mayoría de despliegues mal configurados siguen usando una
de estas pocas claves.
"""

from __future__ import annotations

# Claves públicamente documentadas como las más frecuentes en sistemas
# reales mal configurados. La primera (todo FF) es la clave de fábrica.
KNOWN_KEYS: list[bytes] = [
    bytes.fromhex("FFFFFFFFFFFF"),  # clave de fábrica / sin configurar
    bytes.fromhex("A0A1A2A3A4A5"),  # clave de transporte MIFARE (NXP)
    bytes.fromhex("D3F7D3F7D3F7"),  # clave habitual en sistemas de transporte
    bytes.fromhex("000000000000"),
]


def try_known_keys(authenticate_fn, sector: int) -> bytes | None:
    """Prueba cada clave conocida contra un sector usando la función de
    autenticación del dispositivo. Devuelve la primera clave que funcione,
    o None si ninguna lo hace.

    authenticate_fn: callable(sector, key, key_type) -> bool
    """
    for key in KNOWN_KEYS:
        for key_type in ("A", "B"):
            if authenticate_fn(sector, key, key_type):
                return key
    return None
