"""Capa de decisión de IA: estrategia adaptativa de ataque sector a sector.

Dado el estado parcial de una auditoría (qué sectores ya tienen clave
recuperada, cuáles han fallado con el diccionario), decide qué sector
atacar a continuación y con qué método, en vez de seguir siempre el
mismo orden fijo.

Este módulo es intencionadamente el punto de entrada único de la IA en
el motor de ataque, para que en la memoria de progreso quede claro y
localizado qué parte del código corresponde a "apoyo de IA en la
estrategia" frente al resto (criptografía, protocolo), que es
implementación directa del alumno.
"""

from __future__ import annotations

from keyforge.core.models import CardDump


def next_sector_to_attack(dump: CardDump, total_sectors: int) -> int | None:
    """Decide el siguiente sector a atacar dado el progreso actual.

    TODO: sustituir la heurística inicial (sectores sin clave, en orden)
    por una estrategia que tenga en cuenta patrones observados durante
    el desarrollo (p.ej. sectores que comparten clave con otros ya
    recuperados, probar esa clave primero).
    """
    attacked = {s.sector for s in dump.sectors}
    for sector in range(total_sectors):
        if sector not in attacked:
            return sector
    return None
