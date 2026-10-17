"""Orquestación del ataque completo sobre una tarjeta MIFARE Classic.

Punto de unión entre las piezas que ya funcionan de forma independiente
(diccionario de claves conocidas en `known_keys.py`, orden de ataque
decidido por la capa de IA en `core/strategy.py`) y la pieza que todavía
no existe (`nested.py` / `crypto/crypto1.py`, el criptoanálisis Crypto1).

Existe para que el comando `attack` de la CLI no dependa de que el
nested attack esté terminado para producir un resultado útil: aplica el
"Plan B" descrito en `docs/plan.md` — el diccionario de claves conocidas
como único método automático de recuperación disponible por ahora,
dejando cada sector sin suerte marcado honestamente como pendiente (no
se simula ni se inventa una clave) en vez de abortar toda la auditoría.
Cuando `recover_sector_keys()` deje de lanzar `NotImplementedError`,
este módulo no necesita cambios: ya intenta el nested attack cuando hay
una clave semilla disponible, y lo usará automáticamente.
"""

from __future__ import annotations

from keyforge.attacks.known_keys import try_known_keys
from keyforge.attacks.nested import recover_sector_keys
from keyforge.core.models import CardDump, CardIdentity, SectorKeys
from keyforge.core.strategy import next_sector_to_attack
from keyforge.devices.base import NFCDevice


def attack_card(device: NFCDevice, identity: CardIdentity, total_sectors: int) -> CardDump:
    """Audita todos los sectores de una tarjeta ya identificada.

    Para cada sector, en el orden que decide `next_sector_to_attack`:

      1. Prueba el diccionario de claves conocidas (`try_known_keys`).
      2. Si falla y ya hay una clave recuperada de otro sector, intenta
         el nested attack a partir de esa clave semilla. Hoy esto
         siempre lanza `NotImplementedError` (ver `attacks/nested.py`);
         se captura aquí para que un sector sin suerte no interrumpa el
         resto de la auditoría.
      3. Si ambos fallan, el sector queda registrado sin clave
         (`SectorKeys` vacío) — nunca se devuelve una clave falsa.

    No requiere que `total_sectors` sea exacto: simplemente define
    cuántos sectores se intentan (16 para MIFARE Classic 1K, 40 para 4K).
    """
    dump = CardDump(identity=identity)

    def authenticate_fn(sector: int, key: bytes, key_type: str) -> bool:
        return device.authenticate(sector, key, key_type)

    while True:
        sector = next_sector_to_attack(dump, total_sectors)
        if sector is None:
            break

        key = try_known_keys(authenticate_fn, sector)

        if key is None:
            seed_key = next(
                (s.key_a or s.key_b for s in dump.sectors if s.complete), None
            )
            if seed_key is not None:
                try:
                    dump.sectors.append(recover_sector_keys(device, sector, seed_key))
                    continue
                except NotImplementedError:
                    pass
            dump.sectors.append(SectorKeys(sector=sector))
            continue

        dump.sectors.append(SectorKeys(sector=sector, key_a=key))

    return dump
