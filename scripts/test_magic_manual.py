"""Comprueba si la tarjeta sobre el lector admite escribir el bloque 0
(UID modificable), requisito para clonar un UID completo.

Uso:
    python scripts/test_magic_manual.py

Qué hace (es seguro en cualquier tarjeta):
    1. Autentica el sector 0 con una clave del diccionario.
    2. Lee el bloque 0.
    3. Intenta reescribir EXACTAMENTE esos mismos 16 bytes y lo vuelve a leer.

Si la escritura se acepta, la tarjeta es "magic" de escritura directa
(tipo Gen2/CUID). Si la rechaza, es una MIFARE Classic normal. Las tarjetas
"Gen1a" (UID) no se pueden escribir así, necesitan comandos especiales de
puerta trasera: en ese caso este script dirá que la escritura se rechazó,
aunque la tarjeta sea magic; lo anotamos como pendiente de investigar.

Como se reescriben los mismos datos, el resultado no cambia la tarjeta.
"""

from __future__ import annotations

import sys

sys.path.insert(0, "src")

from keyforge.attacks.known_keys import KNOWN_KEYS  # noqa: E402
from keyforge.devices.acr122u import ACR122UDevice  # noqa: E402


def main() -> int:
    print("Acerca la tarjeta a probar al lector (espero hasta 15 s)...")
    device = ACR122UDevice()

    try:
        found = None
        for key in KNOWN_KEYS:
            for key_type in ("A", "B"):
                if device.authenticate(0, key, key_type):
                    found = (key, key_type)
                    break
            if found:
                break
        if found is None:
            print("No se pudo autenticar el sector 0 con ninguna clave del diccionario.")
            return 1

        original = device.read_block(0)
        print(f"Bloque 0 actual: {original.hex()}")
        print(f"  UID (primeros 4 bytes): {original[:4].hex()}")

        try:
            device.write_block(0, original)
        except Exception as exc:  # noqa: BLE001
            print(f"\nEscritura del bloque 0 RECHAZADA: {exc}")
            print("→ Tarjeta MIFARE Classic normal (o magic Gen1a, que necesita otro método).")
            return 0

        after = device.read_block(0)
        if after == original:
            print("\nEscritura del bloque 0 ACEPTADA → tarjeta MAGIC de escritura directa (Gen2/CUID).")
        else:
            print(f"\nLa escritura se aceptó pero el contenido cambió: {after.hex()}")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"Error: {exc}")
        return 1
    finally:
        device.disconnect()


if __name__ == "__main__":
    raise SystemExit(main())
