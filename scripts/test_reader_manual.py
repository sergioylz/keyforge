"""Prueba manual del lector ACR122U, sin pasar por el resto de KeyForge.

Uso:
    python scripts/test_reader_manual.py

Qué hace:
    1. Abre el lector por USB.
    2. Espera a que acerques una tarjeta (hace polling en un bucle breve).
    3. Imprime UID, ATQA, SAK y el tipo de tarjeta detectado.

Esto es la evidencia de "conexión + lectura de UID/ATQA/SAK +
clasificación de tipo" del hito del Día 2 del plan — una captura de la
salida de este script con una tarjeta real vale como prueba para la
memoria de progreso.

Requisitos en Linux: puede hacer falta una regla udev para que el
ACR122U sea accesible sin sudo (grupo plugdev / permisos del
dispositivo USB), ya que por defecto los dispositivos USB solo son
accesibles por root. Si el script falla con un error de permisos, esa
es la causa más probable.
"""

from __future__ import annotations

import sys
import time

sys.path.insert(0, "src")

from keyforge.devices.acr122u import ACR122UDevice  # noqa: E402

POLL_INTERVAL_SECONDS = 0.5
POLL_TIMEOUT_SECONDS = 20


def main() -> int:
    print("Conectando al lector ACR122U...")

    try:
        device = ACR122UDevice()
        device.connect()
    except Exception as exc:  # noqa: BLE001 - queremos mostrar cualquier fallo al usuario
        print(f"No se pudo conectar al lector: {exc}")
        print(
            "Comprueba que el ACR122U está conectado por USB, que no hay "
            "otro programa (p.ej. el driver propietario de ACS) usándolo "
            "a la vez, y que tienes permisos sobre el dispositivo USB "
            "(en Linux, puede hacer falta una regla udev)."
        )
        return 1

    try:
        print(
            f"Lector conectado. Acerca una tarjeta en los próximos "
            f"{POLL_TIMEOUT_SECONDS}s..."
        )
        elapsed = 0.0
        identity = None
        while elapsed < POLL_TIMEOUT_SECONDS:
            identity = device.poll()
            if identity is not None:
                break
            time.sleep(POLL_INTERVAL_SECONDS)
            elapsed += POLL_INTERVAL_SECONDS

        if identity is None:
            print("⚠️  No se detectó ninguna tarjeta a tiempo. Inténtalo de nuevo.")
            return 1

        print("\n✅ Tarjeta detectada:")
        print(f"  UID:  {identity.uid}")
        print(f"  ATQA: {identity.atqa}")
        print(f"  SAK:  {identity.sak}")
        print(f"  Tipo: {identity.card_type.value}")
    finally:
        device.disconnect()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
