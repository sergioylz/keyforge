"""Prueba manual del circuito relé + cerradura, sin pasar por el resto
de KeyForge ni por ninguna lectura de tarjeta.

Uso:
    python scripts/test_lock_manual.py /dev/ttyUSB0
    python scripts/test_lock_manual.py COM3

En Linux, para encontrar el puerto del Arduino:
    ls /dev/ttyUSB* /dev/ttyACM*
En Windows, mira en el Administrador de dispositivos > Puertos (COM y LPT).

Qué hace:
    1. Abre el puerto serie y espera a que el Arduino arranque.
    2. Manda 'p' (ping) y comprueba que responde "PONG" — confirma que
       el sketch está cargado y el cable USB funciona, sin tocar el
       relé todavía.
    3. Pide confirmación antes de mover el relé de verdad (por si la
       cerradura está montada en su sitio final).
    4. Manda 'o' (open) y comprueba que responde "OK".

Esto es exactamente la evidencia que pide la memoria de progreso
("pruebas con evidencias"): una captura de la salida de este script
vale como prueba de que el circuito físico funciona de extremo a
extremo, independientemente de si el motor de ataque ya está listo.
"""

from __future__ import annotations

import sys

sys.path.insert(0, "src")

from keyforge.devices.lock import PhysicalLock  # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Uso: python {sys.argv[0]} <puerto>  (p.ej. /dev/ttyUSB0 o COM3)")
        return 1

    port = sys.argv[1]
    print(f"Conectando al Arduino en {port}...")

    try:
        lock = PhysicalLock(port=port)
        lock.setup()
    except Exception as exc:  # noqa: BLE001 - queremos mostrar cualquier fallo al usuario
        print(f"No se pudo abrir el puerto {port}: {exc}")
        print(
            "Comprueba que el Arduino está conectado por USB, que el "
            "sketch relay_control.ino está cargado, y que ningún otro "
            "programa (el IDE de Arduino, por ejemplo) tiene el puerto "
            "abierto a la vez."
        )
        return 1

    try:
        print("Enviando ping...")
        if lock.ping():
            print("✅ El Arduino responde (PONG). Cableado de control OK.")
        else:
            print(
                "⚠️  El Arduino no respondió como se esperaba. Revisa el "
                "puerto, el baudrate (9600) y que el sketch esté cargado."
            )
            return 1

        respuesta = input(
            "\n¿Activar el relé y abrir la cerradura ahora? [s/N]: "
        ).strip().lower()
        if respuesta != "s":
            print("Cancelado. No se ha movido el relé.")
            return 0

        print("Enviando pulso de apertura...")
        if lock.open_lock():
            print("✅ El Arduino confirmó el pulso (OK). ¿Se ha oído el clic del relé?")
        else:
            print(
                "⚠️  No hubo confirmación del Arduino tras el comando de "
                "apertura. Revisa la conexión del cable del pin IN del "
                "relé."
            )
            return 1
    finally:
        lock.cleanup()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
