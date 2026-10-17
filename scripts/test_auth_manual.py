"""Prueba manual de autenticación MIFARE Classic contra hardware real,
aislada del resto de KeyForge (igual que test_reader_manual.py hizo para
poll()).

Uso:
    python scripts/test_auth_manual.py [--sectors N]

Qué hace:
    Prueba el diccionario de claves conocidas (known_keys.py) contra
    cada sector, usando ACR122UDevice.authenticate() vía PC/SC, e
    imprime qué clave funcionó en cada uno (o "sin suerte").

IMPORTANTE — requisito de driver (ver docstring de devices/acr122u.py):
    Este script necesita el lector en modo PC/SC/CCID normal de Windows,
    NO en modo libusb-win32 (el que se puso con Zadig para que poll()
    funcionara con nfcpy). Si vienes de usar test_reader_manual.py o la
    CLI con `read`/`gui`, vuelve a poner el driver CCID en el
    Administrador de dispositivos (o reconfigura Zadig a WinUSB/libusb
    solo cuando quieras volver a hacer poll()).

    Por eso este script NO llama a poll() ni a connect() — solo abre la
    conexión PC/SC que usan authenticate()/read_block()/write_block(),
    de forma independiente.

Esto es la evidencia que falta para poder marcar "diccionario de claves
conocidas" como ✅ (hardware) en docs/estado.md — hoy esa fila sigue en
🔶 porque esto no se ha probado nunca contra una tarjeta física.
"""

from __future__ import annotations

import sys

sys.path.insert(0, "src")

from keyforge.attacks.known_keys import try_known_keys  # noqa: E402
from keyforge.devices.acr122u import ACR122UDevice  # noqa: E402

DEFAULT_SECTORS = 16  # MIFARE Classic 1K


def main() -> int:
    sectors = DEFAULT_SECTORS
    if "--sectors" in sys.argv:
        sectors = int(sys.argv[sys.argv.index("--sectors") + 1])

    print(
        "Acerca una tarjeta MIFARE Classic al lector y mantenla quieta "
        f"mientras se prueban {sectors} sectores..."
    )

    device = ACR122UDevice()

    def authenticate_fn(sector: int, key: bytes, key_type: str) -> bool:
        return device.authenticate(sector, key, key_type)

    recovered = 0
    for sector in range(sectors):
        try:
            key = try_known_keys(authenticate_fn, sector)
        except Exception as exc:  # noqa: BLE001 - queremos ver cualquier fallo, no solo los esperados
            print(f"  Sector {sector}: ERROR — {exc}")
            print(
                "  Comprueba que hay una tarjeta sobre el lector y que éste "
                "está en modo PC/SC (no libusb-win32); ver el docstring de "
                "este script y de devices/acr122u.py."
            )
            return 1

        if key is not None:
            recovered += 1
            print(f"  Sector {sector}: clave encontrada — {key.hex()}")
        else:
            print(f"  Sector {sector}: ninguna clave del diccionario funcionó")

    print(f"\n{recovered}/{sectors} sectores con clave del diccionario.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
