"""Implementación de NFCDevice sobre un lector ACS ACR122U.

El ACR122U usa internamente la misma familia de chip NXP PN532/PN533 que
el módulo "desnudo" que se consideró al principio (ver docs/estado.md
para la justificación del cambio de hardware), pero expuesto como
lector de tarjeta inteligente USB/CCID estándar.

Este módulo mezcla deliberadamente DOS transportes distintos, porque
cada fase necesita uno distinto y Windows solo permite tener un driver
USB vinculado al lector a la vez (ver docs/estado.md, sección
"Limitación de transporte"):

- `connect()`/`poll()` usan `nfcpy` por USB directo ("raw", vía el
  driver libusb-win32 instalado con Zadig). Esto es información pública
  del protocolo ISO14443-3 (UID/ATQA/SAK), validado contra hardware
  real. **No se toca en esta revisión** — sigue funcionando exactamente
  igual que antes.
- `authenticate()`/`read_block()`/`write_block()` usan `pyscard` (PC/SC)
  por una conexión independiente, porque el ACR122U sabe hacer la
  autenticación Crypto1 de MIFARE Classic él mismo si se le habla con
  los pseudo-APDU estándar de ACS (Load Key / General Authenticate /
  Read-Update Binary) — así no hace falta implementar Crypto1 en
  Python para el diccionario de claves conocidas. Esto requiere que el
  lector esté usando el driver CCID normal de Windows (el que tenía
  antes de pasar por Zadig), NO libusb-win32.

Consecuencia práctica, importante: **hoy no se puede hacer poll() y
authenticate() en la misma ejecución**, porque cada uno necesita un
driver distinto vinculado al mismo dispositivo físico. Mientras no se
resuelva (ver TODO al final de este fichero), `authenticate()` se usa
de forma aislada — por ejemplo desde `scripts/test_auth_manual.py` —
con el driver puesto en modo CCID/PC-SC vía Zadig o el Administrador de
dispositivos, sin llamar antes a `connect()`/`poll()`.

Pendiente de validar contra hardware real (a diferencia de `poll()`,
que ya lo está): los pseudo-APDU usados aquí son el estándar documentado
por ACS para el ACR122U, pero no se han probado todavía contra una
tarjeta física — es el siguiente hito de hardware, no de software.
"""

from __future__ import annotations

import time

from keyforge.core.models import CardIdentity, CardType
from keyforge.devices.base import NFCDevice

# Pseudo-APDU estándar de ACS para el ACR122U (y lectores PC/SC
# contactless compatibles) — el propio firmware del lector habla
# Crypto1 con la tarjeta; nosotros solo mandamos la clave candidata y
# el bloque/tipo de clave, y leemos el código de estado (SW1 SW2).
_SW_SUCCESS = (0x90, 0x00)

# Cuánto esperar a que aparezca una tarjeta al abrir la conexión PC/SC.
_PCSC_CARD_WAIT_SECONDS = 15.0


def _load_key_apdu(key: bytes) -> list[int]:
    """Carga una clave de 6 bytes en la memoria volátil del lector
    (posición 0x00), para usarla en la autenticación siguiente."""
    if len(key) != 6:
        raise ValueError(f"Una clave MIFARE Classic debe ser de 6 bytes, no {len(key)}")
    return [0xFF, 0x82, 0x00, 0x00, 0x06, *key]


def _general_authenticate_apdu(block: int, key_type: str) -> list[int]:
    """Pide al lector que autentique el bloque dado con la clave ya
    cargada (`_load_key_apdu`), como clave A o B."""
    key_type_byte = 0x60 if key_type.upper() == "A" else 0x61
    return [0xFF, 0x86, 0x00, 0x00, 0x05, 0x01, 0x00, block, key_type_byte, 0x00]


def _read_binary_apdu(block: int, length: int = 16) -> list[int]:
    return [0xFF, 0xB0, 0x00, block, length]


def _update_binary_apdu(block: int, data: bytes) -> list[int]:
    return [0xFF, 0xD6, 0x00, block, len(data), *data]


def _first_block_of_sector(sector: int) -> int:
    """Primer bloque absoluto de un sector "pequeño" (4 bloques), válido
    para todos los sectores de MIFARE Classic 1K y los primeros 32 de la
    4K. Autenticar contra este bloque autentica todo el sector.

    No cubre los sectores "grandes" (16 bloques) de la 4K (sector >= 32)
    — no hace falta todavía porque el proyecto solo prueba contra
    tarjetas 1K (ver docs/estado.md)."""
    return sector * 4


class ACR122UDevice(NFCDevice):
    """Lector ACS ACR122U conectado por USB (CCID)."""

    def __init__(self, path: str = "usb"):
        # path="usb" deja que nfcpy autodetecte el único lector USB
        # conectado. Si hay varios lectores NFC a la vez, se puede
        # pasar algo más específico, p.ej. "usb:072f:2200" (vendor:
        # product id del ACR122U).
        self.path = path
        self._clf = None  # nfc.ContactlessFrontend una vez conectado (poll)
        self._pcsc = None  # conexión PC/SC una vez abierta (authenticate/read/write)

    def connect(self) -> None:
        import nfc  # import perezoso: nfcpy no debe ser obligatorio solo para importar el paquete

        self._clf = nfc.ContactlessFrontend(self.path)

    def disconnect(self) -> None:
        if self._clf is not None:
            self._clf.close()
        self._clf = None

        if self._pcsc is not None:
            try:
                self._pcsc.disconnect()
            except Exception:  # noqa: BLE001 - al cerrar no queremos tapar el error real con otro
                pass
        self._pcsc = None

    def poll(self) -> CardIdentity | None:
        """Busca una tarjeta MIFARE Classic (ISO14443-3 Type A, 106 kbps)
        en el campo del lector. No bloquea más allá de un único sense()."""
        import nfc

        self._ensure_connected()
        target = self._clf.sense(nfc.clf.RemoteTarget("106A"))
        if target is None:
            return None

        # Campos de la fase de anticolisión/selección ISO14443-3,
        # públicos por diseño (se intercambian antes de cualquier
        # autenticación):
        #   sdd_res  -> UID
        #   sens_res -> ATQA
        #   sel_res  -> SAK
        uid = target.sdd_res.hex()
        atqa = target.sens_res.hex()
        sak = target.sel_res.hex()

        return CardIdentity(
            uid=uid,
            atqa=atqa,
            sak=sak,
            card_type=detect_card_type(atqa, sak),
        )

    def authenticate(self, sector: int, key: bytes, key_type: str = "A") -> bool:
        """Intenta autenticar un sector con una clave candidata.

        El lector hace la autenticación Crypto1 internamente: primero se
        le carga la clave (Load Key) y luego se le pide que autentique
        el primer bloque del sector con ella (General Authenticate).
        Devuelve True solo si ambos pasos responden éxito (SW=9000).

        Requiere el lector en modo PC/SC (driver CCID), no libusb-win32
        — ver el docstring del módulo.
        """
        self._ensure_pcsc_connected()
        block = _first_block_of_sector(sector)

        _, sw1, sw2 = self._pcsc.transmit(_load_key_apdu(key))
        if (sw1, sw2) != _SW_SUCCESS:
            return False

        _, sw1, sw2 = self._pcsc.transmit(_general_authenticate_apdu(block, key_type))
        return (sw1, sw2) == _SW_SUCCESS

    def read_block(self, block: int) -> bytes:
        """Lee un bloque de 16 bytes. Requiere haber autenticado antes
        el sector al que pertenece ese bloque (`authenticate()`)."""
        self._ensure_pcsc_connected()
        data, sw1, sw2 = self._pcsc.transmit(_read_binary_apdu(block))
        if (sw1, sw2) != _SW_SUCCESS:
            raise RuntimeError(
                f"No se pudo leer el bloque {block} (SW={sw1:02X}{sw2:02X}). "
                "¿Se autenticó el sector correspondiente antes de leer?"
            )
        return bytes(data)

    def write_block(self, block: int, data: bytes) -> None:
        """Escribe un bloque de 16 bytes. Requiere haber autenticado
        antes el sector al que pertenece ese bloque (`authenticate()`).
        Usado en el clonado hacia una magic card."""
        if len(data) != 16:
            raise ValueError(f"Un bloque MIFARE Classic es de 16 bytes, no {len(data)}")
        self._ensure_pcsc_connected()
        _, sw1, sw2 = self._pcsc.transmit(_update_binary_apdu(block, data))
        if (sw1, sw2) != _SW_SUCCESS:
            raise RuntimeError(
                f"No se pudo escribir el bloque {block} (SW={sw1:02X}{sw2:02X}). "
                "¿Se autenticó el sector correspondiente antes de escribir?"
            )

    def _ensure_connected(self) -> None:
        if self._clf is None:
            raise RuntimeError(
                "ACR122UDevice.connect() debe llamarse antes de hacer poll()."
            )

    def _ensure_pcsc_connected(self) -> None:
        """Abre (una sola vez) la conexión PC/SC usada por
        authenticate()/read_block()/write_block(). Es independiente de
        `connect()`/`self._clf` a propósito — ver docstring del módulo
        sobre por qué no pueden coexistir con el mismo driver."""
        if self._pcsc is not None:
            return

        from smartcard.CardConnection import CardConnection  # noqa: F401
        from smartcard.Exceptions import CardConnectionException, NoCardException
        from smartcard.System import readers

        available = readers()
        if not available:
            raise RuntimeError(
                "No se encontró ningún lector PC/SC. Si acabas de usar "
                "poll() con este mismo lector, es porque Windows tiene el "
                "driver en modo libusb-win32 (Zadig) — para autenticar hay "
                "que volver a poner el driver CCID normal. Ver docstring "
                "de este módulo."
            )
        connection = available[0].createConnection()
        deadline = time.monotonic() + _PCSC_CARD_WAIT_SECONDS
        while True:
            try:
                connection.connect()
                break
            except (NoCardException, CardConnectionException) as exc:
                # Sin tarjeta en el campo (SCARD_W_REMOVED_CARD y similares):
                # esperar un poco por si el usuario aún la está acercando.
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "No hay ninguna tarjeta sobre el lector (o no se "
                        f"pudo conectar con ella): {exc}"
                    ) from exc
                time.sleep(0.3)
        self._pcsc = connection


def detect_card_type(atqa: str, sak: str) -> CardType:
    """Clasifica el tipo de tarjeta a partir de sus bytes ATQA/SAK.

    Referencia rápida MIFARE Classic:
      - SAK 0x08 -> MIFARE Classic 1K
      - SAK 0x18 -> MIFARE Classic 4K
    """
    sak_normalized = sak.lower().replace("0x", "")
    if sak_normalized == "08":
        return CardType.MIFARE_CLASSIC_1K
    if sak_normalized == "18":
        return CardType.MIFARE_CLASSIC_4K
    return CardType.UNKNOWN
