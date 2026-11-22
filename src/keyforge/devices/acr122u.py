"""Implementación de NFCDevice sobre un lector ACS ACR122U vía PC/SC.

Todo (poll, autenticación, lectura y escritura) va por PC/SC con
`pyscard`, con el driver CCID normal de Windows. Así hay un único
transporte y driver para todo el flujo (antes `poll()` usaba nfcpy por
USB directo con el driver de Zadig, incompatible con la autenticación
en la misma ejecución).

El ACR122U hace él mismo la autenticación Crypto1 de MIFARE Classic si
se le hablan los pseudo-APDU estándar de ACS (Load Key / General
Authenticate / Read-Update Binary), así que no hace falta implementar
Crypto1 en Python para el diccionario de claves conocidas.

Limitación: por PC/SC no se exponen ATQA ni SAK, solo el ATR del lector;
el tipo de tarjeta se deduce de ahí (`detect_card_type_from_atr`).
`detect_card_type(atqa, sak)` se conserva por si se vuelve a un
transporte que los exponga.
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
_GET_UID_APDU = [0xFF, 0xCA, 0x00, 0x00, 0x00]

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

    def __init__(self, reader_index: int = 0):
        # Índice del lector PC/SC a usar si hay varios conectados.
        self.reader_index = reader_index
        self._reader = None  # lector PC/SC localizado en connect()
        self._pcsc = None  # conexión persistente a la tarjeta (authenticate/read/write)

    def connect(self) -> None:
        """Localiza el lector por PC/SC. No necesita tarjeta puesta."""
        from smartcard.System import readers

        available = readers()
        if not available:
            raise RuntimeError(
                "No se encontró ningún lector PC/SC. Comprueba que el "
                "ACR122U está conectado y que usa el driver CCID normal "
                "(no el de Zadig/libusb-win32)."
            )
        self._reader = available[self.reader_index]

    def disconnect(self) -> None:
        self._reader = None
        if self._pcsc is not None:
            try:
                self._pcsc.disconnect()
            except Exception:  # noqa: BLE001 - al cerrar no queremos tapar el error real con otro
                pass
        self._pcsc = None

    def release_card(self) -> None:
        """Descarta la conexión persistente a la tarjeta (la siguiente
        operación abre una nueva). Útil cuando entra una tarjeta distinta."""
        if self._pcsc is not None:
            try:
                self._pcsc.disconnect()
            except Exception:  # noqa: BLE001
                pass
        self._pcsc = None

    def poll(self) -> CardIdentity | None:
        """Busca una tarjeta en el campo del lector. Abre una conexión
        corta, lee ATR y UID y la cierra, así que se puede llamar en
        bucle sin interferir con la conexión de authenticate()."""
        from smartcard.Exceptions import CardConnectionException, NoCardException

        self._ensure_connected()
        connection = self._reader.createConnection()
        try:
            connection.connect()
        except (NoCardException, CardConnectionException):
            return None  # sin tarjeta en el campo

        try:
            atr = bytes(connection.getATR())
            data, sw1, sw2 = connection.transmit(_GET_UID_APDU)
        except CardConnectionException:
            return None
        finally:
            try:
                connection.disconnect()
            except Exception:  # noqa: BLE001
                pass

        if (sw1, sw2) != _SW_SUCCESS:
            return None

        return CardIdentity(
            uid=bytes(data).hex(),
            card_type=detect_card_type_from_atr(atr),
            atr=atr.hex(),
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

        _, sw1, sw2 = self._transmit(_load_key_apdu(key))
        if (sw1, sw2) != _SW_SUCCESS:
            return False

        _, sw1, sw2 = self._transmit(_general_authenticate_apdu(block, key_type))
        return (sw1, sw2) == _SW_SUCCESS

    def read_block(self, block: int) -> bytes:
        """Lee un bloque de 16 bytes. Requiere haber autenticado antes
        el sector al que pertenece ese bloque (`authenticate()`)."""
        self._ensure_pcsc_connected()
        data, sw1, sw2 = self._transmit(_read_binary_apdu(block))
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
        _, sw1, sw2 = self._transmit(_update_binary_apdu(block, data))
        if (sw1, sw2) != _SW_SUCCESS:
            raise RuntimeError(
                f"No se pudo escribir el bloque {block} (SW={sw1:02X}{sw2:02X}). "
                "¿Se autenticó el sector correspondiente antes de escribir?"
            )

    def _ensure_connected(self) -> None:
        if self._reader is None:
            raise RuntimeError(
                "ACR122UDevice.connect() debe llamarse antes de hacer poll()."
            )

    def transceive(self, apdu: bytes | list[int]) -> tuple[bytes, int, int]:
        """Envía un APDU a la tarjeta (ISO 7816 sobre ISO 14443-4) y devuelve
        (datos, SW1, SW2). Lo usa el inventario de DESFire (core/desfire.py)."""
        data, sw1, sw2 = self._transmit(list(apdu))
        return bytes(data), sw1, sw2

    def _transmit(self, apdu: list[int]):
        """transmit() con un reintento si la conexión quedó obsoleta
        (p.ej. la tarjeta se retiró y se volvió a poner)."""
        from smartcard.Exceptions import CardConnectionException

        self._ensure_pcsc_connected()
        try:
            return self._pcsc.transmit(apdu)
        except CardConnectionException:
            try:
                self._pcsc.disconnect()
            except Exception:  # noqa: BLE001
                pass
            self._pcsc = None
            self._ensure_pcsc_connected()
            return self._pcsc.transmit(apdu)

    def _ensure_pcsc_connected(self) -> None:
        """Abre (una sola vez) la conexión persistente a la tarjeta usada
        por authenticate()/read_block()/write_block(). Espera hasta
        _PCSC_CARD_WAIT_SECONDS a que haya una tarjeta sobre el lector."""
        if self._pcsc is not None:
            return

        from smartcard.Exceptions import CardConnectionException, NoCardException
        if self._reader is None:
            self.connect()
        connection = self._reader.createConnection()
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


# Identificador de aplicación PC/SC que aparece en el ATR de tarjetas
# sin contacto, seguido de 1 byte de estándar y 2 de "nombre de tarjeta".
_PCSC_RID = bytes.fromhex("A000000306")


def detect_card_type_from_atr(atr: bytes) -> CardType:
    """Clasifica la tarjeta a partir del ATR que sintetiza el lector.

    Formato (PC/SC parte 3): ... A0 00 00 03 06 <estándar> <nombre 2 B> ...
    con nombre 0x0001 = MIFARE Classic 1K y 0x0002 = MIFARE Classic 4K.
    Si el ATR no sigue ese formato, devuelve UNKNOWN en vez de fallar."""
    idx = atr.find(_PCSC_RID)
    if idx == -1:
        return CardType.ISO14443_4 if _looks_like_iso14443_4(atr) else CardType.UNKNOWN
    if len(atr) < idx + len(_PCSC_RID) + 3:
        return CardType.UNKNOWN
    name = atr[idx + len(_PCSC_RID) + 1 : idx + len(_PCSC_RID) + 3]
    return _PCSC_CARD_NAMES.get(bytes(name), CardType.UNKNOWN)


# "Nombre de tarjeta" (2 bytes) del PC/SC parte 3 que reconocemos. El resto
# de nombres de la especificación (ICODE, PicoPass, etc.) se tratan como
# UNKNOWN de forma deliberada: no los hemos probado.
_PCSC_CARD_NAMES = {
    b"\x00\x01": CardType.MIFARE_CLASSIC_1K,
    b"\x00\x02": CardType.MIFARE_CLASSIC_4K,
    b"\x00\x03": CardType.MIFARE_ULTRALIGHT,
    b"\x00\x26": CardType.MIFARE_MINI,
}

# Las tarjetas ISO 14443-4 (DESFire, etc.) no llevan el RID PC/SC en el ATR:
# el lector construye el ATR con los bytes históricos del ATS y empieza por
# 3B 8x 80 01. Es una clasificación genérica, no identifica el modelo, y
# está pendiente de validar con una tarjeta real de este tipo.
def _looks_like_iso14443_4(atr: bytes) -> bool:
    return (
        len(atr) >= 6
        and atr[0] == 0x3B
        and (atr[1] & 0xF0) == 0x80
        and atr[2] == 0x80
        and atr[3] == 0x01
    )
