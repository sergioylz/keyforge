"""¿Sigue la DESFire con la clave maestra de fábrica?

Una DESFire nueva sale con la clave maestra de tarjeta (clave 0 de la
aplicación 000000) a cero: DES de 8 bytes a cero. Si quien instaló el sistema
no la cambió, cualquiera puede autenticarse y borrar la tarjeta, crear o
quitar aplicaciones o cambiar esa clave.

Para comprobarlo hay que intentar autenticarse con esa clave. Es un
desafío-respuesta: la tarjeta envía un número aleatorio cifrado (RndB), el
lector lo descifra, genera el suyo (RndA) y devuelve ambos cifrados; si la
clave es la correcta, la tarjeta lo acepta y responde con RndA rotado. Un
intento fallido no cambia nada en la tarjeta. Solo se prueban las claves de
fábrica, nunca otras.

Solo para tarjetas propias o con permiso: aunque falle, es un intento de
autenticación.

Protocolos (según el tipo de clave que declara GetKeySettings):

* DES / 2K3DES, autenticación nativa 0x0A (la de la DESFire original): el
  lector siempre usa la operación de DESCIFRADO, en modo CBC «de envío».
* 3K3DES, autenticación ISO 0x1A, y AES, 0xAA: CBC normal, donde el IV de
  cada mensaje es el último bloque cifrado del mensaje anterior.

Con claves a cero, DES, 2K3DES y 3K3DES equivalen a un DES simple con clave
cero: se usa TripleDES con la clave repetida, que da el mismo resultado.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Callable

Transceive = Callable[[bytes], tuple[bytes, int, int]]

_OK, _MORE, _AUTH_ERROR = 0x00, 0xAF, 0xAE


def _des(key8: bytes, decrypt: bool, block: bytes) -> bytes:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    cipher = Cipher(TripleDES(key8 * 3), modes.ECB())
    ctx = cipher.decryptor() if decrypt else cipher.encryptor()
    return ctx.update(block) + ctx.finalize()


def _aes(key16: bytes, decrypt: bool, block: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(key16), modes.ECB())
    ctx = cipher.decryptor() if decrypt else cipher.encryptor()
    return ctx.update(block) + ctx.finalize()


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def rotl(data: bytes) -> bytes:
    """Rotación de un byte a la izquierda (RndA' / RndB' de la norma)."""
    return data[1:] + data[:1]


def cbc_encrypt(block_fn, iv: bytes, data: bytes) -> bytes:
    n, out, prev = len(iv), b"", iv
    for i in range(0, len(data), n):
        prev = block_fn(False, _xor(data[i:i + n], prev))
        out += prev
    return out


def cbc_decrypt(block_fn, iv: bytes, data: bytes) -> bytes:
    n, out, prev = len(iv), b"", iv
    for i in range(0, len(data), n):
        c = data[i:i + n]
        out += _xor(block_fn(True, c), prev)
        prev = c
    return out


def legacy_send(key8: bytes, data: bytes) -> bytes:
    """Modo de envío de la DESFire original: D(dato XOR bloque anterior)."""
    out, prev = b"", bytes(8)
    for i in range(0, len(data), 8):
        prev = _des(key8, True, _xor(data[i:i + 8], prev))
        out += prev
    return out


@dataclass
class DefaultKeyResult:
    is_default: bool | None  # None = no se pudo comprobar
    key_type: str = ""
    detail: str = ""


def _raw(transceive: Transceive, ins: int, data: bytes = b"") -> tuple[bytes, int]:
    """Una sola trama nativa (sin seguir las 0xAF: aquí significan «sigue la autenticación»)."""
    apdu = bytes([0x90, ins, 0x00, 0x00]) + (bytes([len(data)]) + data if data else b"") + b"\x00"
    resp, sw1, sw2 = transceive(apdu)
    if sw1 != 0x91:
        raise RuntimeError(f"Respuesta no DESFire: {sw1:02X}{sw2:02X}")
    return resp, sw2


def _try_legacy(transceive: Transceive, key8: bytes) -> bool | None:
    ek, st = _raw(transceive, 0x0A, b"\x00")
    if st != _MORE or len(ek) != 8:
        return None
    rnd_b = _des(key8, True, ek)
    rnd_a = secrets.token_bytes(8)
    token = legacy_send(key8, rnd_a + rotl(rnd_b))
    resp, st = _raw(transceive, 0xAF, token)
    if st == _AUTH_ERROR:
        return False
    if st != _OK or len(resp) != 8:
        return None
    return _des(key8, True, resp) == rotl(rnd_a)


def _try_iso(transceive: Transceive, ins: int, block_fn, block: int) -> bool | None:
    ek, st = _raw(transceive, ins, b"\x00")
    if st != _MORE or len(ek) != 16:
        return None
    rnd_b = cbc_decrypt(block_fn, bytes(block), ek)
    rnd_a = secrets.token_bytes(16)
    token = cbc_encrypt(block_fn, ek[-block:], rnd_a + rotl(rnd_b))
    resp, st = _raw(transceive, 0xAF, token)
    if st == _AUTH_ERROR:
        return False
    if st != _OK or len(resp) != 16:
        return None
    return cbc_decrypt(block_fn, token[-block:], resp) == rotl(rnd_a)


def check_default_master_key(transceive: Transceive, crypto: str | None) -> DefaultKeyResult:
    """Prueba la clave maestra de tarjeta de fábrica. `crypto` es el tipo de
    clave que declaró GetKeySettings ("DES/3DES", "3K3DES", "AES" o None)."""
    des_zero = lambda dec, b: _des(bytes(8), dec, b)  # noqa: E731
    aes_zero = lambda dec, b: _aes(bytes(16), dec, b)  # noqa: E731
    attempts = {
        "DES/3DES": [("DES (8 bytes a cero)", lambda: _try_legacy(transceive, bytes(8)))],
        "3K3DES": [("3K3DES (24 bytes a cero)", lambda: _try_iso(transceive, 0x1A, des_zero, 8))],
        "AES": [("AES (16 bytes a cero)", lambda: _try_iso(transceive, 0xAA, aes_zero, 16))],
    }
    order = attempts.get(crypto) or attempts["DES/3DES"] + attempts["AES"] + attempts["3K3DES"]
    answered = False
    try:
        _raw(transceive, 0x5A, b"\x00\x00\x00")
        for name, attempt in order:
            outcome = attempt()
            _raw(transceive, 0x5A, b"\x00\x00\x00")  # se descarta cualquier sesión abierta
            if outcome is True:
                return DefaultKeyResult(True, name, f"La tarjeta aceptó la clave de fábrica {name}.")
            if outcome is False:
                answered = True
    except RuntimeError as exc:
        return DefaultKeyResult(None, "", f"No se pudo completar la autenticación: {exc}")
    if answered:
        return DefaultKeyResult(False, crypto or "", "La tarjeta rechazó la clave de fábrica: la clave maestra se ha cambiado.")
    return DefaultKeyResult(None, crypto or "", "La tarjeta no respondió a la autenticación como se esperaba.")
