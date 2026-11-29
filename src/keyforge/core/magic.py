"""¿Tiene la tarjeta el UID regrabable? (MIFARE Classic «magic»)

En una MIFARE Classic original el bloque 0 (UID y datos del fabricante) es de
solo lectura. Las tarjetas magic permiten cambiarlo, y por eso un clon puede
llevar el mismo UID que la original.

Cómo se comprueba con el ACR122U: se lee el bloque 0 y se intenta reescribir
con EXACTAMENTE los mismos 16 bytes.

* La tarjeta lo rechaza → MIFARE Classic original (o una magic Gen 1a, que
  solo se escribe con comandos especiales de puerta trasera: esas se detectan
  con la Proxmark3, que necesita tramas en bruto).
* La tarjeta lo acepta y el bloque sigue igual → magic de escritura directa
  (Gen 2 / CUID).

Como se escriben los mismos datos, la tarjeta no cambia. Precauciones:

* Solo se escribe si el bloque 0 es coherente (el BCC del UID cuadra): nunca
  se escribe un bloque 0 que podría estar mal leído.
* En tarjetas FUID (bloque 0 escribible una sola vez) la prueba consume esa
  escritura y deja fijado el UID actual. Por eso es una acción explícita, no
  algo que se haga en cada lectura.
"""

from __future__ import annotations

from dataclasses import dataclass

from keyforge.attacks.known_keys import KNOWN_KEYS
from keyforge.core.models import CardIdentity
from keyforge.devices.base import NFCDevice

GEN2 = "Gen 2 / CUID"


@dataclass
class MagicResult:
    status: str  # "magic", "normal" o "desconocido"
    label: str | None  # p. ej. "Gen 2 / CUID" cuando status == "magic"
    detail: str

    @property
    def is_magic(self) -> bool:
        return self.status == "magic"

    def summary(self) -> str:
        if self.status == "magic":
            return f"UID regrabable: tarjeta magic ({self.label})."
        if self.status == "normal":
            return "UID no regrabable: MIFARE Classic original."
        return "No se pudo comprobar si el UID es regrabable."


def _bcc_ok(block0: bytes) -> bool:
    """El byte 4 del bloque 0 es el XOR de los 4 bytes del UID (UID de 4 bytes)."""
    return block0[0] ^ block0[1] ^ block0[2] ^ block0[3] == block0[4]


def _auth_sector0(device: NFCDevice) -> tuple[bytes, str] | None:
    for key_type in ("A", "B"):
        for key in KNOWN_KEYS:
            if device.authenticate(0, key, key_type):
                return key, key_type
    return None


def check_magic(device: NFCDevice, identity: CardIdentity) -> MagicResult:
    if not identity.card_type.is_mifare_classic_family:
        return MagicResult("desconocido", None, "Solo se comprueba en tarjetas MIFARE Classic.")
    if len(identity.uid) != 8:
        return MagicResult("desconocido", None, "Solo se comprueba en tarjetas con UID de 4 bytes.")

    auth = _auth_sector0(device)
    if auth is None:
        return MagicResult("desconocido", None, "El sector 0 tiene una clave que no está en el diccionario.")
    key, key_type = auth
    try:
        original = device.read_block(0)
    except Exception as exc:  # noqa: BLE001
        return MagicResult("desconocido", None, f"No se pudo leer el bloque 0: {exc}")
    if original[:4].hex() != identity.uid.lower() or not _bcc_ok(original):
        return MagicResult("desconocido", None, "El bloque 0 leído no es coherente con el UID: no se escribe nada.")

    try:
        device.write_block(0, original)
    except Exception:  # noqa: BLE001
        _reset(device)
        return MagicResult(
            "normal", None,
            "La tarjeta rechaza escribir el bloque 0. Es una MIFARE Classic original o una magic "
            "Gen 1a (esas solo se detectan con la Proxmark3).",
        )

    _reset(device)
    try:
        if not device.authenticate(0, key, key_type):
            raise RuntimeError("no autentica tras la escritura")
        after = device.read_block(0)
    except Exception as exc:  # noqa: BLE001
        return MagicResult("magic", GEN2, f"Aceptó la escritura del bloque 0, pero no se pudo releer: {exc}")
    if after != original:
        return MagicResult("magic", GEN2, "Aceptó la escritura del bloque 0, pero el contenido releído es distinto.")
    return MagicResult("magic", GEN2, "Acepta escribir el bloque 0 con una escritura normal: el UID se puede regrabar.")


def _reset(device: NFCDevice) -> None:
    """Tras un fallo de escritura la sesión cifrada queda rota: se descarta."""
    release = getattr(device, "release_card", None)
    if callable(release):
        release()
