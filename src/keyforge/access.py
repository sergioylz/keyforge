"""Control de acceso de la demo: una única tarjeta autorizada para la cerradura.

Asignar una tarjeta escribe un secreto aleatorio de 16 bytes en un bloque
de datos de la propia tarjeta (autenticando el sector con una clave del
diccionario) y guarda en disco solo el UID, la clave usada y el hash
SHA-256 del secreto. Verificar exige las tres cosas: que el UID coincida,
que el sector autentique y que el bloque devuelva el secreto. Así la
apertura depende de una autenticación real por sectores y no solo del UID
(ver el docstring de `devices/lock.py`).

Solo se permite UNA tarjeta asignada a la vez; asignar otra sin quitar la
anterior lanza `AlreadyAssignedError`.

El fichero de asignación vive en `dumps/` por defecto (carpeta ignorada
por git, ver .gitignore) porque contiene la clave del sector.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from keyforge.attacks.known_keys import KNOWN_KEYS
from keyforge.core.models import CardIdentity
from keyforge.devices.base import NFCDevice

SECRET_SECTOR = 1
SECRET_BLOCK = 4  # primer bloque del sector 1 (bloque de datos, no el trailer)

DEFAULT_ACCESS_FILE = "dumps/access.json"


class AlreadyAssignedError(Exception):
    """Ya hay una tarjeta asignada; hay que quitarla antes de asignar otra."""


class AssignmentError(Exception):
    """No se pudo asignar la tarjeta (clave desconocida, fallo de escritura...)."""


@dataclass(frozen=True)
class AccessDecision:
    granted: bool
    reason: str


def default_access_path() -> Path:
    return Path(os.environ.get("KEYFORGE_ACCESS_FILE", DEFAULT_ACCESS_FILE))


def _find_working_key(device: NFCDevice, sector: int) -> tuple[bytes, str] | None:
    for key in KNOWN_KEYS:
        for key_type in ("A", "B"):
            if device.authenticate(sector, key, key_type):
                return key, key_type
    return None


class AccessController:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else default_access_path()

    # --- estado ---------------------------------------------------------

    def _load(self) -> dict | None:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None

    @property
    def assigned_uid(self) -> str | None:
        data = self._load()
        return data["uid"] if data else None

    @property
    def checks_uid(self) -> bool:
        data = self._load()
        return bool(data and data.get("check_uid", True))

    @property
    def is_assigned(self) -> bool:
        return self._load() is not None

    # --- operaciones ----------------------------------------------------

    def assign(
        self, device: NFCDevice, identity: CardIdentity, check_uid: bool = True
    ) -> None:
        """Asigna `identity` como la única tarjeta autorizada.

        check_uid=True exige además que el UID coincida (un clon con otro
        UID no abre). check_uid=False comprueba solo el contenido de la
        tarjeta, como hacen muchos sistemas reales: un clon completo, aunque
        tenga otro UID, abre."""
        if self.is_assigned:
            raise AlreadyAssignedError(
                "Ya hay una tarjeta asignada. Quita la asignación antes de asignar otra."
            )

        found = _find_working_key(device, SECRET_SECTOR)
        if found is None:
            raise AssignmentError(
                f"Ninguna clave del diccionario abre el sector {SECRET_SECTOR} de esta tarjeta."
            )
        key, key_type = found

        secret = secrets.token_bytes(16)
        try:
            device.write_block(SECRET_BLOCK, secret)
            if device.read_block(SECRET_BLOCK) != secret:
                raise AssignmentError("El bloque leído no coincide con lo escrito.")
        except AssignmentError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise AssignmentError(f"No se pudo escribir el secreto en la tarjeta: {exc}") from exc

        record = {
            "uid": identity.uid,
            "check_uid": check_uid,
            "sector": SECRET_SECTOR,
            "block": SECRET_BLOCK,
            "key": key.hex(),
            "key_type": key_type,
            "secret_sha256": hashlib.sha256(secret).hexdigest(),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def verify(self, device: NFCDevice, identity: CardIdentity) -> AccessDecision:
        """Decide si la tarjeta presente puede abrir la cerradura."""
        data = self._load()
        if data is None:
            return AccessDecision(False, "No hay ninguna tarjeta asignada.")

        if data.get("check_uid", True) and identity.uid != data["uid"]:
            return AccessDecision(False, "Tarjeta no autorizada (UID distinto).")

        try:
            ok = device.authenticate(data["sector"], bytes.fromhex(data["key"]), data["key_type"])
            if not ok:
                return AccessDecision(False, "El sector no autentica con la clave guardada.")
            block = device.read_block(data["block"])
        except Exception as exc:  # noqa: BLE001
            return AccessDecision(False, f"Error leyendo la tarjeta: {exc}")

        digest = hashlib.sha256(block).hexdigest()
        if not hmac.compare_digest(digest, data["secret_sha256"]):
            return AccessDecision(False, "El secreto de la tarjeta no coincide (posible copia incompleta).")
        return AccessDecision(True, "Tarjeta autorizada.")

    def rotate(self, device: NFCDevice, identity: CardIdentity) -> None:
        """Revoca todas las copias anteriores: escribe un secreto nuevo en la
        tarjeta presente y guarda su huella.

        La tarjeta presente debe superar antes la verificación (es una de las
        autorizadas hasta ahora). Las copias hechas con el secreto antiguo
        quedan denegadas. No protege de copias que se hagan DESPUÉS de rotar:
        quien clone la tarjeta con el secreto nuevo vuelve a ser válido."""
        data = self._load()
        if data is None:
            raise AssignmentError("No hay ninguna tarjeta asignada.")
        decision = self.verify(device, identity)
        if not decision.granted:
            raise AssignmentError(f"La tarjeta presente no está autorizada: {decision.reason}")

        secret = secrets.token_bytes(16)
        try:
            if not device.authenticate(data["sector"], bytes.fromhex(data["key"]), data["key_type"]):
                raise AssignmentError("El sector no autentica con la clave guardada.")
            device.write_block(data["block"], secret)
            if device.read_block(data["block"]) != secret:
                raise AssignmentError("El bloque leído no coincide con lo escrito.")
        except AssignmentError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise AssignmentError(f"No se pudo escribir el secreto nuevo: {exc}") from exc

        data["secret_sha256"] = hashlib.sha256(secret).hexdigest()
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def clear(self) -> None:
        """Quita la asignación actual (no modifica la tarjeta)."""
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
