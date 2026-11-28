"""Control de acceso de la demo: tarjetas registradas a nombre de empleados.

Asignar una tarjeta escribe un secreto aleatorio de 16 bytes en un bloque
de datos de la propia tarjeta (autenticando el sector con una clave del
diccionario) y guarda en disco solo el UID, la clave usada y el hash
SHA-256 del secreto. Verificar exige las tres cosas: que el UID coincida,
que el sector autentique y que el bloque devuelva el secreto. Así la
apertura depende de una autenticación real por sectores y no solo del UID
(ver el docstring de `devices/lock.py`).

Se pueden registrar varias tarjetas, cada una con su titular y con permiso
para abrir o no. Cada intento queda en un registro de accesos, y si una
tarjeta trae el UID de una registrada pero no su secreto, se marca como
posible copia. Registrar dos veces el mismo UID lanza `AlreadyAssignedError`.

Formato del fichero: {"cards": {uid: {...}}, "log": [...]}. Se leen también
los ficheros antiguos de una sola tarjeta.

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
from datetime import datetime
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


MAX_LOG_ENTRIES = 200


@dataclass(frozen=True)
class AccessDecision:
    granted: bool
    reason: str
    holder: str | None = None
    suspicious: bool = False  # posible copia de una tarjeta registrada


def default_access_path() -> Path:
    return Path(os.environ.get("KEYFORGE_ACCESS_FILE", DEFAULT_ACCESS_FILE))


def _find_working_key(
    device: NFCDevice, sector: int, uid: str | None = None
) -> tuple[bytes, str] | None:
    # Tarjeta securizada con KeyForge: la clave B diversificada es la que
    # puede escribir el secreto (la A solo lee).
    if uid:
        from keyforge.harden import derive_keys, master_key_configured, master_key_from_env

        if master_key_configured():
            key_a, key_b = derive_keys(master_key_from_env(), uid, sector)
            for key, key_type in ((key_b, "B"), (key_a, "A")):
                if device.authenticate(sector, key, key_type):
                    return key, key_type
    for key in KNOWN_KEYS:
        for key_type in ("A", "B"):
            if device.authenticate(sector, key, key_type):
                return key, key_type
    return None


class AccessController:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else default_access_path()

    # --- estado ---------------------------------------------------------

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"cards": {}, "log": []}
        if "cards" not in data:  # formato antiguo: una sola tarjeta
            data = {"cards": {data["uid"]: {**data, "holder": "Sin nombre", "allowed": True}}, "log": []}
        data.setdefault("log", [])
        return data

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)

    def cards(self) -> list[dict]:
        """Tarjetas registradas, sin claves ni huellas (para la GUI)."""
        return [
            {"uid": uid, "holder": c.get("holder", "Sin nombre"), "allowed": c.get("allowed", True),
             "check_uid": c.get("check_uid", True), "rolling": c.get("rolling", False),
             "uses": c.get("uses", 0)}
            for uid, c in self._load()["cards"].items()
        ]

    def holder_of(self, uid: str) -> str | None:
        card = self._load()["cards"].get(uid)
        return card.get("holder", "Sin nombre") if card else None

    def log(self, limit: int = 20) -> list[dict]:
        return list(reversed(self._load()["log"][-limit:]))

    @property
    def assigned_uid(self) -> str | None:
        """Compatibilidad: el UID de la primera tarjeta registrada."""
        cards = self._load()["cards"]
        return next(iter(cards), None)

    @property
    def checks_uid(self) -> bool:
        return all(c["check_uid"] for c in self.cards()) if self.cards() else True

    @property
    def is_assigned(self) -> bool:
        return bool(self._load()["cards"])

    # --- operaciones ----------------------------------------------------

    def assign(
        self,
        device: NFCDevice,
        identity: CardIdentity,
        check_uid: bool = True,
        holder: str = "",
        allowed: bool = True,
        rolling: bool = False,
    ) -> None:
        """Registra `identity` a nombre de `holder`.

        check_uid=True exige además que el UID coincida (un clon con otro
        UID no abre). check_uid=False comprueba solo el contenido de la
        tarjeta, como hacen muchos sistemas reales: un clon completo, aunque
        tenga otro UID, abre."""
        data = self._load()
        if identity.uid in data["cards"]:
            raise AlreadyAssignedError(
                f"La tarjeta {identity.uid} ya está registrada a nombre de {data['cards'][identity.uid].get('holder')}."
            )

        found = _find_working_key(device, SECRET_SECTOR, identity.uid)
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

        data["cards"][identity.uid] = {
            "uid": identity.uid,
            "holder": holder.strip()[:60] or "Sin nombre",
            "allowed": allowed,
            "check_uid": check_uid,
            "rolling": rolling,
            "sector": SECRET_SECTOR,
            "block": SECRET_BLOCK,
            "key": key.hex(),
            "key_type": key_type,
            "secret_sha256": hashlib.sha256(secret).hexdigest(),
        }
        self._save(data)

    def _check_secret(self, device: NFCDevice, record: dict) -> tuple[bool, str]:
        try:
            if not device.authenticate(record["sector"], bytes.fromhex(record["key"]), record["key_type"]):
                return False, "El sector no autentica con la clave guardada."
            block = device.read_block(record["block"])
        except Exception as exc:  # noqa: BLE001
            return False, f"Error leyendo la tarjeta: {exc}"
        digest = hashlib.sha256(block).hexdigest()
        if hmac.compare_digest(digest, record["secret_sha256"]):
            return True, ""
        prev = record.get("prev_sha256")
        if prev and hmac.compare_digest(digest, prev):
            return False, (
                "Secreto de una generación anterior: otra tarjeta con estos datos abrió después "
                "(posible copia en uso)."
            )
        return False, "El secreto de la tarjeta no coincide (posible copia)."

    def _roll_secret(self, device: NFCDevice, record: dict) -> bool:
        """Secreto rotatorio: tras un acceso concedido escribe un secreto nuevo
        en la tarjeta y guarda su huella. El servidor solo cambia la huella si
        la escritura se ha verificado; si falla, se mantiene la anterior."""
        secret = secrets.token_bytes(16)
        try:
            if not device.authenticate(record["sector"], bytes.fromhex(record["key"]), record["key_type"]):
                return False
            device.write_block(record["block"], secret)
            if device.read_block(record["block"]) != secret:
                return False
        except Exception:  # noqa: BLE001
            return False
        record["prev_sha256"] = record["secret_sha256"]
        record["secret_sha256"] = hashlib.sha256(secret).hexdigest()
        record["uses"] = record.get("uses", 0) + 1
        return True

    def verify(self, device: NFCDevice, identity: CardIdentity, *, record_log: bool = True) -> AccessDecision:
        """Decide si la tarjeta presente puede abrir la cerradura y lo anota."""
        data = self._load()
        before = json.dumps(data["cards"], sort_keys=True)
        decision = self._decide(device, identity, data)
        if not record_log and json.dumps(data["cards"], sort_keys=True) != before:
            self._save(data)
        if record_log and data["cards"]:
            data["log"].append({
                "time": datetime.now().isoformat(timespec="seconds"),
                "uid": identity.uid,
                "holder": decision.holder,
                "granted": decision.granted,
                "suspicious": decision.suspicious,
                "reason": decision.reason,
            })
            data["log"] = data["log"][-MAX_LOG_ENTRIES:]
            self._save(data)
        return decision

    def _decide(self, device: NFCDevice, identity: CardIdentity, data: dict) -> AccessDecision:
        cards = data["cards"]
        if not cards:
            return AccessDecision(False, "No hay ninguna tarjeta registrada.")

        record = cards.get(identity.uid)
        if record is not None:
            holder = record.get("holder", "Sin nombre")
            ok, why = self._check_secret(device, record)
            if not ok:
                suspicious = "posible copia" in why
                return AccessDecision(False, why, holder, suspicious)
            if not record.get("allowed", True):
                return AccessDecision(False, f"{holder} no tiene permiso para abrir.", holder)
            if record.get("rolling") and not self._roll_secret(device, record):
                return AccessDecision(
                    True, f"Acceso concedido a {holder} (no se pudo renovar el secreto; se mantiene el anterior).", holder
                )
            return AccessDecision(True, f"Acceso concedido a {holder}.", holder)

        # UID desconocido: en los registros que no exigen UID, un clon
        # completo con otro UID todavía puede abrir (sistemas que solo miran
        # el contenido).
        for rec in cards.values():
            if rec.get("check_uid", True):
                continue
            ok, _ = self._check_secret(device, rec)
            if ok:
                holder = rec.get("holder", "Sin nombre")
                if not rec.get("allowed", True):
                    return AccessDecision(False, f"{holder} no tiene permiso para abrir.", holder)
                if rec.get("rolling"):
                    self._roll_secret(device, rec)
                return AccessDecision(
                    True, f"Acceso concedido a {holder} por contenido (UID distinto: podría ser una copia).",
                    holder, suspicious=True,
                )
        if any(not rec.get("check_uid", True) for rec in cards.values()):
            return AccessDecision(False, "Tarjeta no registrada (UID desconocido y sin un secreto válido).")
        return AccessDecision(False, "Tarjeta no registrada (UID desconocido).")

    def rekey(self, uid: str, key: bytes, key_type: str) -> bool:
        """Actualiza la clave con la que se lee el secreto de una tarjeta ya
        registrada (tras securizarla o restaurarla). False si no está registrada."""
        data = self._load()
        record = data["cards"].get(uid)
        if record is None:
            return False
        record["key"] = key.hex()
        record["key_type"] = key_type
        self._save(data)
        return True

    def set_allowed(self, uid: str, allowed: bool) -> None:
        data = self._load()
        if uid not in data["cards"]:
            raise AssignmentError(f"La tarjeta {uid} no está registrada.")
        data["cards"][uid]["allowed"] = bool(allowed)
        self._save(data)

    def remove(self, uid: str) -> None:
        data = self._load()
        if data["cards"].pop(uid, None) is None:
            raise AssignmentError(f"La tarjeta {uid} no está registrada.")
        self._save(data)

    def rotate(self, device: NFCDevice, identity: CardIdentity) -> None:
        """Revoca las copias anteriores de la tarjeta presente: escribe un
        secreto nuevo en ella y guarda su huella.

        La tarjeta presente debe tener el secreto actual (ser la auténtica o
        una copia exacta). Las copias hechas con el secreto antiguo quedan
        denegadas. No protege de copias que se hagan DESPUÉS de rotar."""
        data = self._load()
        if not data["cards"]:
            raise AssignmentError("No hay ninguna tarjeta registrada.")
        record = data["cards"].get(identity.uid)
        if record is None:
            raise AssignmentError("La tarjeta presente no está registrada.")
        ok, why = self._check_secret(device, record)
        if not ok:
            raise AssignmentError(f"La tarjeta presente no está autorizada: {why}")

        secret = secrets.token_bytes(16)
        try:
            if not device.authenticate(record["sector"], bytes.fromhex(record["key"]), record["key_type"]):
                raise AssignmentError("El sector no autentica con la clave guardada.")
            device.write_block(record["block"], secret)
            if device.read_block(record["block"]) != secret:
                raise AssignmentError("El bloque leído no coincide con lo escrito.")
        except AssignmentError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise AssignmentError(f"No se pudo escribir el secreto nuevo: {exc}") from exc

        record["secret_sha256"] = hashlib.sha256(secret).hexdigest()
        record.pop("prev_sha256", None)
        self._save(data)

    def clear(self) -> None:
        """Quita todas las tarjetas registradas y el registro (no modifica las tarjetas)."""
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
