"""Securización (bastionado) de tarjetas MIFARE Classic propias.

Crypto1 está roto: una tarjeta Classic no se puede hacer imposible de clonar.
Lo que sí se puede es subir el coste del ataque y limitar el daño:

1. **Claves diversificadas.** Cada sector de cada tarjeta recibe claves A y B
   propias, derivadas de una clave maestra y del UID con HMAC-SHA256. El
   diccionario deja de funcionar (hace falta un ataque criptográfico y un
   lector como la Proxmark3) y, si se rompe una tarjeta, sus claves no sirven
   para ninguna otra: se acaba la reutilización que detecta la auditoría de
   flota.
2. **Bits de acceso de producción.** La clave A solo lee; la clave B escribe
   y es la única que puede cambiar claves y permisos. La clave B deja de ser
   legible. En sectores con monedero se permite decrementar con A e
   incrementar solo con B.
3. Junto con el **secreto rotatorio** del control de acceso, una copia que
   llegue a hacerse queda delatada en cuanto se usan la original y el clon.

Precauciones para no inutilizar sectores:

* Los bits de acceso se calculan y se comprueban (paridad y reglas) antes de
  escribir nada.
* Cada sector se verifica tras escribirlo: la clave A nueva lee y la B nueva
  autentica y ve los bits esperados. Si algo falla, se para.
* La configuración elegida deja siempre la clave B con permiso para reescribir
  el trailer: `restore_card` devuelve la tarjeta a fábrica.
* Los sectores MAD/NDEF (datos NFC públicos que lee un móvil) se dejan tal cual.

La clave maestra va en KEYFORGE_MASTER_KEY (hex, 32 bytes) en el .env, nunca en
el repositorio. Sin ella no se pueden recuperar las tarjetas securizadas.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field

from keyforge.attacks.known_keys import KNOWN_KEYS
from keyforge.core.analysis import decode_access_bits, decode_value_block
from keyforge.core.models import CardIdentity
from keyforge.devices.base import NFCDevice

BLOCKS_PER_SECTOR = 4
FACTORY_KEY = bytes.fromhex("ffffffffffff")
FACTORY_ACCESS = bytes.fromhex("ff0780")
PUBLIC_NFC_KEYS = {bytes.fromhex("a0a1a2a3a4a5"), bytes.fromhex("d3f7d3f7d3f7")}

# (C1, C2, C3) por bloque. Datos: A|B leen, solo B escribe.
DATA_SECURE = (1, 0, 0)
# Monedero: A|B leen, B escribe e incrementa, A|B decrementan.
DATA_VALUE = (1, 1, 0)
# Trailer: B cambia claves y permisos, B no legible, A|B leen los permisos.
TRAILER_SECURE = (0, 1, 1)
TRAILER_FACTORY = (0, 0, 1)
DATA_FACTORY = (0, 0, 0)


class HardenError(Exception):
    pass


def master_key_from_env() -> bytes:
    raw = os.environ.get("KEYFORGE_MASTER_KEY", "").strip()
    if not raw:
        raise HardenError(
            "Falta KEYFORGE_MASTER_KEY en el .env. Genera una con\n"
            "  python -c \"import secrets; print(secrets.token_hex(32))\"\n"
            "y guarda una copia aparte: sin ella no se pueden recuperar las tarjetas securizadas."
        )
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise HardenError("KEYFORGE_MASTER_KEY debe ser hexadecimal.") from exc
    if len(key) < 16:
        raise HardenError("KEYFORGE_MASTER_KEY debe tener al menos 16 bytes (32 caracteres hex).")
    return key


def master_key_configured() -> bool:
    try:
        master_key_from_env()
        return True
    except HardenError:
        return False


def derive_keys(master: bytes, uid: str, sector: int) -> tuple[bytes, bytes]:
    """Claves A y B de un sector de una tarjeta concreta (6 bytes cada una)."""

    def one(kind: bytes) -> bytes:
        msg = b"keyforge-harden-v1|" + bytes.fromhex(uid) + bytes([sector]) + kind
        return hmac.new(master, msg, hashlib.sha256).digest()[:6]

    return one(b"A"), one(b"B")


def access_bytes(data: tuple[tuple[int, int, int], ...], trailer: tuple[int, int, int]) -> bytes:
    """Bytes 6-8 del trailer a partir de las condiciones (C1, C2, C3) de los
    bloques 0-2 y del trailer, con los bits invertidos que exige la norma."""
    conds = list(data) + [trailer]
    c1 = sum(conds[i][0] << i for i in range(4))
    c2 = sum(conds[i][1] << i for i in range(4))
    c3 = sum(conds[i][2] << i for i in range(4))
    b6 = ((~c2 & 0xF) << 4) | (~c1 & 0xF)
    b7 = (c1 << 4) | (~c3 & 0xF)
    b8 = (c3 << 4) | c2
    return bytes([b6, b7, b8])


def secure_trailer(key_a: bytes, key_b: bytes, gpb: int, value_blocks: set[int] = frozenset()) -> bytes:
    data = tuple(DATA_VALUE if i in value_blocks else DATA_SECURE for i in range(3))
    trailer = key_a + access_bytes(data, TRAILER_SECURE) + bytes([gpb]) + key_b
    _check_trailer(trailer, expect_b_writes=True)
    return trailer


def factory_trailer(gpb: int = 0x69) -> bytes:
    trailer = FACTORY_KEY + FACTORY_ACCESS + bytes([gpb]) + FACTORY_KEY
    _check_trailer(trailer, expect_b_writes=False)
    return trailer


def _check_trailer(trailer: bytes, *, expect_b_writes: bool) -> None:
    """Nunca se escribe un trailer que deje el sector bloqueado."""
    acc = decode_access_bits(0, trailer)
    if not acc.valid or acc.trailer is None:
        raise HardenError("Bits de acceso inconsistentes: no se escribe nada.")
    writer = "B" if expect_b_writes else "A"
    if writer not in acc.trailer.write_access_bits or writer not in acc.trailer.write_key_a:
        raise HardenError("Esta configuración impediría volver a cambiar el sector: no se escribe.")


@dataclass
class SectorResult:
    sector: int
    status: str  # "securizado", "ya securizado", "restaurado", "omitido", "error"
    detail: str = ""


@dataclass
class HardenReport:
    uid: str
    sectors: list[SectorResult] = field(default_factory=list)
    stopped: bool = False

    def count(self, status: str) -> int:
        return sum(1 for s in self.sectors if s.status == status)

    @property
    def ok(self) -> bool:
        return not self.stopped and self.count("error") == 0

    def summary(self) -> str:
        parts = [f"{n} {name}" for name in ("securizado", "ya securizado", "restaurado", "omitido", "error")
                 if (n := self.count(name))]
        text = ", ".join(parts) or "nada que hacer"
        if self.stopped:
            text += ". Se ha parado para no arriesgar el resto de sectores"
        return text + "."

    def render_markdown(self) -> str:
        lines = [f"## Securización de la tarjeta {self.uid}", "", f"**Resultado:** {self.summary()}", ""]
        from keyforge.core.analysis import _ranges

        groups: dict[tuple[str, str], list[int]] = {}
        for s in self.sectors:
            groups.setdefault((s.status, s.detail), []).append(s.sector)
        for (status, detail), sectors in groups.items():
            label = ("Sector " if len(sectors) == 1 else "Sectores ") + _ranges(sectors)
            lines.append(f"- **{label}:** {status}" + (f" — {detail}" if detail else ""))
        return "\n".join(lines)


def _auth(device: NFCDevice, sector: int, keys, types=("B", "A")) -> tuple[bytes, str] | None:
    for key_type in types:
        for key in keys:
            if device.authenticate(sector, key, key_type):
                return key, key_type
    return None


def _value_blocks(device: NFCDevice, first: int) -> set[int]:
    found = set()
    for i in range(3):
        if first + i == 0:
            continue
        try:
            if decode_value_block(device.read_block(first + i)) is not None:
                found.add(i)
        except Exception:  # noqa: BLE001
            pass
    return found


def harden_card(
    device: NFCDevice,
    identity: CardIdentity,
    master: bytes,
    total_sectors: int = 16,
) -> HardenReport:
    report = HardenReport(identity.uid)
    for sector in range(total_sectors):
        first = sector * BLOCKS_PER_SECTOR
        trailer_block = first + 3
        new_a, new_b = derive_keys(master, identity.uid, sector)

        if device.authenticate(sector, new_b, "B"):
            report.sectors.append(SectorResult(sector, "ya securizado"))
            continue

        auth = _auth(device, sector, KNOWN_KEYS, types=("A", "B"))
        if auth is None:
            report.sectors.append(SectorResult(sector, "omitido", "clave desconocida (no es de fábrica ni pública)"))
            continue
        key, key_type = auth
        if key in PUBLIC_NFC_KEYS and key_type == "A":
            report.sectors.append(SectorResult(sector, "omitido", "datos NFC públicos (MAD/NDEF): los tiene que poder leer un móvil"))
            continue

        try:
            current = device.read_block(trailer_block)
            acc = decode_access_bits(sector, current)
            if not acc.valid or acc.trailer is None or key_type not in acc.trailer.write_access_bits:
                report.sectors.append(SectorResult(
                    sector, "omitido", f"los permisos actuales no dejan cambiar el sector con la clave {key_type}"))
                continue
            values = _value_blocks(device, first)
            trailer = secure_trailer(new_a, new_b, current[9], values)
            if not device.authenticate(sector, key, key_type):
                raise HardenError("se perdió la autenticación antes de escribir")
            device.write_block(trailer_block, trailer)
        except HardenError as exc:
            report.sectors.append(SectorResult(sector, "error", str(exc)))
            report.stopped = True
            break
        except Exception as exc:  # noqa: BLE001
            report.sectors.append(SectorResult(sector, "error", f"no se pudo escribir el trailer: {exc}"))
            report.stopped = True
            break

        problem = _verify(device, sector, new_a, new_b, trailer)
        if problem:
            report.sectors.append(SectorResult(sector, "error", problem))
            report.stopped = True
            break
        detail = "monedero: A decrementa, solo B incrementa" if values else ""
        report.sectors.append(SectorResult(sector, "securizado", detail))
    return report


def _verify(device: NFCDevice, sector: int, key_a: bytes, key_b: bytes, trailer: bytes) -> str:
    first = sector * BLOCKS_PER_SECTOR
    if not device.authenticate(sector, key_a, "A"):
        return "la clave A nueva no autentica (revisa la tarjeta con la clave B o restaura)"
    try:
        device.read_block(first + (1 if sector == 0 else 0))
    except Exception as exc:  # noqa: BLE001
        return f"la clave A nueva no puede leer: {exc}"
    if not device.authenticate(sector, key_b, "B"):
        return "la clave B nueva no autentica"
    try:
        if device.read_block(first + 3)[6:10] != trailer[6:10]:
            return "los bits de acceso leídos no coinciden con los escritos"
    except Exception as exc:  # noqa: BLE001
        return f"no se pudo releer el trailer: {exc}"
    return ""


def restore_card(
    device: NFCDevice,
    identity: CardIdentity,
    master: bytes,
    total_sectors: int = 16,
) -> HardenReport:
    """Deshace `harden_card`: claves de fábrica y permisos de transporte.
    Los datos de los bloques no se tocan."""
    report = HardenReport(identity.uid)
    for sector in range(total_sectors):
        _, key_b = derive_keys(master, identity.uid, sector)
        if not device.authenticate(sector, key_b, "B"):
            report.sectors.append(SectorResult(sector, "omitido", "no está securizado con esta clave maestra"))
            continue
        try:
            gpb = device.read_block(sector * 4 + 3)[9]
            trailer = factory_trailer(gpb)
            device.authenticate(sector, key_b, "B")
            device.write_block(sector * 4 + 3, trailer)
        except Exception as exc:  # noqa: BLE001
            report.sectors.append(SectorResult(sector, "error", f"no se pudo escribir el trailer: {exc}"))
            report.stopped = True
            break
        if not device.authenticate(sector, FACTORY_KEY, "A"):
            report.sectors.append(SectorResult(sector, "error", "la clave de fábrica no autentica tras restaurar"))
            report.stopped = True
            break
        report.sectors.append(SectorResult(sector, "restaurado"))
    return report


def sync_access(access, report: HardenReport, master: bytes, *, restored: bool) -> bool:
    """Si la tarjeta está registrada en el control de acceso, actualiza la
    clave con la que se lee y renueva su secreto (sector del secreto)."""
    from keyforge.access import SECRET_SECTOR

    done = {"restaurado"} if restored else {"securizado", "ya securizado"}
    if not any(s.sector == SECRET_SECTOR and s.status in done for s in report.sectors):
        return False
    if restored:
        return access.rekey(report.uid, FACTORY_KEY, "A")
    _, key_b = derive_keys(master, report.uid, SECRET_SECTOR)
    return access.rekey(report.uid, key_b, "B")
