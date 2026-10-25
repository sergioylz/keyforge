"""Volcado y clonado de tarjetas MIFARE Classic 1K.

`dump_card` obtiene las claves con el motor de ataque (`attack_card`) y lee
todos los bloques de los sectores recuperados. `write_dump` escribe ese
volcado en otra tarjeta.

Seguridad de la escritura (un error en un sector trailer puede inutilizar
un sector entero, así que es lo más delicado):
- El bloque 0 (UID del fabricante) NO se escribe salvo que se pida
  (`include_block0=True`) y solo lo aceptan tarjetas magic.
- Los sectores trailer (claves y bits de acceso) NO se escriben salvo que se
  pida (`write_trailers=True`). Por defecto, si el trailer de la tarjeta
  origen difiere del destino, se informa y se deja como está.
- Cada bloque escrito se lee de vuelta y se comprueba.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from keyforge.attacks.known_keys import KNOWN_KEYS
from keyforge.attacks.orchestrator import attack_card
from keyforge.core.models import CardDump, CardIdentity
from keyforge.devices.base import NFCDevice

BLOCKS_PER_SECTOR = 4


@dataclass
class CloneReport:
    written: list[int] = field(default_factory=list)
    skipped: list[tuple[int, str]] = field(default_factory=list)
    failed: list[tuple[int, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failed


def _auth_with(device: NFCDevice, sector: int, keys: list[bytes]) -> tuple[bytes, str] | None:
    for key in keys:
        for key_type in ("A", "B"):
            if device.authenticate(sector, key, key_type):
                return key, key_type
    return None


def dump_card(device: NFCDevice, identity: CardIdentity, total_sectors: int = 16) -> CardDump:
    """Recupera las claves y lee todos los bloques de los sectores abiertos."""
    dump = attack_card(device, identity, total_sectors)
    for sector_keys in dump.sectors:
        if not sector_keys.complete:
            continue
        keys = [k for k in (sector_keys.key_a, sector_keys.key_b) if k]
        if _auth_with(device, sector_keys.sector, keys) is None:
            continue
        first = sector_keys.sector * BLOCKS_PER_SECTOR
        for block in range(first, first + BLOCKS_PER_SECTOR):
            dump.raw_blocks[block] = device.read_block(block)
    return dump


def write_dump(
    device: NFCDevice,
    dump: CardDump,
    *,
    include_block0: bool = False,
    write_trailers: bool = False,
) -> CloneReport:
    """Escribe un volcado en la tarjeta que hay ahora sobre el lector."""
    report = CloneReport()
    sector_key = {s.sector: s.key_a or s.key_b for s in dump.sectors if s.complete}

    for sector in sorted({b // BLOCKS_PER_SECTOR for b in dump.raw_blocks}):
        first = sector * BLOCKS_PER_SECTOR
        trailer_block = first + BLOCKS_PER_SECTOR - 1
        auth = _auth_with(device, sector, KNOWN_KEYS)
        if auth is None:
            for block in range(first, trailer_block + 1):
                report.failed.append((block, "el destino no autentica con ninguna clave conocida"))
            continue
        used_key, _ = auth

        for block in range(first, trailer_block):
            if block == 0:
                # El bloque 0 se escribe el último (ver _write_block0): al
                # cambiar el UID, la sesión con el lector puede quedar
                # inválida y los sectores siguientes dejarían de autenticar.
                if not include_block0:
                    report.skipped.append((0, "bloque 0 (UID): solo en tarjetas magic, usa include_block0"))
                continue
            _write_verified(device, block, dump.raw_blocks[block], report)

        source_trailer = dump.raw_blocks[trailer_block]
        target_trailer = device.read_block(trailer_block)
        same_access = source_trailer[6:10] == target_trailer[6:10]
        if same_access and sector_key.get(sector) == used_key:
            report.skipped.append((trailer_block, "trailer ya equivalente"))
        elif not write_trailers:
            report.skipped.append((trailer_block, "trailer distinto: no se escribe (usa write_trailers)"))
        else:
            key_a = sector_key.get(sector) or used_key
            key_b = source_trailer[10:16] if any(source_trailer[10:16]) else b"\xff" * 6
            _write_verified(device, trailer_block, key_a + source_trailer[6:10] + key_b, report)

    if include_block0 and 0 in dump.raw_blocks:
        _write_block0(device, dump.raw_blocks[0], report)

    return report


def _write_block0(device: NFCDevice, data: bytes, report: CloneReport) -> None:
    """Escribe el bloque 0 (UID) al final y lo verifica.

    Tras escribirlo el UID de la tarjeta cambia, así que la lectura de
    comprobación puede fallar en la sesión actual; en ese caso se
    reconecta con la tarjeta y se vuelve a leer."""
    if _auth_with(device, 0, KNOWN_KEYS) is None:
        report.failed.append((0, "el destino no autentica con ninguna clave conocida"))
        return
    try:
        device.write_block(0, data)
    except Exception as exc:  # noqa: BLE001
        report.failed.append((0, str(exc)))
        return

    def _readback() -> bytes | None:
        try:
            return device.read_block(0)
        except Exception:  # noqa: BLE001
            return None

    if _readback() != data:
        release = getattr(device, "release_card", None)
        if callable(release):
            release()
        if _auth_with(device, 0, KNOWN_KEYS) is None or _readback() != data:
            report.failed.append((0, "no se pudo verificar el bloque 0 tras escribirlo"))
            return
    report.written.append(0)


def random_uid4() -> bytes:
    """UID de 4 bytes válido: primer byte distinto de 0x88 (etiqueta de
    cascada), 0x08 (UID aleatorio) y de 0x00/0xFF."""
    while True:
        uid = secrets.token_bytes(4)
        if uid[0] not in (0x00, 0x08, 0x88, 0xFF):
            return uid


def randomize_card(
    device: NFCDevice, *, new_uid: bool = False, total_sectors: int = 16
) -> CloneReport:
    """Deja una tarjeta de pruebas en un estado nuevo: bloques de datos con
    bytes aleatorios y, opcionalmente, un UID nuevo (solo tarjetas magic).

    No toca los sector trailer (claves y bits de acceso): un error ahí
    puede inutilizar un sector, y para invalidar una copia basta con
    cambiar su contenido. El bloque 0 se escribe el último, como en
    `write_dump`. Hay que usarlo solo con tarjetas propias de prueba:
    borra su contenido."""
    report = CloneReport()
    for sector in range(total_sectors):
        first = sector * BLOCKS_PER_SECTOR
        trailer_block = first + BLOCKS_PER_SECTOR - 1
        if _auth_with(device, sector, KNOWN_KEYS) is None:
            for block in range(first, trailer_block + 1):
                report.failed.append((block, "la tarjeta no autentica con ninguna clave conocida"))
            continue
        for block in range(first, trailer_block):
            if block == 0:
                continue
            _write_verified(device, block, secrets.token_bytes(16), report)
        report.skipped.append((trailer_block, "trailer intacto"))

    if new_uid:
        if _auth_with(device, 0, KNOWN_KEYS) is None:
            report.failed.append((0, "la tarjeta no autentica con ninguna clave conocida"))
        else:
            try:
                current = device.read_block(0)
            except Exception as exc:  # noqa: BLE001
                report.failed.append((0, str(exc)))
            else:
                uid = random_uid4()
                bcc = bytes([uid[0] ^ uid[1] ^ uid[2] ^ uid[3]])
                _write_block0(device, uid + bcc + current[5:], report)
    else:
        report.skipped.append((0, "bloque 0 (UID) sin cambios"))
    return report


def _write_verified(device: NFCDevice, block: int, data: bytes, report: CloneReport) -> None:
    try:
        device.write_block(block, data)
        if device.read_block(block) != data:
            report.failed.append((block, "la lectura posterior no coincide"))
            return
    except Exception as exc:  # noqa: BLE001
        report.failed.append((block, str(exc)))
        return
    report.written.append(block)


def save_dump(dump: CardDump, directory: str | Path) -> Path:
    """Guarda el volcado como JSON en `directory/<uid>.json` (carpeta
    ignorada por git: contiene las claves de la tarjeta)."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    out = directory / f"{dump.identity.uid}.json"
    out.write_text(
        json.dumps(
            {
                "uid": dump.identity.uid,
                "blocks": {str(b): v.hex() for b, v in sorted(dump.raw_blocks.items())},
                "keys": {str(k.sector): (k.key_a or k.key_b).hex() for k in dump.sectors if k.complete},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return out
