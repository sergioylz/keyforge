"""Inventario defensivo de tarjetas MIFARE DESFire, sin claves.

Usa solo comandos que la tarjeta responde sin autenticación (si su
configuración lo permite), enviados como APDU ISO 7816 (CLA 0x90) por un
lector PC/SC como el ACR122U:

- GetVersion (0x60): fabricante, generación (DESFire original, EV1, EV2,
  EV3, Light), memoria y datos de fabricación.
- GetKeySettings (0x45) a nivel de tarjeta: si se pueden listar o crear
  aplicaciones sin la clave maestra, y el tipo de cifrado de esa clave.
- GetApplicationIDs (0x6A): qué aplicaciones hay, si la tarjeta deja
  listarlas sin autenticarse.
- GetFreeMemory (0x6E).

Que la tarjeta responda o se niegue ya es información: una DESFire bien
configurada suele negar el listado sin clave. No se intenta autenticar ni
probar claves; comprobar si la clave maestra es la de fábrica queda como
trabajo futuro (requiere implementar la autenticación DES/AES).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

Transceive = Callable[[bytes], tuple[bytes, int, int]]

_OK = 0x00
_MORE = 0xAF
_STATUS = {0xAE: "requiere autenticación", 0x9D: "permiso denegado", 0x1C: "comando no admitido"}

# Versión de software -> generación (byte "major" de GetVersion)
_GENERATIONS = {
    0x00: "DESFire original (MF3ICD40)",
    0x01: "DESFire EV1",
    0x12: "DESFire EV2",
    0x22: "DESFire EV2 XL",
    0x33: "DESFire EV3",
    0x30: "DESFire Light",
}

_CRYPTO = {0: "DES/3DES", 1: "3K3DES", 2: "AES"}


class DesfireError(Exception):
    """La tarjeta no respondió como una DESFire."""


NOT_DESFIRE_MESSAGE = (
    "La tarjeta habla ISO 14443-4 pero no es una DESFire: probablemente es una "
    "tarjeta de pago (EMV) o de identificación. KeyForge no las analiza a "
    "propósito, porque contienen datos personales o financieros."
)


def _command(transceive: Transceive, ins: int, data: bytes = b"") -> tuple[bytes, int]:
    """Comando nativo envuelto en ISO 7816; sigue las tramas 0xAF. Devuelve
    (datos, estado) con estado = SW2 cuando SW1 es 0x91."""
    apdu = bytes([0x90, ins, 0x00, 0x00]) + (bytes([len(data)]) + data if data else b"") + b"\x00"
    out = b""
    while True:
        resp, sw1, sw2 = transceive(apdu)
        if sw1 != 0x91:
            raise DesfireError(f"Respuesta no DESFire: {sw1:02X}{sw2:02X}")
        out += resp
        if sw2 != _MORE:
            return out, sw2
        apdu = bytes([0x90, _MORE, 0x00, 0x00, 0x00])


@dataclass
class DesfireInfo:
    vendor: str = "desconocido"
    generation: str = "desconocida"
    hw_version: str = ""
    sw_version: str = ""
    storage_bytes: int | None = None
    production: str | None = None
    free_memory: int | None = None
    key_settings_readable: bool = False
    free_directory_list: bool | None = None
    free_create_delete: bool | None = None
    master_key_changeable: bool | None = None
    config_changeable: bool | None = None
    master_key_crypto: str | None = None
    applications: list[str] | None = None  # None = la tarjeta no deja listarlas
    applications_status: str = ""
    random_uid: bool = False
    issues: list[tuple[str, str]] = field(default_factory=list)
    score: int = 0
    breakdown: list[tuple[str, int]] = field(default_factory=list)


def _storage(byte: int) -> int:
    return 1 << (byte >> 1)


def inventory(transceive: Transceive, uid: str = "") -> DesfireInfo:
    info = DesfireInfo()
    # Seleccionar el nivel de tarjeta (AID 000000)
    _command(transceive, 0x5A, b"\x00\x00\x00")

    data, status = _command(transceive, 0x60)
    if status != _OK or len(data) < 14:
        raise DesfireError("GetVersion no respondió como una DESFire")
    hw, sw = data[0:7], data[7:14]
    info.vendor = "NXP" if hw[0] == 0x04 else f"0x{hw[0]:02X}"
    major = sw[3]
    info.generation = _GENERATIONS.get(major, f"DESFire (versión {sw[3]}.{sw[4]})")
    if hw[1] == 0x08 and major not in _GENERATIONS:
        info.generation = "DESFire Light"
    info.hw_version = f"{hw[3]}.{hw[4]}"
    info.sw_version = f"{sw[3]}.{sw[4]}"
    info.storage_bytes = _storage(hw[5])
    if len(data) >= 28:
        week, year = data[26], data[27]
        if week or year:
            info.production = f"semana {week:02X}, año 20{year:02X}"

    data, status = _command(transceive, 0x45)
    if status == _OK and len(data) >= 2:
        ks, keys = data[0], data[1]
        info.key_settings_readable = True
        info.master_key_changeable = bool(ks & 0x01)
        info.free_directory_list = bool(ks & 0x02)
        info.free_create_delete = bool(ks & 0x04)
        info.config_changeable = bool(ks & 0x08)
        info.master_key_crypto = _CRYPTO.get(keys >> 6, "desconocido")

    data, status = _command(transceive, 0x6A)
    if status == _OK:
        info.applications = [data[i:i + 3][::-1].hex().upper() for i in range(0, len(data) - len(data) % 3, 3)]
    else:
        info.applications_status = _STATUS.get(status, f"error 0x{status:02X}")

    try:
        data, status = _command(transceive, 0x6E)
        if status == _OK and len(data) >= 3:
            info.free_memory = int.from_bytes(data[:3], "little")
    except DesfireError:
        pass

    # UID aleatorio: 4 bytes empezando por 0x08 (convención ISO 14443-3)
    info.random_uid = len(uid) == 8 and uid.lower().startswith("08")
    _assess(info)
    return info


_BASE = {
    "DESFire original (MF3ICD40)": 70,
    "DESFire EV1": 35,
    "DESFire Light": 25,
    "DESFire EV2": 15,
    "DESFire EV2 XL": 15,
    "DESFire EV3": 10,
}


def _assess(info: DesfireInfo) -> None:
    parts = [(f"Generación {info.generation}", _BASE.get(info.generation, 40))]
    if info.generation.startswith("DESFire original"):
        info.issues.append(("alta", "DESFire de primera generación: tiene ataques físicos publicados que recuperan las claves."))
    elif info.generation == "DESFire EV1":
        info.issues.append(("media", "EV1 es segura si se usa con AES, pero muchas instalaciones la configuran con DES heredado."))
    if info.applications is not None:
        parts.append(("Aplicaciones listables sin clave", 15))
        info.issues.append(("media", "La tarjeta deja listar sus aplicaciones sin autenticarse: revela qué sistemas la usan."))
    if info.free_create_delete:
        parts.append(("Crear o borrar aplicaciones sin clave maestra", 20))
        info.issues.append(("alta", "Se pueden crear o borrar aplicaciones sin la clave maestra."))
    if info.master_key_crypto == "DES/3DES":
        parts.append(("Clave maestra DES/3DES", 15))
        info.issues.append(("media", "La clave maestra usa DES/3DES (también es el valor de fábrica): mejor AES."))
    if info.config_changeable and info.master_key_changeable:
        info.issues.append(("informativa", "La configuración y la clave maestra siguen siendo modificables: normal en tarjetas sin personalizar."))
    if not info.random_uid:
        parts.append(("UID fijo (rastreable)", 5))
        info.issues.append(("informativa", "UID fijo: la tarjeta se puede rastrear; EV2/EV3 permiten activar UID aleatorio."))
    if not info.key_settings_readable and info.applications is None:
        info.issues.append(("informativa", "La tarjeta no expone su configuración sin clave: buena práctica."))
    info.breakdown = parts
    info.score = min(100, sum(p for _, p in parts))


def render_markdown(info: DesfireInfo, uid: str) -> str:
    from keyforge.core.analysis import level_for

    out = [
        f"## Inventario DESFire de la tarjeta {uid}",
        "",
        f"**Riesgo: {info.score}/100 ({level_for(info.score)})**",
        "",
    ]
    out += [f"- {r}: +{p}" for r, p in info.breakdown]
    out += ["", "### Tarjeta", ""]
    out.append(f"- **Generación:** {info.generation} (fabricante {info.vendor}, hardware {info.hw_version}, software {info.sw_version})")
    if info.storage_bytes:
        free = f", libres {info.free_memory} bytes" if info.free_memory is not None else ""
        out.append(f"- **Memoria:** {info.storage_bytes} bytes{free}")
    if info.production:
        out.append(f"- **Fabricación:** {info.production}")
    out.append(f"- **UID aleatorio:** {'sí' if info.random_uid else 'no'}")
    out += ["", "### Configuración de la clave maestra", ""]
    if info.key_settings_readable:
        yn = lambda v: "sí" if v else "no"  # noqa: E731
        out.append(f"- Cifrado: {info.master_key_crypto}")
        out.append(f"- Listar aplicaciones sin clave: {yn(info.free_directory_list)}")
        out.append(f"- Crear o borrar aplicaciones sin clave: {yn(info.free_create_delete)}")
        out.append(f"- Clave maestra modificable: {yn(info.master_key_changeable)}; configuración modificable: {yn(info.config_changeable)}")
    else:
        out.append("- No legible sin autenticación.")
    out += ["", "### Aplicaciones", ""]
    if info.applications is None:
        out.append(f"- No se pueden listar ({info.applications_status}).")
    elif info.applications:
        out.append("- " + ", ".join(info.applications))
    else:
        out.append("- Ninguna (tarjeta vacía).")
    out += ["", "### Hallazgos", ""]
    out += [f"- **[{sev}]** {text}" for sev, text in info.issues] or ["- Ninguno."]
    out += ["", "_Inventario sin claves: no se ha comprobado si la clave maestra es la de fábrica (requiere autenticación DES/AES, trabajo futuro)._", ""]
    return "\n".join(out)
