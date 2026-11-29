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

Y dentro de cada aplicación que se pueda listar:

- SelectApplication (0x5A) y GetKeySettings (0x45): configuración y cifrado
  de las claves de la aplicación; GetKeyVersion (0x64) de cada clave.
- GetFileIDs (0x6F) y GetFileSettings (0xF5): tipo de cada fichero, tamaño,
  cifrado de la comunicación y derechos de acceso (qué clave lee o escribe).
- Si un fichero se puede leer sin clave y en claro, se lee su contenido
  (ReadData 0xBD, GetValue 0x6C o ReadRecords 0xBB): es justo lo que
  cualquiera puede sacar de la tarjeta.

Solo se lee; nunca se escribe nada. Úsalo solo con tarjetas propias o con
permiso: un fichero de lectura libre puede contener datos personales.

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


_FILE_TYPES = {
    0x00: "datos estándar", 0x01: "datos con copia de seguridad", 0x02: "valor (monedero)",
    0x03: "registros lineales", 0x04: "registros cíclicos", 0x05: "MAC de transacción",
}
_COMM = {0x00: "en claro", 0x01: "con MAC", 0x03: "cifrada"}
FREE, NEVER = 0xE, 0xF
MAX_APPS, MAX_FILES, MAX_READ = 16, 32, 256


def _right(value: int) -> str:
    if value == FREE:
        return "libre"
    if value == NEVER:
        return "nadie"
    return f"clave {value}"


@dataclass
class DesfireFile:
    fid: int
    type: str = "desconocido"
    comm: str = "desconocida"
    read: int = NEVER
    write: int = NEVER
    read_write: int = NEVER
    change: int = NEVER
    size: int | None = None
    extra: str = ""
    content: bytes | None = None  # solo si se pudo leer sin clave
    value: int | None = None  # ficheros de valor legibles sin clave
    status: str = ""

    @property
    def free_read(self) -> bool:
        return FREE in (self.read, self.read_write)

    @property
    def free_write(self) -> bool:
        return FREE in (self.write, self.read_write)


@dataclass
class DesfireApp:
    aid: str
    key_settings_readable: bool = False
    free_file_list: bool | None = None
    free_create_delete: bool | None = None
    key_count: int | None = None
    crypto: str | None = None
    key_versions: list[int] = field(default_factory=list)
    files: list[DesfireFile] | None = None  # None = no se pueden listar
    files_status: str = ""
    status: str = ""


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
    apps: list[DesfireApp] = field(default_factory=list)
    default_master_key: bool | None = None  # None = no comprobado
    default_key_detail: str = ""
    random_uid: bool = False
    issues: list[tuple[str, str]] = field(default_factory=list)
    score: int = 0
    breakdown: list[tuple[str, int]] = field(default_factory=list)


def _storage(byte: int) -> int:
    return 1 << (byte >> 1)


def inventory(transceive: Transceive, uid: str = "", check_default_key: bool = False) -> DesfireInfo:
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

    for aid in (info.applications or [])[:MAX_APPS]:
        try:
            info.apps.append(_explore_app(transceive, aid))
        except DesfireError as exc:
            info.apps.append(DesfireApp(aid, status=str(exc)))
    if info.apps:
        try:
            _command(transceive, 0x5A, b"\x00\x00\x00")  # volver al nivel de tarjeta
        except DesfireError:
            pass

    if check_default_key:
        from keyforge.core.desfire_auth import check_default_master_key

        result = check_default_master_key(transceive, info.master_key_crypto)
        info.default_master_key = result.is_default
        info.default_key_detail = result.detail

    # UID aleatorio: 4 bytes empezando por 0x08 (convención ISO 14443-3)
    info.random_uid = len(uid) == 8 and uid.lower().startswith("08")
    _assess(info)
    return info


def _explore_app(transceive: Transceive, aid: str) -> DesfireApp:
    app = DesfireApp(aid)
    _, status = _command(transceive, 0x5A, bytes.fromhex(aid)[::-1])
    if status != _OK:
        app.status = f"no se pudo seleccionar ({_STATUS.get(status, f'error 0x{status:02X}')})"
        return app

    data, status = _command(transceive, 0x45)
    if status == _OK and len(data) >= 2:
        ks, keys = data[0], data[1]
        app.key_settings_readable = True
        app.free_file_list = bool(ks & 0x02)
        app.free_create_delete = bool(ks & 0x04)
        app.key_count = keys & 0x0F
        app.crypto = {0x00: "DES/3DES", 0x40: "3K3DES", 0x80: "AES"}.get(keys & 0xC0, "desconocido")
        for key_no in range(min(app.key_count, 14)):
            try:
                v, st = _command(transceive, 0x64, bytes([key_no]))
            except DesfireError:
                break
            if st != _OK or not v:
                break
            app.key_versions.append(v[0])

    data, status = _command(transceive, 0x6F)
    if status != _OK:
        app.files_status = _STATUS.get(status, f"error 0x{status:02X}")
        return app
    app.files = []
    for fid in list(data)[:MAX_FILES]:
        app.files.append(_explore_file(transceive, fid))
    return app


def _explore_file(transceive: Transceive, fid: int) -> DesfireFile:
    f = DesfireFile(fid)
    data, status = _command(transceive, 0xF5, bytes([fid]))
    if status != _OK or len(data) < 4:
        f.status = _STATUS.get(status, f"error 0x{status:02X}")
        return f
    ftype = data[0]
    f.type = _FILE_TYPES.get(ftype, f"tipo 0x{ftype:02X}")
    f.comm = _COMM.get(data[1] & 0x03, "desconocida")
    f.read_write, f.change = data[2] >> 4, data[2] & 0x0F
    f.read, f.write = data[3] >> 4, data[3] & 0x0F
    rest = data[4:]
    if ftype in (0x00, 0x01) and len(rest) >= 3:
        f.size = int.from_bytes(rest[:3], "little")
    elif ftype == 0x02 and len(rest) >= 12:
        lo = int.from_bytes(rest[0:4], "little", signed=True)
        hi = int.from_bytes(rest[4:8], "little", signed=True)
        f.extra = f"límites {lo} a {hi}"
        if len(rest) >= 13 and rest[12] & 0x01:
            f.extra += ", crédito limitado activado"
    elif ftype in (0x03, 0x04) and len(rest) >= 9:
        size = int.from_bytes(rest[0:3], "little")
        current = int.from_bytes(rest[6:9], "little")
        f.size = size * current
        f.extra = f"{current} de {int.from_bytes(rest[3:6], 'little')} registros de {size} bytes"

    # Lectura del contenido: solo si cualquiera puede leerlo y viaja en claro.
    if f.free_read and data[1] & 0x03 == 0x00:
        try:
            if ftype in (0x00, 0x01):
                length = min(f.size or MAX_READ, MAX_READ)
                c, st = _command(transceive, 0xBD, bytes([fid]) + b"\x00\x00\x00" + length.to_bytes(3, "little"))
                if st == _OK:
                    f.content = c
            elif ftype == 0x02:
                c, st = _command(transceive, 0x6C, bytes([fid]))
                if st == _OK and len(c) >= 4:
                    f.value = int.from_bytes(c[:4], "little", signed=True)
            elif ftype in (0x03, 0x04):
                c, st = _command(transceive, 0xBB, bytes([fid]) + b"\x00\x00\x00" + b"\x00\x00\x00")
                if st == _OK:
                    f.content = c[:MAX_READ]
        except DesfireError:
            pass
    return f


def _preview(content: bytes) -> str:
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in content[:48])
    more = "…" if len(content) > 48 else ""
    return f"`{content[:24].hex(' ')}{' …' if len(content) > 24 else ''}` («{text}{more}»)"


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
    if info.default_master_key:
        parts.append(("Clave maestra de fábrica", 30))
        info.issues.append(("alta", "La clave maestra de la tarjeta es la de fábrica: cualquiera puede borrarla, "
                            "crear o quitar aplicaciones o cambiar la clave. Cámbiala por una AES distinta en cada tarjeta "
                            "(diversificada a partir de una clave maestra) y desactiva crear, borrar y listar sin clave."))
    elif info.default_master_key is False:
        info.issues.append(("informativa", "La clave maestra no es la de fábrica (comprobado)."))
    if info.master_key_crypto == "DES/3DES":
        parts.append(("Clave maestra DES/3DES", 15))
        info.issues.append(("media", "La clave maestra usa DES/3DES (también es el valor de fábrica): mejor AES."))
    if info.config_changeable and info.master_key_changeable:
        info.issues.append(("informativa", "La configuración y la clave maestra siguen siendo modificables: normal en tarjetas sin personalizar."))
    if not info.random_uid:
        parts.append(("UID fijo (rastreable)", 5))
        info.issues.append(("informativa", "UID fijo: la tarjeta se puede rastrear; EV2/EV3 permiten activar UID aleatorio."))
    files = [(a, f) for a in info.apps for f in (a.files or [])]
    free_read = [(a, f) for a, f in files if f.free_read]
    free_write = [(a, f) for a, f in files if f.free_write]
    if free_read:
        parts.append(("Ficheros legibles sin clave", 10))
        info.issues.append(("media", f"{len(free_read)} {'fichero se puede' if len(free_read) == 1 else 'ficheros se pueden'} leer sin clave: cualquiera con un lector obtiene su contenido."))
    if free_write:
        parts.append(("Ficheros modificables sin clave", 20))
        info.issues.append(("alta", f"{len(free_write)} {'fichero se puede' if len(free_write) == 1 else 'ficheros se pueden'} modificar sin clave."))
    if any(a.free_create_delete for a in info.apps):
        parts.append(("Crear o borrar ficheros sin clave", 10))
        info.issues.append(("alta", "Alguna aplicación deja crear o borrar ficheros sin su clave maestra."))
    if any(a.crypto == "DES/3DES" for a in info.apps):
        info.issues.append(("media", "Alguna aplicación usa claves DES/3DES: mejor AES."))
    if any(a.key_versions and not any(a.key_versions) for a in info.apps):
        info.issues.append(("informativa", "En alguna aplicación todas las claves tienen versión 0: puede que no se hayan cambiado nunca."))
    if not info.key_settings_readable and info.applications is None:
        info.issues.append(("informativa", "La tarjeta no expone su configuración sin clave: buena práctica."))
    info.breakdown = parts
    info.score = min(100, sum(p for _, p in parts))


def default_key_line(info: DesfireInfo) -> str:
    if info.default_master_key is True:
        return "**Clave de fábrica: SÍ.** " + info.default_key_detail
    if info.default_master_key is False:
        return "**Clave de fábrica: no.** " + info.default_key_detail
    if info.default_key_detail:
        return "**Clave de fábrica: no se pudo comprobar.** " + info.default_key_detail
    return "Clave de fábrica: sin comprobar (botón «¿Clave de fábrica?» o `analyze --check-key`)."


def default_key_short(info: DesfireInfo) -> str:
    """Una frase para el mensaje de la GUI y la CLI; vacía si no se comprobó."""
    if info.default_master_key is True:
        return "Clave maestra DE FÁBRICA."
    if info.default_master_key is False:
        return "La clave maestra no es la de fábrica."
    if info.default_key_detail:
        return "No se pudo comprobar la clave de fábrica."
    return ""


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
        out.append("- Configuración no legible sin autenticación.")
    out.append("- " + default_key_line(info))
    out += ["", "### Aplicaciones", ""]
    if info.applications is None:
        out.append(f"- No se pueden listar ({info.applications_status}).")
    elif not info.applications:
        out.append("- Ninguna (tarjeta vacía).")
    else:
        out.append(f"- {len(info.applications)}: " + ", ".join(info.applications))
    for app in info.apps:
        out += ["", f"#### Aplicación {app.aid}", ""]
        if app.status:
            out.append(f"- {app.status}")
            continue
        if app.key_settings_readable:
            versions = f"; versiones {', '.join(str(v) for v in app.key_versions)}" if app.key_versions else ""
            out.append(f"- **Claves:** {app.key_count} {app.crypto}{versions}")
            out.append(f"- **Listar ficheros sin clave:** {'sí' if app.free_file_list else 'no'}; "
                       f"**crear o borrar sin clave:** {'sí' if app.free_create_delete else 'no'}")
        if app.files is None:
            out.append(f"- Ficheros: no se pueden listar ({app.files_status}).")
            continue
        if not app.files:
            out.append("- Sin ficheros.")
        for f in app.files:
            if f.status:
                out.append(f"- **Fichero {f.fid}:** {f.status}")
                continue
            size = f", {f.size} bytes" if f.size is not None and not f.extra.startswith(("límites",)) else ""
            extra = f", {f.extra}" if f.extra else ""
            out.append(f"- **Fichero {f.fid}:** {f.type}{size}{extra}; comunicación {f.comm}; "
                       f"lee {_right(f.read)}, escribe {_right(f.write)}, lee y escribe {_right(f.read_write)}")
            if f.value is not None:
                out.append(f"    - Valor legible sin clave: **{f.value}**")
            elif f.content is not None:
                out.append(f"    - Contenido legible sin clave ({len(f.content)} bytes): {_preview(f.content)}")
    out += ["", "### Hallazgos", ""]
    out += [f"- **[{sev}]** {text}" for sev, text in info.issues] or ["- Ninguno."]
    out += ["", "_Inventario de solo lectura: no se ha escrito nada en la tarjeta. La única autenticación que se intenta, si se pide, es con la clave maestra de fábrica._", ""]
    return "\n".join(out)
