"""Análisis de una tarjeta MIFARE Classic ya volcada: configuración de
seguridad, contenido y puntuación de riesgo.

1. Bits de acceso (`decode_access_bits`): cada sector trailer guarda en los
   bytes 6-8 qué clave (A, B, ninguna) permite leer, escribir, incrementar
   o decrementar cada bloque, y quién puede cambiar las claves y los
   propios bits. Se decodifica según la hoja de datos de NXP (MF1S50) y se
   marcan las configuraciones inseguras.
2. Contenido (`analyze_content`): directorio de aplicaciones MIFARE (MAD)
   en el sector 0, registros NDEF, bloques en formato monedero (value
   block), y bloques vacíos o con datos de aspecto aleatorio.
3. Riesgo (`risk_score`): una puntuación de 0 a 100 que combina tecnología,
   claves, configuración y contenido. Es una ayuda para priorizar, no una
   medida absoluta: los pesos están aquí, a la vista, para poder
   justificarlos y ajustarlos.

Todo es análisis de datos ya leídos de tarjetas propias; no añade ninguna
técnica de ataque.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from keyforge.attacks.known_keys import KNOWN_KEYS
from keyforge.core.models import CardDump, CardType

FACTORY_KEY = KNOWN_KEYS[0]
PUBLIC_KEYS = set(KNOWN_KEYS[1:])

# --- 1. Bits de acceso -------------------------------------------------------

# Bloques de datos: (C1, C2, C3) -> (leer, escribir, incrementar, decrementar)
_DATA_RULES = {
    (0, 0, 0): ("A|B", "A|B", "A|B", "A|B"),
    (0, 1, 0): ("A|B", "nunca", "nunca", "nunca"),
    (1, 0, 0): ("A|B", "B", "nunca", "nunca"),
    (1, 1, 0): ("A|B", "B", "B", "A|B"),
    (0, 0, 1): ("A|B", "nunca", "nunca", "A|B"),
    (0, 1, 1): ("B", "B", "nunca", "nunca"),
    (1, 0, 1): ("B", "nunca", "nunca", "nunca"),
    (1, 1, 1): ("nunca", "nunca", "nunca", "nunca"),
}

# Sector trailer: (C1, C2, C3) -> (escribir clave A, leer bits, escribir bits,
# leer clave B, escribir clave B)
_TRAILER_RULES = {
    (0, 0, 0): ("A", "A", "nunca", "A", "A"),
    (0, 1, 0): ("nunca", "A", "nunca", "A", "nunca"),
    (1, 0, 0): ("B", "A|B", "nunca", "nunca", "B"),
    (1, 1, 0): ("nunca", "A|B", "nunca", "nunca", "nunca"),
    (0, 0, 1): ("A", "A", "A", "A", "A"),
    (0, 1, 1): ("B", "A|B", "B", "nunca", "B"),
    (1, 0, 1): ("nunca", "A|B", "B", "nunca", "nunca"),
    (1, 1, 1): ("nunca", "A|B", "nunca", "nunca", "nunca"),
}


@dataclass(frozen=True)
class BlockAccess:
    read: str
    write: str
    increment: str
    decrement: str


@dataclass(frozen=True)
class TrailerAccess:
    write_key_a: str
    read_access_bits: str
    write_access_bits: str
    read_key_b: str
    write_key_b: str

    @property
    def key_b_readable(self) -> bool:
        return self.read_key_b != "nunca"


@dataclass(frozen=True)
class SectorAccess:
    sector: int
    valid: bool
    data_blocks: tuple[BlockAccess, ...] = ()
    trailer: TrailerAccess | None = None
    raw: str = ""
    issues: tuple[tuple[str, str], ...] = ()  # (gravedad, texto)


def decode_access_bits(sector: int, trailer: bytes) -> SectorAccess:
    """Decodifica los bits de acceso de un sector trailer de 16 bytes."""
    b6, b7, b8 = trailer[6], trailer[7], trailer[8]
    raw = trailer[6:10].hex()
    c1 = (b7 >> 4) & 0xF
    c2 = b8 & 0xF
    c3 = (b8 >> 4) & 0xF
    valid = ((~b6) & 0xF) == c1 and ((~b6 >> 4) & 0xF) == c2 and ((~b7) & 0xF) == c3
    if not valid:
        return SectorAccess(
            sector, False, raw=raw,
            issues=(("alta", "Bits de acceso inconsistentes: el sector puede haber quedado bloqueado."),),
        )

    def bits(i: int) -> tuple[int, int, int]:
        return ((c1 >> i) & 1, (c2 >> i) & 1, (c3 >> i) & 1)

    data = tuple(BlockAccess(*_DATA_RULES[bits(i)]) for i in range(3))
    trailer_access = TrailerAccess(*_TRAILER_RULES[bits(3)])
    issues: list[tuple[str, str]] = []
    if bits(3) == (0, 0, 1):
        issues.append(("alta", "Configuración de transporte (de fábrica): con la clave A se pueden cambiar las claves y los permisos."))
    elif trailer_access.write_key_a == "A" or trailer_access.write_access_bits == "A":
        issues.append(("alta", "La clave A puede cambiar las claves o los permisos del sector."))
    if trailer_access.key_b_readable:
        issues.append(("media", "La clave B se puede leer con la clave A: no sirve como segunda clave."))
    if any(b.write == "A|B" for b in data):
        issues.append(("media", "Bloques de datos escribibles con cualquiera de las dos claves."))
    return SectorAccess(sector, True, data, trailer_access, raw, tuple(issues))


# --- 2. Contenido ----------------------------------------------------------

_MAD_AIDS = {
    0x0000: "libre",
    0x0001: "defectuoso",
    0x0002: "reservado",
    0x0003: "información adicional del directorio",
    0x0004: "datos del titular",
    0x0005: "no aplicable",
    0x03E1: "NDEF (datos NFC estándar)",
}

_URI_PREFIXES = {
    0x00: "", 0x01: "http://www.", 0x02: "https://www.", 0x03: "http://", 0x04: "https://",
    0x05: "tel:", 0x06: "mailto:",
}


def decode_value_block(block: bytes) -> int | None:
    """Devuelve el saldo si el bloque tiene el formato monedero de MIFARE."""
    if len(block) != 16:
        return None
    v, nv, v2 = block[0:4], block[4:8], block[8:12]
    a, na, a2, na2 = block[12], block[13], block[14], block[15]
    if v != v2 or bytes(x ^ 0xFF for x in v) != nv:
        return None
    if a != a2 or na != na2 or (a ^ 0xFF) != na:
        return None
    return int.from_bytes(v, "little", signed=True)


def _parse_ndef(data: bytes) -> str | None:
    """Primer registro NDEF de tipo URI o texto, si lo hay."""
    i = 0
    while i < len(data):
        tag = data[i]
        if tag == 0x00:
            i += 1
            continue
        if tag == 0xFE or i + 1 >= len(data):
            return None
        length = data[i + 1]
        start = i + 2
        if length == 0xFF and i + 3 < len(data):
            length = int.from_bytes(data[i + 2:i + 4], "big")
            start = i + 4
        if tag != 0x03:
            i = start + length
            continue
        msg = data[start:start + length]
        if len(msg) < 3:
            return None
        header, type_len = msg[0], msg[1]
        short = header & 0x10
        if short:
            payload_len, pos = msg[2], 3
        else:
            payload_len, pos = int.from_bytes(msg[2:6], "big"), 6
        if header & 0x08:
            pos += 1  # longitud del ID
        rtype = msg[pos:pos + type_len]
        payload = msg[pos + type_len:pos + type_len + payload_len]
        if rtype == b"U" and payload:
            return "URI: " + _URI_PREFIXES.get(payload[0], "") + payload[1:].decode("utf-8", "replace")
        if rtype == b"T" and payload:
            lang = payload[0] & 0x3F
            return "Texto: " + payload[1 + lang:].decode("utf-8", "replace")
        return f"Registro NDEF de tipo {rtype.decode('ascii', 'replace') or 'desconocido'}"
    return None


@dataclass
class ContentReport:
    mad: dict[int, str] = field(default_factory=dict)  # sector -> aplicación
    ndef: str | None = None
    value_blocks: dict[int, int] = field(default_factory=dict)  # bloque -> saldo
    empty_blocks: int = 0
    data_blocks: int = 0
    random_looking_blocks: int = 0


def analyze_content(raw_blocks: dict[int, bytes], access: dict[int, SectorAccess]) -> ContentReport:
    report = ContentReport()
    # MAD v1 en el sector 0 (bloques 1 y 2), si los bits de propósito general lo indican
    b1, b2, t0 = raw_blocks.get(1), raw_blocks.get(2), raw_blocks.get(3)
    if b1 and b2 and t0 and (t0[9] & 0x80) and any(b1[2:]):
        aids = b1[2:] + b2
        for sector in range(1, 16):
            aid = aids[(sector - 1) * 2] | (aids[(sector - 1) * 2 + 1] << 8)
            if aid:
                report.mad[sector] = _MAD_AIDS.get(aid, f"aplicación 0x{aid:04X}")
    ndef_sectors = [s for s, name in report.mad.items() if name.startswith("NDEF")]
    if ndef_sectors:
        data = b"".join(
            raw_blocks.get(s * 4 + i, b"") for s in sorted(ndef_sectors) for i in range(3)
        )
        report.ndef = _parse_ndef(data)

    for block, data in sorted(raw_blocks.items()):
        if block == 0 or (block + 1) % 4 == 0 and block < 128:
            continue  # bloque del fabricante y sector trailers
        value = decode_value_block(data)
        if value is not None:
            report.value_blocks[block] = value
            continue
        if data in (b"\x00" * 16, b"\xff" * 16):
            report.empty_blocks += 1
        else:
            report.data_blocks += 1
            if len(set(data)) >= 14:
                report.random_looking_blocks += 1
    return report


# --- 3. Riesgo -------------------------------------------------------------

_TECH_BASE = {
    CardType.MIFARE_CLASSIC_1K: 30,
    CardType.MIFARE_CLASSIC_4K: 30,
    CardType.MIFARE_MINI: 30,
    CardType.MIFARE_ULTRALIGHT: 60,
    CardType.ISO14443_4: 20,
    CardType.EM4100: 90,
    CardType.HID_PROX: 90,
    CardType.T5577: 85,
    CardType.LF_UNKNOWN: 80,
}


def level_for(score: int) -> str:
    if score >= 80:
        return "crítico"
    if score >= 60:
        return "alto"
    if score >= 30:
        return "medio"
    return "bajo"


@dataclass
class CardAnalysis:
    uid: str
    card_type: CardType
    access: dict[int, SectorAccess]
    content: ContentReport
    score: int
    breakdown: list[tuple[str, int]]
    closed_sectors: tuple[int, ...] = ()  # sectores que el diccionario no abre

    @property
    def level(self) -> str:
        return level_for(self.score)

    def issue_counts(self) -> dict[str, int]:
        counts = {"transporte": 0, "clave_b_legible": 0, "bloques_abiertos": 0, "bits_invalidos": 0, "monedero_inseguro": 0}
        for sa in self.access.values():
            for _, text in sa.issues:
                if text.startswith("Configuración de transporte"):
                    counts["transporte"] += 1
                elif "clave B se puede leer" in text:
                    counts["clave_b_legible"] += 1
                elif "escribibles con cualquiera" in text:
                    counts["bloques_abiertos"] += 1
                elif "inconsistentes" in text:
                    counts["bits_invalidos"] += 1
                elif "saldo se puede" in text:
                    counts["monedero_inseguro"] += 1
        return counts


def risk_score(dump: CardDump, access: dict[int, SectorAccess], content: ContentReport) -> tuple[int, list[tuple[str, int]]]:
    """Puntuación 0-100 con su desglose (motivo, puntos)."""
    card_type = dump.identity.card_type
    parts: list[tuple[str, int]] = [(f"Tecnología {card_type.label}", _TECH_BASE.get(card_type, 40))]
    sectors = dump.sectors or []
    n = len(sectors) or 1
    factory = sum(1 for s in sectors if (s.key_a or s.key_b) == FACTORY_KEY)
    public = sum(1 for s in sectors if (s.key_a or s.key_b) in PUBLIC_KEYS)
    opened = sum(1 for s in sectors if s.complete)
    if factory:
        parts.append(("Sectores con clave de fábrica", round(25 * factory / n)))
    if public:
        parts.append(("Sectores con clave pública conocida", round(10 * public / n)))
    if sectors and opened == len(sectors):
        parts.append(("Todos los sectores legibles", 10))
    if access:
        transport = sum(1 for a in access.values() if any(t.startswith("Configuración de transporte") for _, t in a.issues))
        key_b = sum(1 for a in access.values() if a.trailer and a.trailer.key_b_readable)
        if transport:
            parts.append(("Sectores con permisos de fábrica", round(10 * transport / len(access))))
        if key_b:
            parts.append(("Clave B legible", round(5 * key_b / len(access))))
        if any("saldo se puede" in t for a in access.values() for _, t in a.issues):
            parts.append(("Monedero incrementable o reescribible con cualquier clave", 25))
    if dump.identity.magic:
        parts.append(("UID regrabable (tarjeta magic)", 5))
    score = min(100, sum(p for _, p in parts))
    return score, parts


def analyze_card(dump: CardDump) -> CardAnalysis:
    access: dict[int, SectorAccess] = {}
    for sector_keys in dump.sectors:
        s = sector_keys.sector
        trailer_block = s * 4 + 3 if s < 32 else 128 + (s - 32) * 16 + 15
        trailer = dump.raw_blocks.get(trailer_block)
        if trailer and len(trailer) == 16:
            access[s] = decode_access_bits(s, trailer)
    content = analyze_content(dump.raw_blocks, access)
    # Un monedero (bloque con formato value block) que cualquiera de las dos
    # claves puede incrementar o reescribir es un fallo grave.
    for block in content.value_blocks:
        s = block // 4
        a = access.get(s)
        if a and a.valid and block % 4 < 3:
            rule = a.data_blocks[block % 4]
            if rule.increment == "A|B" or rule.write == "A|B":
                access[s] = replace(a, issues=a.issues + (("alta", f"Bloque {block}: el saldo se puede incrementar o reescribir con cualquier clave."),))
    score, breakdown = risk_score(dump, access, content)
    closed = tuple(sorted(sk.sector for sk in dump.sectors if not sk.complete))
    return CardAnalysis(dump.identity.uid, dump.identity.card_type, access, content, score, breakdown, closed)


def fleet_score(analyses: list[CardAnalysis], reused_keys: int) -> int:
    """Riesgo de la flota: la peor tarjeta, más 10 si hay claves repetidas."""
    if not analyses:
        return 0
    return min(100, max(a.score for a in analyses) + (10 if reused_keys else 0))


def _ranges(nums: list[int]) -> str:
    """[0,1,2,3,5] -> "0–3, 5"."""
    parts, start, prev = [], None, None
    for n in sorted(nums) + [None]:
        if start is None:
            start = prev = n
        elif n is not None and n == prev + 1:
            prev = n
        else:
            parts.append(str(start) if start == prev else f"{start}–{prev}")
            start = prev = n
    return ", ".join(parts)


def render_markdown(analysis: CardAnalysis) -> str:
    out = [
        f"## Análisis de la tarjeta {analysis.uid}",
        "",
        f"**Riesgo: {analysis.score}/100 ({analysis.level})**",
        "",
    ]
    out += [f"- {reason}: +{points}" for reason, points in analysis.breakdown]
    out.append("")
    if analysis.closed_sectors:
        n = len(analysis.closed_sectors)
        label = ("El sector " if n == 1 else "Los sectores ") + _ranges(list(analysis.closed_sectors))
        out += [f"_{label} no se {'abre' if n == 1 else 'abren'} con el diccionario de claves conocidas: "
                "hace falta un ataque criptográfico (nested o hardnested) y un lector como la Proxmark3._", ""]
    if analysis.access:
        out += ["### Configuración de los sectores", ""]
        groups: dict[tuple, list[int]] = {}
        for s, a in sorted(analysis.access.items()):
            groups.setdefault((a.raw, a.issues), []).append(s)
        for (raw, issues), sectors in groups.items():
            label = ("Sector " if len(sectors) == 1 else "Sectores ") + _ranges(sectors)
            text = " ".join(t for _, t in issues) if issues else "Sin problemas de configuración."
            out.append(f"- **{label}** (`{raw}`): {text}")
        out.append("")
    c = analysis.content
    out += ["### Contenido", ""]
    if c.mad:
        out.append("- **Directorio de aplicaciones (MAD):** " + "; ".join(f"sector {s}: {n}" for s, n in sorted(c.mad.items())))
    if c.ndef:
        out.append(f"- **NDEF:** {c.ndef}")
    for block, value in sorted(c.value_blocks.items()):
        out.append(f"- **Monedero** en el bloque {block}: saldo {value}")
    out.append(f"- Bloques con datos: {c.data_blocks} (de aspecto aleatorio o cifrado: {c.random_looking_blocks}); vacíos: {c.empty_blocks}")
    out.append("")
    return "\n".join(out)
